package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strings"
)

type mqPlan struct {
	Root   string
	Target string
	Leaves []qdisc
}

func mqSnapshot(key, before string) (string, mqPlan, []qdisc, error) {
	var plan mqPlan
	iface, err := queueInterface("queue:" + strings.TrimPrefix(key, "mq:"))
	if err != nil {
		return "", plan, nil, err
	}
	if err := json.Unmarshal([]byte(before), &plan); err != nil {
		return "", plan, nil, err
	}
	list, err := queueList(iface)
	if err != nil {
		return "", plan, nil, err
	}
	if !slices.ContainsFunc(list, func(q qdisc) bool { return q.Root && q.Kind == "mq" && q.Handle == plan.Root }) {
		return "", plan, nil, errors.New("mq root changed outside tcp-boost")
	}
	return iface, plan, list, nil
}

func equalLeaf(a, b qdisc) bool {
	return a.Kind == b.Kind && maps.EqualFunc(a.Options, b.Options, func(x, y json.RawMessage) bool { return string(x) == string(y) })
}

func tempQueueHandle(first string, index int) string {
	var id int
	_, _ = fmt.Sscanf(first, "%x:", &id)
	return fmt.Sprintf("%x:", id+index)
}

func restoreMQ(value change) error {
	iface, plan, list, err := mqSnapshot(value.Key, value.Before)
	if err != nil {
		return err
	}
	var errs error
	for i, leaf := range plan.Leaves {
		pos := slices.IndexFunc(list, func(q qdisc) bool { return q.Parent == leaf.Parent })
		if pos >= 0 && equalLeaf(list[pos], leaf) {
			continue
		}
		if pos < 0 || list[pos].Handle != tempQueueHandle(value.After, i) || list[pos].Kind != plan.Target {
			errs = errors.Join(errs, fmt.Errorf("mq leaf %s changed outside tcp-boost", leaf.Parent))
			continue
		}
		if out, err := exec.Command("tc", "qdisc", "replace", "dev", iface, "parent", leaf.Parent, "handle", leaf.Handle, leaf.Kind).CombinedOutput(); err != nil {
			errs = errors.Join(errs, fmt.Errorf("restore queue %s: %w: %s", leaf.Parent, err, strings.TrimSpace(string(out))))
		}
	}
	list, err = queueList(iface)
	if err != nil {
		return errors.Join(errs, err)
	}
	for _, leaf := range plan.Leaves {
		if !slices.ContainsFunc(list, func(q qdisc) bool { return q.Parent == leaf.Parent && equalLeaf(q, leaf) }) {
			errs = errors.Join(errs, fmt.Errorf("mq leaf %s recovery readback differs", leaf.Parent))
		}
	}
	return errs
}
