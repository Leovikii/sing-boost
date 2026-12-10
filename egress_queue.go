package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const queueRoot = ^uint32(0)

type egressQueue struct {
	Parent, Handle uint32
	Kind           string
	Options        []byte
}

func kernelQueues(index int) ([]egressQueue, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	timeout := unix.NsecToTimeval(int64(2 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return nil, err
	}
	request := make([]byte, 36)
	binary.NativeEndian.PutUint32(request, uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:], unix.RTM_GETQDISC)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:], 1)
	binary.NativeEndian.PutUint32(request[20:], uint32(index))
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	var messages []syscall.NetlinkMessage
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		sender, ok := from.(*unix.SockaddrNetlink)
		if !ok || sender.Pid != 0 {
			return nil, errors.New("invalid kernel queue sender")
		}
		batch, err := syscall.ParseNetlinkMessage(slices.Clone(buf[:n]))
		if err != nil {
			return nil, err
		}
		finished := false
		for _, msg := range batch {
			if msg.Header.Seq != 1 || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, errors.New("interrupted queue inspection")
			}
			switch msg.Header.Type {
			case unix.NLMSG_DONE:
				finished = true
			case unix.NLMSG_ERROR:
				if len(msg.Data) >= 4 {
					return nil, syscall.Errno(-int32(binary.NativeEndian.Uint32(msg.Data)))
				}
				return nil, errors.New("invalid kernel queue response")
			case unix.RTM_NEWQDISC:
				messages = append(messages, msg)
			}
		}
		if finished {
			break
		}
	}
	var queues []egressQueue
	for _, msg := range messages {
		body := msg.Data
		if msg.Header.Type != unix.RTM_NEWQDISC || len(body) < 20 || int(binary.NativeEndian.Uint32(body[4:])) != index {
			continue
		}
		entry := egressQueue{Handle: binary.NativeEndian.Uint32(body[8:]), Parent: binary.NativeEndian.Uint32(body[12:])}
		for attrs := body[20:]; len(attrs) >= 4; {
			n := int(binary.NativeEndian.Uint16(attrs))
			aligned := (n + 3) &^ 3
			if n < 4 || aligned > len(attrs) {
				return nil, errors.New("invalid queue netlink attributes")
			}
			switch binary.NativeEndian.Uint16(attrs[2:]) & 0x3fff {
			case unix.TCA_KIND:
				entry.Kind = strings.TrimRight(string(attrs[4:n]), "\x00")
			case unix.TCA_OPTIONS:
				entry.Options = slices.Clone(attrs[4:n])
			}
			attrs = attrs[aligned:]
		}
		if entry.Kind == "" {
			return nil, errors.New("kernel queue is missing its kind")
		}
		queues = append(queues, entry)
	}
	slices.SortFunc(queues, compareQueueParent)
	return queues, nil
}

func queueTarget() string {
	if requireOS("openwrt") == nil {
		return "fq_codel"
	}
	return "fq"
}

func egressQueuePlan(ctx context.Context, connection string) (controlResult, error) {
	peer, err := netip.ParseAddrPort(connection)
	if err != nil {
		return controlResult{}, err
	}
	device, err := routeDevice(ctx, peer.Addr().Unmap().String())
	if err != nil {
		return controlResult{}, err
	}
	plan, _, description, err := inspectEgressQueue(device)
	return controlResult{Plan: plan, Value: description}, err
}

func inspectEgressQueue(device string) (*settingPlan, []egressQueue, string, error) {
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, nil, "", err
	}
	queues, err := kernelQueues(iface.Index)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%s queue inspection: %w", device, err)
	}
	rootIndex := slices.IndexFunc(queues, func(q egressQueue) bool { return q.Parent == queueRoot })
	if rootIndex < 0 {
		return nil, nil, "", fmt.Errorf("%s root queue could not be verified", device)
	}
	root := queues[rootIndex]
	preferred := queueTarget()
	defaultQueue, err := readParameter("default_qdisc")
	if err != nil {
		return nil, nil, "", err
	}
	description := fmt.Sprintf("%s queue: %s (default %s)", device, root.Kind, defaultQueue)
	var change []egressQueue
	canReplace := func(q egressQueue) bool {
		return q.Handle == 0 && q.Kind != preferred && (q.Kind == "fq" || q.Kind == "fq_codel" || q.Kind == "pfifo_fast")
	}
	if root.Kind == "mq" {
		var children []string
		var defaults []egressQueue
		for _, q := range queues {
			if q.Parent != queueRoot && q.Parent>>16 == root.Handle>>16 && q.Parent&0xffff != 0 {
				children = append(children, q.Kind)
				if canReplace(q) {
					change = append(change, q)
				}
				if q.Handle == 0 && q.Kind == defaultQueue {
					defaults = append(defaults, q)
				}
			}
		}
		description += "; leaves " + strings.Join(children, ", ")
		if root.Handle == 0 && len(change) != 0 {
			// An anonymous mq root cannot be addressed by its child classes.
			change = nil
			if len(defaults) == len(children) && len(defaults) == len(queues)-1 {
				change = append([]egressQueue{root}, defaults...)
			}
		}
	} else if len(queues) == 1 && canReplace(root) && root.Kind == defaultQueue {
		change = append(change, root)
	}
	if len(change) == 0 {
		return nil, nil, description, nil
	}
	data, err := json.Marshal(queues)
	if err != nil {
		return nil, nil, "", err
	}
	plan := &settingPlan{Key: "egress:" + device, Before: description, After: preferred, Path: device,
		FileHash: fmt.Sprintf("%x", sha256.Sum256(data)), Reason: "egress queue"}
	return plan, change, description, nil
}

func sameEgressQueue(a, b egressQueue) bool {
	return a.Parent == b.Parent && a.Kind == b.Kind && bytes.Equal(a.Options, b.Options)
}

func queueHandle(index int) uint32 { return uint32(0x7100+index) << 16 }

func changeKernelQueue(index int, parent, handle uint32, kind string, options []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	timeout := unix.NsecToTimeval(int64(2 * time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return err
	}
	request := make([]byte, 36)
	attr := func(typ uint16, value []byte) {
		n := len(value) + 4
		record := make([]byte, (n+3)&^3)
		binary.NativeEndian.PutUint16(record, uint16(n))
		binary.NativeEndian.PutUint16(record[2:], typ)
		copy(record[4:], value)
		request = append(request, record...)
	}
	typ, flags := uint16(unix.RTM_DELQDISC), uint16(unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	if kind != "" {
		typ = unix.RTM_NEWQDISC
		flags |= unix.NLM_F_CREATE | unix.NLM_F_REPLACE
		attr(unix.TCA_KIND, append([]byte(kind), 0))
		if len(options) != 0 {
			attr(unix.TCA_OPTIONS, options)
		}
	}
	binary.NativeEndian.PutUint32(request, uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:], typ)
	binary.NativeEndian.PutUint16(request[6:], flags)
	binary.NativeEndian.PutUint32(request[8:], 1)
	binary.NativeEndian.PutUint32(request[20:], uint32(index))
	binary.NativeEndian.PutUint32(request[24:], handle)
	binary.NativeEndian.PutUint32(request[28:], parent)
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, from, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	sender, ok := from.(*unix.SockaddrNetlink)
	messages, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil || !ok || sender.Pid != 0 || len(messages) != 1 ||
		messages[0].Header.Type != unix.NLMSG_ERROR || messages[0].Header.Seq != 1 || len(messages[0].Data) < 4 {
		return errors.New("invalid kernel queue acknowledgement")
	}
	if code := int32(binary.NativeEndian.Uint32(messages[0].Data)); code != 0 {
		return syscall.Errno(-code)
	}
	return nil
}

func writeEgressQueues(entry settingSnapshot) ([]egressQueue, error) {
	iface, err := net.InterfaceByName(entry.Plan.Path)
	if err != nil {
		return nil, err
	}
	current, err := kernelQueues(iface.Index)
	if err != nil {
		return nil, err
	}
	if len(entry.Queues) > 1 && entry.Queues[0].Kind == "mq" && entry.Queues[0].Handle == 0 {
		if !slices.EqualFunc(current, sortedQueues(entry.Queues), sameEgressQueue) ||
			slices.ContainsFunc(current, func(q egressQueue) bool { return q.Handle == queueHandle(0) }) {
			return nil, errors.New("default multiqueue tree changed before application")
		}
		if err := changeKernelQueue(iface.Index, queueRoot, queueHandle(0), "mq", nil); err != nil {
			return nil, fmt.Errorf("refresh default multiqueue tree on %s: %w", iface.Name, err)
		}
		applied, err := kernelQueues(iface.Index)
		if err != nil {
			return nil, err
		}
		if !matchesDefaultMQ(entry, applied, queueHandle(0), entry.Plan.After) {
			return nil, errors.New("multiqueue readback differs")
		}
		return applied, nil
	}
	for i, previous := range entry.Queues {
		if slices.ContainsFunc(current, func(q egressQueue) bool { return q.Handle == queueHandle(i) }) ||
			!slices.ContainsFunc(current, func(q egressQueue) bool { return q.Handle == previous.Handle && sameEgressQueue(q, previous) }) {
			return nil, errors.New("egress queue changed before application")
		}
	}
	for i, previous := range entry.Queues {
		if err := changeKernelQueue(iface.Index, previous.Parent, queueHandle(i), entry.Plan.After, nil); err != nil {
			return nil, fmt.Errorf("set %s queue on %s: %w", entry.Plan.After, iface.Name, err)
		}
	}
	current, err = kernelQueues(iface.Index)
	if err != nil {
		return nil, err
	}
	applied := make([]egressQueue, 0, len(entry.Queues))
	for i, previous := range entry.Queues {
		index := slices.IndexFunc(current, func(q egressQueue) bool {
			return q.Parent == previous.Parent && q.Handle == queueHandle(i) && q.Kind == entry.Plan.After
		})
		if index < 0 {
			return nil, errors.New("egress queue readback differs")
		}
		applied = append(applied, current[index])
	}
	return applied, nil
}

func restoreEgressQueues(entry settingSnapshot, rebooted bool) error {
	iface, err := net.InterfaceByName(entry.Plan.Path)
	if err != nil {
		return err
	}
	current, err := kernelQueues(iface.Index)
	if err != nil {
		return err
	}
	if len(entry.Queues) > 1 && entry.Queues[0].Kind == "mq" && entry.Queues[0].Handle == 0 {
		original := sortedQueues(entry.Queues)
		if slices.EqualFunc(current, original, sameEgressQueue) {
			return nil
		}
		applied := matchesDefaultMQ(entry, current, queueHandle(0), entry.Plan.After) &&
			(len(entry.AppliedQueues) == 0 || slices.EqualFunc(current, entry.AppliedQueues, sameEgressQueue))
		switch {
		case applied:
		case rebooted && matchesDefaultMQ(entry, current, 0, entry.Plan.After):
			if err := changeKernelQueue(iface.Index, queueRoot, queueHandle(0), "mq", nil); err != nil {
				return err
			}
		case rebooted && matchesDefaultMQ(entry, current, queueHandle(0), entry.Queues[1].Kind):
		default:
			return errors.New("multiqueue tree changed outside tcp-boost")
		}
		if err := changeKernelQueue(iface.Index, queueRoot, queueHandle(0), "", nil); err != nil {
			return err
		}
		restored, err := kernelQueues(iface.Index)
		if err != nil {
			return err
		}
		if !slices.EqualFunc(restored, original, sameEgressQueue) {
			return errors.New("restored multiqueue tree differs from its backup")
		}
		return nil
	}
	for i, previous := range entry.Queues {
		index := slices.IndexFunc(current, func(q egressQueue) bool { return q.Parent == previous.Parent })
		if index < 0 {
			return errors.New("original egress queue parent is missing")
		}
		have := current[index]
		if sameEgressQueue(have, previous) {
			continue
		}
		applied := have.Handle == queueHandle(i) && have.Kind == entry.Plan.After &&
			(len(entry.AppliedQueues) <= i || sameEgressQueue(have, entry.AppliedQueues[i]))
		recreated := rebooted && previous.Handle == 0 && have.Handle == 0 && have.Kind == entry.Plan.After
		if !applied && !recreated {
			return errors.New("egress queue changed outside tcp-boost")
		}
		if previous.Parent == queueRoot {
			handle := have.Handle
			if recreated {
				handle = queueHandle(i)
				if slices.ContainsFunc(current, func(q egressQueue) bool { return q.Handle == handle }) {
					return errors.New("queue restoration handle is occupied")
				}
				if err := changeKernelQueue(iface.Index, previous.Parent, handle, have.Kind, nil); err != nil {
					return err
				}
			}
			err = changeKernelQueue(iface.Index, previous.Parent, handle, "", nil)
		} else {
			err = changeKernelQueue(iface.Index, previous.Parent, previous.Handle, previous.Kind, restorableQueueOptions(previous))
		}
		if err != nil {
			return err
		}
	}
	current, err = kernelQueues(iface.Index)
	if err != nil {
		return err
	}
	for _, previous := range entry.Queues {
		if !slices.ContainsFunc(current, func(q egressQueue) bool { return sameEgressQueue(q, previous) }) {
			return errors.New("restored egress queue differs from its backup")
		}
	}
	return nil
}

func restorableQueueOptions(q egressQueue) []byte {
	if q.Kind != "fq_codel" {
		return q.Options
	}
	// FQ-CoDel exports floored microseconds from 1024 ns ticks and floors again on input.
	options := slices.Clone(q.Options)
	for attrs := options; len(attrs) >= 4; {
		n := int(binary.NativeEndian.Uint16(attrs))
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(attrs) {
			return q.Options
		}
		switch binary.NativeEndian.Uint16(attrs[2:]) & 0x3fff {
		case 1, 3, 7: // TCA_FQ_CODEL_TARGET, TCA_FQ_CODEL_INTERVAL, TCA_FQ_CODEL_CE_THRESHOLD
			if n == 8 {
				dumped := uint64(binary.NativeEndian.Uint32(attrs[4:8]))
				ticks := (dumped*1000 + 1023) / 1024
				value := (ticks*1024 + 999) / 1000
				if value <= uint64(^uint32(0)) {
					binary.NativeEndian.PutUint32(attrs[4:8], uint32(value))
				}
			}
		}
		attrs = attrs[aligned:]
	}
	return options
}

func sortedQueues(queues []egressQueue) []egressQueue {
	out := slices.Clone(queues)
	slices.SortFunc(out, compareQueueParent)
	return out
}

func compareQueueParent(a, b egressQueue) int {
	if a.Parent < b.Parent {
		return -1
	}
	if a.Parent > b.Parent {
		return 1
	}
	return strings.Compare(a.Kind, b.Kind)
}

func matchesDefaultMQ(entry settingSnapshot, queues []egressQueue, handle uint32, leafKind string) bool {
	if len(queues) != len(entry.Queues) {
		return false
	}
	for _, want := range entry.Queues {
		if !slices.ContainsFunc(queues, func(q egressQueue) bool {
			if want.Parent == queueRoot {
				return q.Parent == want.Parent && q.Handle == handle && q.Kind == "mq"
			}
			return q.Parent == handle|(want.Parent&0xffff) && q.Handle == 0 && q.Kind == leafKind
		}) {
			return false
		}
	}
	return true
}
