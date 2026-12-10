package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"
)

func applyCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	file := fs.String("report", "", "Test report")
	confirm := fs.Bool("confirm", false, "Apply settings")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if !*confirm || *file == "" || fs.NArg() != 0 {
		return errors.New("use apply --report FILE --confirm")
	}
	if err := requireSupportedOS(); err != nil {
		return err
	}
	if err := resumeApplyRecoveries(); err != nil {
		return err
	}
	input, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer input.Close()
	var result report
	if err := json.NewDecoder(io.LimitReader(input, 1<<20)).Decode(&result); err != nil {
		return err
	}
	config, err := configFromReport(result)
	if err != nil {
		return err
	}
	progress := func(message string) { fmt.Fprintln(os.Stderr, message) }
	if result.Conclusion == "Preparation required" {
		config.prepare, config.confirmedPreparation = true, result.Changes
		out, err := runPreparedTest(ctx, config, progress)
		fmt.Print(summary(out))
		return errors.Join(err, saveStateReport("report.json", out))
	}
	out, err := applyAndRetest(ctx, result, config, progress)
	if out.Conclusion == "已应用" {
		err = errors.Join(err, saveStateReport("applied.json", out))
		fmt.Println("Restore point:", out.RestorePoint)
	}
	fmt.Print(summary(out))
	return err
}

func configFromReport(result report) (testConfig, error) {
	config := defaultTest()
	config.mode, config.target, config.direction, config.size = result.Mode, result.Target, result.Direction, result.Bytes
	config.sqmRates = result.SQMRates
	var err error
	config.timeout, err = time.ParseDuration(result.Timeout)
	if err != nil {
		return config, errors.New("invalid report timeout")
	}
	config.interval, err = time.ParseDuration(result.Interval)
	if err != nil {
		return config, errors.New("invalid report interval")
	}
	loadPeerTrust().use(&config)
	return config, config.validate()
}

func applyAndRetest(ctx context.Context, out report, config testConfig, progress progressFunc) (report, error) {
	id, err := applyReport(ctx, out, config)
	if err != nil {
		return out, err
	}
	out.RestorePoint, out.Conclusion = id, "已应用"
	check, err := executeTest(ctx, config, func(message string) { progress("复测 · " + tuiProgress(message)) })
	for _, row := range check.Samples {
		row.Group = "B"
		out.Samples = append(out.Samples, row)
	}
	if err != nil {
		if ctx.Err() != nil {
			recoverCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if undoErr := restoreAppliedReport(recoverCtx, out, config); undoErr != nil {
				return out, errors.Join(err, undoErr)
			}
			out.Conclusion = "应用已取消，已还原"
			return out, err
		}
		out.Environment = append(out.Environment, "复测未完成 · "+err.Error())
		return out, err
	}
	out.Criteria = currentCriteria()
	for _, direction := range []string{"download", "upload"} {
		var before, after []float64
		for _, row := range out.Samples {
			if row.Direction != direction || row.Error != "" {
				continue
			}
			switch row.Group {
			case "A":
				before = append(before, row.Mbps)
			case "B":
				after = append(after, row.Mbps)
			}
		}
		if len(before) != 3 || len(after) != 3 {
			continue
		}
		conclusion := compareGroups(before, after, nil)
		if conclusion == "repeatable throughput gain; latency and retransmits require verification" {
			conclusion = assessNetworkQuality(out.Samples, direction)
		}
		out.Environment = append(out.Environment, direction+" · "+conclusion)
	}
	return out, nil
}

func applyReport(ctx context.Context, result report, c testConfig) (string, error) {
	if len(result.Changes) == 0 || (result.Conclusion != "Test complete" && result.Conclusion != "Preparation required") || (result.Mode != "local" && result.Mode != "dual") {
		return "", errors.New("report has no settings to apply")
	}
	controller := trialID()
	id := trialID()
	local := sessionControl(controller, deviceControl)
	var controls []controlFunc
	var plans [][]settingPlan
	var own, remote []settingPlan
	for _, plan := range result.Changes {
		switch plan.Device {
		case "local":
			own = append(own, plan)
		case "remote":
			if result.Mode != "dual" {
				return "", errors.New("local mode cannot change the remote device")
			}
			remote = append(remote, plan)
		default:
			return "", errors.New("run a new test to identify local and remote devices")
		}
	}
	if len(own) > 0 {
		controls = append(controls, local)
		plans = append(plans, own)
	}
	if len(remote) > 0 {
		if result.Network != "system" {
			return "", errors.New("run a fresh dual test before applying remote settings")
		}
		c.mode, c.target = result.Mode, result.Target
		c.size, c.direction = result.Bytes, "download"
		loadPeerTrust().use(&c)
		if err := c.validate(); err != nil {
			return "", err
		}
		m := newMeasurement(c)
		if err := m.probe(ctx); err != nil {
			return "", fmt.Errorf("could not verify the controlled device: %w", err)
		}
		controls = append(controls, sessionControl(controller, m.remoteControl))
		plans = append(plans, remote)
	}
	var recovery *applyRecovery
	if len(remote) != 0 {
		recovery = &applyRecovery{ID: id, Session: controller, Target: c.target, Pin: c.pin,
			TestToken: c.auth.test, ControlToken: c.auth.control, Local: len(own) != 0}
	}
	return id, applySettings(ctx, controls, plans, id, recovery)
}

func applySettings(ctx context.Context, controls []controlFunc, plans [][]settingPlan, id string, recovery *applyRecovery) (err error) {
	var stopRecovery func(bool) error
	resolved := true
	defer func() {
		if stopRecovery != nil {
			err = errors.Join(err, stopRecovery(resolved))
		}
	}()
	release, err := reserveDevices(ctx, controls...)
	if err != nil {
		return err
	}
	defer func() {
		releaseErr := release()
		if err != nil {
			err = errors.Join(err, releaseErr)
		}
	}()
	attempted := 0
	defer func() {
		if err == nil {
			return
		}
		recovery, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for i := attempted - 1; i >= 0; i-- {
			if _, e := controls[i](recovery, controlRequest{Action: "undo-settings", ID: id}); e != nil {
				resolved = false
				err = errors.Join(err, fmt.Errorf("restore point %s: %w", id, e))
			}
		}
	}()
	for i, control := range controls {
		attempted++
		if _, err = control(ctx, controlRequest{Action: "checkpoint", ID: id, Changes: plans[i]}); err != nil {
			return err
		}
	}
	if recovery != nil {
		stopRecovery, err = recovery.arm()
		if err != nil {
			return err
		}
	}
	for _, control := range controls {
		if _, err = control(ctx, controlRequest{Action: "write-settings", ID: id}); err != nil {
			return err
		}
	}
	for _, control := range controls {
		if _, err = control(ctx, controlRequest{Action: "finish-settings", ID: id}); err != nil {
			return err
		}
	}
	return nil
}

func restoreSettings(ctx context.Context, id string) (err error) {
	control := sessionControl(trialID(), deviceControl)
	release, err := reserveDevices(ctx, control)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	if id == "first" || id == "last" {
		files, err := settingsFiles()
		if err != nil {
			return err
		}
		var points []restorePoint
		for _, file := range files {
			data, e := os.ReadFile(file)
			if e != nil {
				return e
			}
			var point restorePoint
			if e := json.Unmarshal(data, &point); e != nil {
				return e
			}
			if point.State == "applied" {
				points = append(points, point)
			}
		}
		slices.SortFunc(points, func(a, b restorePoint) int { return b.Created.Compare(a.Created) })
		if len(points) == 0 {
			return errors.New("no applied settings on this device")
		}
		for _, point := range points {
			if _, err := control(ctx, controlRequest{Action: "undo-settings", ID: point.ID}); err != nil {
				return err
			}
			if id == "last" {
				break
			}
		}
		return nil
	}
	_, err = control(ctx, controlRequest{Action: "undo-settings", ID: id})
	return err
}

func restoreAppliedReport(ctx context.Context, out report, c testConfig) (err error) {
	if out.RestorePoint == "" {
		return errors.New("missing restore point")
	}
	session := trialID()
	var controls []controlFunc
	if slices.ContainsFunc(out.Changes, func(plan settingPlan) bool { return plan.Device == "local" }) {
		controls = append(controls, sessionControl(session, deviceControl))
	}
	if slices.ContainsFunc(out.Changes, func(plan settingPlan) bool { return plan.Device == "remote" }) {
		if out.Network != "system" {
			return errors.New("restore the earlier report on the controlled device")
		}
		c.mode, c.target, c.direction = "dual", out.Target, "download"
		loadPeerTrust().use(&c)
		if err := c.validate(); err != nil {
			return err
		}
		m := newMeasurement(c)
		controls = append(controls, sessionControl(session, m.remoteControl))
	}
	release, err := reserveDevices(ctx, controls...)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	for _, control := range controls {
		_, e := control(ctx, controlRequest{Action: "undo-settings", ID: out.RestorePoint})
		err = errors.Join(err, e)
	}
	return err
}
