package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
)

const recommendationAccepted = "repeatable gain within network tolerances; candidate recommended"

type recommendation struct {
	Device, Key, Original string
	MiB                   int
}

func compareCommand(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	jsonOutput := fs.Bool("json", false, "write only JSON to standard output")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: tcp-boost compare [--json] before.json after.json [restored.json]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 2 && fs.NArg() != 3 {
		fs.Usage()
		return errors.New("comparison requires two or three reports")
	}
	var inputs [3]report
	for i, name := range fs.Args() {
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
		err = decoder.Decode(&inputs[i])
		if err == nil && decoder.Decode(new(any)) != io.EOF {
			err = errors.New("unexpected trailing report data")
		}
		file.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	out, err := compareManual(inputs)
	if err != nil {
		return err
	}
	if *jsonOutput {
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	_, err = fmt.Fprint(os.Stdout, summary(out))
	return err
}

func compareManual(inputs [3]report) (report, error) {
	base := inputs[0]
	if base.Target == "" || base.Bytes <= 0 || base.Bytes > maxBytes ||
		base.Timeout == "" || base.Interval == "" || (base.Direction != "download" && base.Direction != "upload") {
		return report{}, errors.New("use a report for one direction")
	}
	out := report{Target: base.Target, Direction: base.Direction, Network: base.Network, Mode: base.Mode, Bytes: base.Bytes, Timeout: base.Timeout, Interval: base.Interval, Trial: "manual comparison"}
	var speeds [3][]float64
	verifiedTCP := true
	seen := map[string]bool{}
	for i, group := range []string{"A", "B", "A2"} {
		src := inputs[i]
		if i == 2 && len(src.Samples) == 0 {
			break
		}
		if src.Target != base.Target || src.Direction != base.Direction ||
			src.Network != base.Network || src.Mode != base.Mode || src.legacyPath != base.legacyPath ||
			src.Bytes != base.Bytes || src.Timeout != base.Timeout || src.Interval != base.Interval {
			return report{}, fmt.Errorf("%s test conditions differ", group)
		}
		rows := make([]sample, 0, 3)
		for _, row := range src.Samples {
			if row.Group != "preflight" {
				rows = append(rows, row)
			}
		}
		if src.Trial != "" || len(rows) != 3 {
			return report{}, fmt.Errorf("%s requires a separate three-round baseline report", group)
		}
		for index, row := range rows {
			if row.Direction != base.Direction || row.Group != "A" || row.Round != index+1 ||
				row.Error != "" || row.Bytes != base.Bytes || row.Seconds <= 0 ||
				row.Mbps <= 0 || math.IsNaN(row.Mbps) || math.IsInf(row.Mbps, 0) {
				return report{}, fmt.Errorf("%s round %d is not a valid baseline sample", group, index+1)
			}
			if row.Outer == "" || seen[row.Outer] {
				verifiedTCP = false
			}
			seen[row.Outer] = true
			row.Group = group
			out.Samples = append(out.Samples, row)
			speeds[i] = append(speeds[i], row.Mbps)
		}
	}
	out.Conclusion = compareGroups(speeds[0], speeds[1], speeds[2])
	out.Criteria = currentCriteria()
	out.Transport = observedTransport(out.Samples)
	if !verifiedTCP {
		out.Transport = "unknown"
		out.Conclusion += "; outer TCP not independently verified"
	} else if out.Conclusion == "repeatable throughput gain; latency and retransmits require verification" {
		out.Conclusion = assessNetworkQuality(out.Samples, out.Direction)
		if out.Conclusion == recommendationAccepted {
			out.Conclusion = "repeatable gain within network tolerances; verify the manually applied settings"
		}
	}
	return out, nil
}
