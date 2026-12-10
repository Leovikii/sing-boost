package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type progressFunc func(string)
type controlFunc func(context.Context, controlRequest) (controlResult, error)

const (
	baselineDriftFraction       = .1
	qualityToleranceFraction    = .1
	minimumRTTToleranceMS       = 5
	minimumRetryTolerancePerGiB = 1
)

type comparisonCriteria struct {
	RoundsPerGroup            int     `json:"rounds_per_group"`
	MaxBaselineDriftPercent   float64 `json:"max_baseline_drift_percent"`
	RequireDisjointThroughput bool    `json:"require_all_candidate_rounds_faster"`
	QualityTolerancePercent   float64 `json:"quality_tolerance_percent"`
	MinimumRTTToleranceMS     float64 `json:"minimum_rtt_tolerance_ms"`
	MinimumRetryTolerance     float64 `json:"minimum_retransmission_tolerance_per_gib"`
}

func currentCriteria() *comparisonCriteria {
	return &comparisonCriteria{
		RoundsPerGroup:            3,
		MaxBaselineDriftPercent:   100 * baselineDriftFraction,
		RequireDisjointThroughput: true,
		QualityTolerancePercent:   100 * qualityToleranceFraction,
		MinimumRTTToleranceMS:     minimumRTTToleranceMS,
		MinimumRetryTolerance:     minimumRetryTolerancePerGiB,
	}
}

func observedTransport(rows []sample) string {
	found := false
	for _, row := range rows {
		if row.Group == "preflight" || row.Error != "" {
			continue
		}
		if row.Outer == "" {
			return "unknown"
		}
		found = true
	}
	if found {
		return "tcp"
	}
	return "unknown"
}

func runTestCommand(ctx context.Context, c testConfig) error {
	if err := requireSupportedOS(); err != nil {
		return err
	}
	report, testErr := runPreparedTest(ctx, c, func(status string) { fmt.Fprintln(os.Stderr, status) })
	if c.output != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err == nil {
			err = os.WriteFile(c.output, append(data, '\n'), 0600)
		}
		testErr = errors.Join(testErr, err)
	}
	if c.json {
		testErr = errors.Join(testErr, json.NewEncoder(os.Stdout).Encode(report))
	} else {
		fmt.Print(summary(report))
	}
	return testErr
}

var errPreparationRequired = errors.New("environment preparation requires confirmation")

func runPreparedTest(ctx context.Context, c testConfig, progress progressFunc) (report, error) {
	plan := report{Mode: c.mode, Target: c.target, Direction: c.direction, Network: "system", Bytes: c.size,
		Timeout: c.timeout.String(), Interval: c.interval.String(), Conclusion: "Preparation required", SQMRates: c.sqmRates}
	m := &measurement{config: c}
	if c.mode == "dual" {
		if err := m.probe(ctx); err != nil {
			return report{}, err
		}
	}
	devices := []string{"local"}
	if c.mode == "dual" {
		devices = append(devices, "remote")
	}
	var inspected []string
	var sqmPlan *settingPlan
	var sqmDevice string
	if c.sqmRates != "" {
		rates, err := canonicalSQMRates(c.sqmRates, "/")
		if err != nil {
			return report{}, err
		}
		for _, device := range devices {
			sqm, err := m.sqmState(ctx, device)
			if err != nil {
				return report{}, fmt.Errorf("%s SQM: %w", device, err)
			}
			if sqm.Status == "unsupported" {
				continue
			}
			sqmDevice, sqmPlan = device, sqm.Plan
			if sqmPlan != nil {
				sqmPlan.Device, sqmPlan.After = device, rates
			} else {
				inspected = append(inspected, device+" "+sqm.Value)
			}
			break
		}
		if sqmDevice == "" {
			return report{}, errors.New("SQM requires OpenWrt")
		}
	}
	for _, device := range devices {
		change, err := m.inspect(ctx, device, "tcp_congestion_control")
		if err != nil {
			return report{}, fmt.Errorf("%s BBR check: %w", device, err)
		}
		if change.Before != "bbr" {
			if !change.Available && change.Preparation == "" {
				return report{}, fmt.Errorf("%s: BBR is unavailable in the running kernel", device)
			}
			change.After, change.Reason = "bbr", "TCP pacing"
			plan.Changes = append(plan.Changes, change)
		}
		if device == sqmDevice {
			if sqmPlan != nil {
				plan.Changes = append(plan.Changes, *sqmPlan)
			}
			continue
		}
		queue, err := m.egressState(ctx, device)
		if err != nil {
			return report{}, fmt.Errorf("%s queue check: %w", device, err)
		}
		if queue.Plan != nil {
			defaultQueue, err := m.inspect(ctx, device, "default_qdisc")
			if err != nil {
				return report{}, fmt.Errorf("%s default queue: %w", device, err)
			}
			if defaultQueue.Before != queue.Plan.After {
				defaultQueue.After, defaultQueue.Reason = queue.Plan.After, "default queue"
				plan.Changes = append(plan.Changes, defaultQueue)
			}
			queue.Plan.Device = device
			plan.Changes = append(plan.Changes, *queue.Plan)
		} else {
			inspected = append(inspected, device+" "+queue.Value)
		}
	}
	var prepared []string
	if len(plan.Changes) != 0 {
		if !c.prepare || c.confirmedPreparation != nil && !slices.Equal(c.confirmedPreparation, plan.Changes) {
			return plan, errPreparationRequired
		}
		progress("准备测速环境")
		id, err := applyReport(ctx, plan, c)
		if err != nil {
			return report{}, fmt.Errorf("prepare test environment: %w", err)
		}
		plan.RestorePoint, plan.Conclusion = id, "环境已准备"
		if err := saveStateReport("environment-applied.json", plan); err != nil {
			recovery, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return report{}, errors.Join(err, restoreAppliedReport(recovery, plan, c))
		}
		prepared = append(prepared, "Environment restore point: "+id)
		for _, change := range plan.Changes {
			prepared = append(prepared, fmt.Sprintf("%s %s: %s → %s", change.Device, change.Reason, change.Before, change.After))
			if change.Preparation == bbrPackage || change.Preparation == sqmPackage {
				prepared = append(prepared, change.Device+" installed "+change.Preparation)
			}
		}
	}
	out, err := executeTest(ctx, c, progress)
	out.Environment = append(inspected, out.Environment...)
	out.Environment = append(prepared, out.Environment...)
	return out, err
}

func executeTest(ctx context.Context, c testConfig, progress progressFunc) (out report, err error) {
	out = report{Direction: c.direction, Target: c.target, Mode: c.mode, Network: "system", Bytes: c.size,
		Timeout: c.timeout.String(), Interval: c.interval.String(), Samples: []sample{}, SQMRates: c.sqmRates}
	defer func() { out.Transport = observedTransport(out.Samples) }()
	m := newMeasurement(c)
	progress("Checking endpoint")
	if !c.staticDownload() {
		if err := m.probe(ctx); err != nil {
			out.Conclusion = "Endpoint unavailable"
			return out, err
		}
	}
	if c.mode == "dual" {
		progress("Connecting")
		release, err := reserveDevices(ctx, sessionControl(trialID(), m.remoteControl))
		if err != nil {
			return out, err
		}
		defer func() {
			if releaseErr := release(); releaseErr != nil {
				out.Changes = nil
				err = errors.Join(err, releaseErr)
			}
		}()
	}
	directions := []string{c.direction}
	if c.direction == "both" {
		directions = []string{"download", "upload"}
	}
	for _, direction := range directions {
		if _, err := runGroup(ctx, m, &out, "A", direction, progress, false); err != nil {
			out.Conclusion = "Test failed"
			return out, err
		}
		m.suggest(ctx, &out, direction)
	}
	if c.staticDownload() {
		out.Environment = append(out.Environment, "Remote settings: unknown")
	}
	out.Conclusion = "Test complete"
	if len(out.Changes) == 0 {
		out.Conclusion = "No changes suggested"
	}
	return out, nil
}

func runGroup(ctx context.Context, m *measurement, out *report, group, direction string, progress progressFunc, requireTCP bool) ([]float64, error) {
	values := make([]float64, 0, 3)
	for round := 1; round <= 3; round++ {
		progress(fmt.Sprintf("%s %s %d/3", group, direction, round))
		row := m.round(ctx, group, direction, round)
		if requireTCP && row.Error == "" && row.ClientTCP == nil {
			row.Error = "connection statistics unavailable"
		}
		out.Samples = append(out.Samples, row)
		if row.Error != "" {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, errors.New(row.Error)
		}
		values = append(values, row.Mbps)
		if round != 3 {
			timer := time.NewTimer(m.config.interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return values, nil
}

func trialID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func (m *measurement) remoteControl(ctx context.Context, req controlRequest) (controlResult, error) {
	var result controlResult
	if err := m.config.auth.validateControl(); err != nil {
		return result, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.config.target, "/")+"/v1/control", encodeControl(req))
	if err != nil {
		return result, err
	}
	request.Header.Set("Authorization", "Bearer "+m.config.auth.control)
	client := m.client(nil)
	client.Timeout = 15 * time.Second
	if req.Action == "write-settings" {
		client.Timeout = 3 * time.Minute
	}
	resp, err := client.Do(request)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("control endpoint returned HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result)
	if err == nil && result.Error != "" {
		err = errors.New(result.Error)
	}
	return result, err
}

func compareGroups(a, b, a2 []float64) string {
	if len(a) != 3 || len(b) != 3 || (len(a2) != 0 && len(a2) != 3) {
		return "incomplete comparison"
	}
	a = slices.Clone(a)
	slices.Sort(a)
	high := a[2]
	if len(a2) > 0 {
		a2 = slices.Clone(a2)
		slices.Sort(a2)
		if a2[1] < a[1]*(1-baselineDriftFraction) || a2[1] > a[1]*(1+baselineDriftFraction) {
			return "baseline drift; keep original"
		}
		high = max(high, a2[2])
	}
	if slices.Min(b) <= high {
		return "gain not reproduced; keep original"
	}
	return "repeatable throughput gain; latency and retransmits require verification"
}

func assessNetworkQuality(rows []sample, direction string) string {
	rtt, retry := map[string][]float64{}, map[string][]float64{}
	for _, row := range rows {
		if row.Group != "A" && row.Group != "A2" && row.Group != "B" {
			continue
		}
		tcp := row.ClientTCP
		if direction == "download" {
			tcp = row.ServerTCP
		}
		if tcp == nil || tcp.RTT == nil || tcp.Retransmissions == nil || row.Bytes <= 0 {
			return "repeatable throughput gain; latency and retransmits require verification"
		}
		rtt[row.Group] = append(rtt[row.Group], *tcp.RTT)
		retry[row.Group] = append(retry[row.Group], float64(*tcp.Retransmissions)*(1<<30)/float64(row.Bytes))
	}
	groups := []string{"A", "B"}
	if len(rtt["A2"]) != 0 {
		groups = append(groups, "A2")
	}
	for _, group := range groups {
		if len(rtt[group]) != 3 || len(retry[group]) != 3 {
			return "repeatable throughput gain; latency and retransmits require verification"
		}
		slices.Sort(rtt[group])
		slices.Sort(retry[group])
	}
	baseRTT, baseRetry := rtt["A"][1], retry["A"][1]
	if len(rtt["A2"]) != 0 {
		baseRTT, baseRetry = max(baseRTT, rtt["A2"][1]), max(baseRetry, retry["A2"][1])
	}
	if rtt["B"][1] > baseRTT+max(baseRTT*qualityToleranceFraction, minimumRTTToleranceMS) ||
		retry["B"][1] > baseRetry+max(baseRetry*qualityToleranceFraction, minimumRetryTolerancePerGiB) {
		return "latency or retransmissions exceeded tolerance; keep original"
	}
	return recommendationAccepted
}

func (m *measurement) suggest(ctx context.Context, out *report, direction string) {
	sender, receiver := "local", "remote"
	if direction == "download" {
		sender, receiver = receiver, sender
	}
	for _, choice := range []struct {
		device, buffer string
	}{{sender, "wmem"}, {receiver, "rmem"}} {
		if m.config.mode == "local" && choice.device != "local" {
			continue
		}
		plan, err := m.inspect(ctx, choice.device, "tcp_"+choice.buffer)
		if err != nil {
			if choice.device == "remote" && !slices.Contains(out.Environment, "Remote settings: unknown") {
				out.Environment = append(out.Environment, "Remote settings: unknown")
			}
			continue
		}
		fields := strings.Fields(plan.Before)
		if len(fields) != 3 {
			continue
		}
		limit, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil || limit == 0 {
			continue
		}
		count := 0
		for _, row := range out.Samples {
			if row.Group != "A" || row.Direction != direction || row.Outer == "" {
				continue
			}
			send, receive := row.ClientTCP, row.ServerTCP
			if direction == "download" {
				send, receive = receive, send
			}
			if m.config.staticDownload() && receive != nil {
				_, peer, _ := strings.Cut(row.Outer, " -> ")
				addr, parseErr := netip.ParseAddrPort(peer)
				if parseErr == nil && !addr.Addr().IsLoopback() &&
					receive.ReceiveBuffer >= limit*9/10 && receive.ReceiveQueued >= receive.ReceiveBuffer*9/10 {
					count++
				}
				continue
			}
			if send == nil || send.BusyMS == 0 {
				continue
			}
			if choice.buffer == "wmem" {
				if send.SendLimitedMS*5 >= send.BusyMS && float64(send.SendBuffer) >= float64(limit)*.9 {
					count++
				}
			} else if receive != nil && send.WindowLimitedMS*5 >= send.BusyMS && float64(receive.ReceiveBuffer) >= float64(limit)*.9 {
				count++
			}
		}
		if count >= 2 {
			for _, mib := range []int{4, 8, 16, 32, 48, 64} {
				if uint64(mib)<<20 > limit {
					if choice.device == "local" || m.config.mode == "dual" {
						plan.After, _ = bufferCandidate(plan.Before, mib)
						plan.Reason = direction + " buffer limit"
						out.Changes = append(out.Changes, plan)
					}
					break
				}
			}
		}
	}
}

func (m *measurement) inspect(ctx context.Context, device, key string) (settingPlan, error) {
	var result controlResult
	var err error
	if device == "local" {
		result, err = inspectSetting(key)
	} else if m.config.staticDownload() {
		return settingPlan{}, errors.New("no remote state")
	} else {
		result, err = m.remoteState(ctx, key)
	}
	if err != nil {
		return settingPlan{}, err
	}
	if result.Plan == nil {
		return settingPlan{}, errors.New("no setting data")
	}
	plan := *result.Plan
	plan.Device = device
	return plan, nil
}

func (m *measurement) remoteState(ctx context.Context, key string) (controlResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := m.request(ctx, m.client(nil), http.MethodGet, "/v1/state?key="+key, nil, 0)
	if err != nil {
		return controlResult{}, err
	}
	defer resp.Body.Close()
	var result controlResult
	err = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result)
	if err == nil && result.Error != "" {
		err = errors.New(result.Error)
	}
	return result, err
}

func (m *measurement) egressState(ctx context.Context, device string) (controlResult, error) {
	if device == "remote" {
		return m.remoteState(ctx, "egress")
	}
	peer, err := m.localPeer(ctx)
	if err != nil {
		return controlResult{}, err
	}
	return egressQueuePlan(ctx, peer)
}

func (m *measurement) sqmState(ctx context.Context, device string) (controlResult, error) {
	if device == "remote" {
		return m.remoteState(ctx, "sqm")
	}
	if requireOS("openwrt") != nil {
		return controlResult{Status: "unsupported"}, nil
	}
	peer, err := m.localPeer(ctx)
	if err != nil {
		return controlResult{}, err
	}
	return sqmPlanForPeer(ctx, peer)
}

func (m *measurement) localPeer(ctx context.Context) (string, error) {
	target, err := url.Parse(m.config.target)
	if err != nil {
		return "", err
	}
	port := target.Port()
	if port == "" {
		port = "443"
		if target.Scheme == "http" {
			port = "80"
		}
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(target.Hostname(), port))
	if err != nil {
		return "", err
	}
	peer := conn.RemoteAddr().String()
	conn.Close()
	return peer, nil
}

func summary(out report) string {
	text := ""
	if out.Transport != "" {
		text += "Outer transport: " + out.Transport + "\n"
	}
	groups := map[string][]float64{}
	var groupNames []string
	for _, row := range out.Samples {
		if row.Error != "" {
			text += fmt.Sprintf("%s %s %d: %s\n", row.Group, row.Direction, row.Round, row.Error)
		} else {
			text += fmt.Sprintf("%s %s %d: %.1f Mbps\n", row.Group, row.Direction, row.Round, row.Mbps)
			name := row.Group + " " + row.Direction
			if groups[name] == nil {
				groupNames = append(groupNames, name)
			}
			groups[name] = append(groups[name], row.Mbps)
		}
	}
	for _, name := range groupNames {
		values := groups[name]
		if len(values) == 3 {
			slices.Sort(values)
			text += fmt.Sprintf("%s median: %.1f Mbps\n", name, values[1])
		}
	}
	for _, line := range out.Environment {
		text += line + "\n"
	}
	for _, suggestion := range out.Suggestions {
		text += "Suggested trial: " + suggestion + "\n"
	}
	for _, plan := range out.Changes {
		text += fmt.Sprintf("%s %s: %s → %s\n", plan.Device, plan.Path, plan.Before, plan.After)
		if plan.Preparation != "" {
			text += fmt.Sprintf("%s preparation: %s\n", plan.Device, plan.Preparation)
		}
	}
	return text + out.Conclusion + "\n"
}
