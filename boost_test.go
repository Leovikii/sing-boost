package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestoreFQCoDelTimeParameters(t *testing.T) {
	old := make([]byte, 24)
	for i, field := range []struct {
		kind  uint16
		value uint32
	}{{1, 4999}, {2, 10240}, {3, 99999}} {
		attr := old[i*8 : i*8+8]
		binary.NativeEndian.PutUint16(attr, 8)
		binary.NativeEndian.PutUint16(attr[2:], field.kind)
		binary.NativeEndian.PutUint32(attr[4:], field.value)
	}
	got := restorableQueueOptions(egressQueue{Kind: "fq_codel", Options: old})
	for i, want := range []uint32{5000, 10240, 100000} {
		if actual := binary.NativeEndian.Uint32(got[i*8+4:]); actual != want {
			t.Fatalf("option %d: got %d, want %d", i, actual, want)
		}
	}
	if binary.NativeEndian.Uint32(old[4:]) != 4999 {
		t.Fatal("queue snapshot changed")
	}
}

func TestTUIRoleSelection(t *testing.T) {
	t.Setenv("TCP_BOOST_LISTEN", "")
	t.Setenv("TCP_BOOST_STATE_DIR", t.TempDir())
	state := tuiState{config: defaultTest(), listen: listenAddress()}
	state.key(t.Context(), "right", nil, nil)
	if state.config.mode != "dual" {
		t.Fatal(state.config.mode)
	}
	state.key(t.Context(), "right", nil, nil)
	if state.config.mode != "wait" || len(state.activeFields()) != 0 || state.listen != "[::]:8444" || state.busy {
		t.Fatal("controlled role should preview the default listener until confirmed")
	}
	state.key(t.Context(), "right", nil, nil)
	if state.config.mode != "local" {
		t.Fatal(state.config.mode)
	}
	if len(state.activeFields()) != 0 || state.config.target != defaultDownload {
		t.Fatal("local mode should use the default target without a setup field")
	}
}

func TestPairingFromEmptyState(t *testing.T) {
	t.Setenv("TCP_BOOST_SECRET", "")
	t.Setenv("TCP_BOOST_STATE_DIR", filepath.Join(t.TempDir(), "controlled"))
	secret, err := listenerSecret()
	if err != nil || validateToken(secret) != nil {
		t.Fatalf("generate listener secret: %v", err)
	}
	if again, err := listenerSecret(); again != secret || err != nil {
		t.Fatalf("reload listener secret: %v", err)
	}
	serverRequests := make(chan pairingRequest, 1)
	server := httptest.NewTLSServer(pairingHandler(secret, serverRequests))
	defer server.Close()
	t.Setenv("TCP_BOOST_STATE_DIR", filepath.Join(t.TempDir(), "controller"))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	clientRequests := make(chan pairingRequest, 1)
	result := make(chan peerTrust, 1)
	fail := make(chan error, 1)
	go func() {
		peer, err := pairPeer(ctx, server.URL, clientRequests)
		result <- peer
		fail <- err
	}()
	wait := func(requests <-chan pairingRequest) pairingRequest {
		t.Helper()
		select {
		case request := <-requests:
			return request
		case <-ctx.Done():
			t.Fatal("missing pairing confirmation")
			return pairingRequest{}
		}
	}
	client, controlled := wait(clientRequests), wait(serverRequests)
	if client.code == "" || client.code != controlled.code {
		t.Fatal("pairing bindings differ")
	}
	client.approve <- struct{}{}
	select {
	case <-result:
		t.Fatal("pairing returned before the controlled device approved")
	default:
	}
	controlled.approve <- struct{}{}
	peer := <-result
	if err := <-fail; err != nil || peer.Secret != secret || peer.Pin != fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw)) {
		t.Fatalf("pairing failed: %v", err)
	}
	if err := peer.save(); err != nil {
		t.Fatal(err)
	}
	c := testConfig{target: server.URL}
	loadPeerTrust().use(&c)
	if c.pin != peer.Pin || c.auth != deriveCredentials(secret) {
		t.Fatal("saved trust was not loaded")
	}
	c = testConfig{target: "https://different.example:8444"}
	loadPeerTrust().use(&c)
	if c.pin != "" || c.auth != (credentials{}) {
		t.Fatal("saved trust was used for a different target")
	}
}

func TestPinnedIdentity(t *testing.T) {
	t.Setenv("TCP_BOOST_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	cert, err := serverIdentity()
	if err != nil {
		t.Fatal(err)
	}
	again, err := serverIdentity()
	if err != nil || !bytes.Equal(cert.Certificate[0], again.Certificate[0]) {
		t.Fatal("identity changed between runs")
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"protocol": "tcp-boost/1", "control": true})
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	config := defaultTest()
	config.mode, config.target = "dual", server.URL
	config.pin = fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))
	if err := newMeasurement(config).probe(t.Context()); err != nil {
		t.Fatal(err)
	}
	config.pin = strings.Repeat("00", 32)
	if err := newMeasurement(config).probe(t.Context()); err == nil {
		t.Fatal("accepted a wrong pin")
	}
}

func TestLocalDownloadUsesSystemNetwork(t *testing.T) {
	t.Setenv("TCP_BOOST_SECRET", "")
	t.Setenv("TCP_BOOST_STATE_DIR", t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.URL.Query().Get("bytes") != "1024" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected download request")
		}
		io.WriteString(w, strings.Repeat("x", 1024))
	}))
	defer server.Close()
	config := defaultTest()
	config.target, config.size, config.interval = server.URL+"/?bytes=1024", 1024, 0
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	out, err := executeTest(t.Context(), config, func(string) {})
	if err != nil || len(out.Samples) != 3 || out.Samples[0].Bytes != 1024 || out.Samples[0].Outer == "" {
		t.Fatalf("local download failed: %+v %v", out, err)
	}
}

func TestTUIAppliedState(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	saved := report{Conclusion: "已应用", RestorePoint: "example", Changes: []settingPlan{
		{Device: "remote", Path: "/etc/sysctl.d/99-tcp-boost-tcp_wmem.conf", After: "4096 65536 8388608"},
	}}
	state := tuiState{config: defaultTest()}
	state.finish(tuiResult{report: saved})
	if state.tab != statusStep || state.failed {
		t.Fatal("applying did not open the saved status")
	}
	restarted := tuiState{config: defaultTest()}
	restarted.loadApplied()
	if restarted.tab != statusStep || restarted.applied.RestorePoint != saved.RestorePoint ||
		!strings.Contains(restarted.frame(80, 24), "重新检测") {
		t.Fatal("startup did not recover the successful application")
	}
	restarted.key(t.Context(), "enter", nil, nil)
	if restarted.tab != setupStep {
		t.Fatal("recheck did not restart setup")
	}
}

func TestTUILastTestOpensStatus(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	state := tuiState{config: defaultTest()}
	state.loadLastTest()
	if state.tab != setupStep {
		t.Fatal("a fresh run should open the wizard")
	}
	out := report{Target: "https://example.test/file", Samples: []sample{{Group: "A", Direction: "download", Round: 1}}}
	if err := saveStateReport("last-test.json", out); err != nil {
		t.Fatal(err)
	}
	state.loadLastTest()
	frame := state.frame(80, 24)
	if state.tab != statusStep || !strings.Contains(frame, "重新检测") || strings.Contains(frame, "1 准备") {
		t.Fatal("a recorded test should open the separate status view")
	}
}

func TestTUIMouseAndConfirmation(t *testing.T) {
	t.Setenv("COLORTERM", "truecolor")
	t.Setenv("NO_COLOR", "")
	state := tuiState{config: defaultTest(), listen: "127.0.0.1:9876"}
	state.config.auth = credentials{strings.Repeat("a", 24), strings.Repeat("b", 24)}
	click := func(key string, width int) {
		t.Helper()
		state.frame(width, 12)
		for _, hit := range state.targets {
			if hit.key == key {
				state.key(t.Context(), fmt.Sprintf("mouse:%d:%d", hit.right, hit.row), nil, nil)
				return
			}
		}
		t.Fatalf("missing control %s", key)
	}
	if frame := state.frame(80, 24); !strings.Contains(frame, "\x1b[38;2;137;180;250m") {
		t.Fatal("missing blue accent")
	}
	t.Setenv("NO_COLOR", "1")
	if frame := state.frame(80, 24); strings.Contains(frame, "\x1b[38;") || !strings.Contains(frame, "●") {
		t.Fatal("colorless frame lost selection or emitted color")
	}
	if !strings.Contains(state.frame(80, 24), "下一步") || strings.Contains(state.frame(80, 24), defaultDownload) {
		t.Fatal("local setup should offer Next without showing its download URL")
	}
	state.setMode("dual")
	state.config.target = "https://127.0.0.1:8444"
	click("field:1", 26)
	if !state.edit {
		t.Fatal("mouse did not enter the controlled endpoint field")
	}
	state.key(t.Context(), "text:x", nil, nil)
	decoder := terminalInput{pending: []byte("\x1b[27;1u")}
	state.key(t.Context(), decoder.next(false), nil, nil)
	if state.config.target != "https://127.0.0.1:8444" || state.edit {
		t.Fatal("Escape did not discard input")
	}
	click("field:1", 26)
	state.key(t.Context(), "backspace", nil, nil)
	state.key(t.Context(), "text:7", nil, nil)
	state.key(t.Context(), "enter", nil, nil)
	if state.config.target != "https://127.0.0.1:8447" || state.edit {
		t.Fatal("Enter did not save input")
	}
	if !strings.Contains(state.frame(80, 24), "连接对端") {
		t.Fatal("valid endpoint did not unlock connection")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	state.busy, state.cancel, state.tab = true, cancel, testStep
	click("interrupt", 26)
	if ctx.Err() != context.Canceled {
		t.Fatal("mouse did not cancel the running task")
	}
	state.busy = false
	state.tab = reportStep
	state.result.Conclusion = "Test complete"
	state.result.Changes = []settingPlan{{Path: "/etc/sysctl.d/tcp-boost.conf", Before: "cubic", After: "bbr"}}
	click("result:apply", 26)
	if !state.confirm || state.confirmAction {
		t.Fatal("confirmation did not default to cancel")
	}
	state.key(t.Context(), "enter", nil, nil)
	if state.confirm || state.busy {
		t.Fatal("default button started apply")
	}
	click("result:apply", 80)
	state.key(t.Context(), "tab", nil, nil)
	if !state.confirmAction {
		t.Fatal("Tab did not focus apply")
	}
	click("confirm:cancel", 80)
	if state.confirm || state.busy || state.resultAction != 0 {
		t.Fatal("mouse cancel did not restore the originating control")
	}
}

func TestTUIDualNextRequiresConnection(t *testing.T) {
	state := tuiState{config: defaultTest()}
	state.config.mode, state.config.target = "dual", "https://127.0.0.1:9876"
	state.config.auth = credentials{strings.Repeat("a", 24), strings.Repeat("b", 24)}
	state.config.pin = strings.Repeat("a", 64)
	if _, key := state.setupAction(); key != "setup:connect" {
		t.Fatal("setup should offer connection before Next")
	}
	state.key(t.Context(), "setup:next", nil, nil)
	if state.tab != setupStep || state.busy {
		t.Fatal("Next bypassed the connection step")
	}
	state.connecting, state.busy = true, true
	state.finish(tuiResult{err: fmt.Errorf("peer unavailable")})
	if !state.failed || state.tab != setupStep || !strings.Contains(state.frame(80, 24), "重试连接") {
		t.Fatal("connection failure did not leave an editable setup")
	}
	state.connecting, state.busy = true, true
	state.finish(tuiResult{config: state.config})
	if _, key := state.setupAction(); key != "setup:next" {
		t.Fatal("successful connection did not unlock Next")
	}
	state.config.target = "https://127.0.0.1:9878"
	if _, key := state.setupAction(); key != "setup:connect" {
		t.Fatal("a different address reused the previous connection")
	}
	state.tab = reportStep
	state.key(t.Context(), "escape", nil, nil)
	if state.tab != setupStep {
		t.Fatal("Escape did not return to setup from the report")
	}
}

func TestTerminalMouseInput(t *testing.T) {
	d := terminalInput{pending: []byte("\x1b[<0;12;")}
	if got := d.next(false); got != "" {
		t.Fatalf("incomplete click returned %q", got)
	}
	d.pending = append(d.pending, []byte("4M\x1b[<0;12;4m\x1b[<0;0;4M\x1b[<68;12;4M\x1b[<65;12;4M")...)
	for _, want := range []string{"mouse:12:4", "up", "down", ""} {
		if got := d.next(false); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestTerminalEscapeInput(t *testing.T) {
	decoder := terminalInput{pending: []byte("\x1b")}
	if decoder.next(false) != "" || decoder.next(true) != "escape" {
		t.Fatal("standalone Escape must arrive after the sequence timeout")
	}
	decoder.pending = []byte("\x1b\x1b[27u\x1b[27;1:3u\x1b[27;1;27~")
	for _, want := range []string{"escape", "escape", "escape", ""} {
		if got := decoder.next(false); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestInterruptedSQMInstallRecognizesOnlyPackageDefault(t *testing.T) {
	hash := "60e04dc9ff768497b602b478a55e860915b46c3751c0d994dfc2ffc69f58df64"
	manifest := []byte("sha256-160:60e04dc9ff768497b602b478a55e860915b46c37  etc/config/sqm\n")
	if !matchesSQMAPKManifest(manifest, hash) {
		t.Fatal("package default was not recognized")
	}
	if matchesSQMAPKManifest(manifest, "f"+hash[1:]) ||
		matchesSQMAPKManifest(bytes.ReplaceAll(manifest, []byte("config/sqm"), []byte("config/other")), hash) {
		t.Fatal("unrelated configuration was accepted")
	}
}

func TestSQMRatesAndOptIn(t *testing.T) {
	s := tuiState{config: defaultTest()}
	s.setMode("dual")
	if len(s.activeFields()) != 2 {
		t.Fatal("SQM should not add a field until selected")
	}
	s.key(t.Context(), "text:s", nil, nil)
	if !s.edit || len(s.activeFields()) != 3 {
		t.Fatal("SQM rate field did not open")
	}
	for _, value := range []string{"90000", "90000/0", "0/45000", "90000/45000/1", "10000001/1"} {
		if _, err := canonicalSQMRates(value, "/"); err == nil {
			t.Fatalf("accepted invalid SQM rates %q", value)
		}
	}
	if rates, err := canonicalSQMRates("90000/45000", "/"); err != nil || rates != "90000:45000" {
		t.Fatalf("rate conversion: %q %v", rates, err)
	}
}

func TestEndpointProtectsAndCountsTransfers(t *testing.T) {
	e := endpoint{token: "test-token", data: makePayload()}
	h := e.authorize(e.transfer)
	for _, tc := range []struct {
		method, body string
		auth         bool
		status       int
	}{
		{"GET", "", false, 401},
		{"GET", "", true, 200},
		{"POST", "test", true, 200},
		{"POST", "shorter than requested?", true, 400},
	} {
		req := httptest.NewRequest(tc.method, "/v1/transfer?bytes=4", strings.NewReader(tc.body))
		if tc.auth {
			req.Header.Set("Authorization", "Bearer test-token")
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("%s %q: HTTP %d, want %d", tc.method, tc.body, rec.Code, tc.status)
		}
		if tc.status == 200 && tc.method == http.MethodGet && !bytes.Equal(rec.Body.Bytes(), e.data[:4]) {
			t.Fatal("incorrect download bytes")
		}
		if tc.status == 200 && tc.method == http.MethodPost {
			var result transferResult
			if err := json.NewDecoder(rec.Body).Decode(&result); err != nil || result.Bytes != 4 {
				t.Fatalf("incorrect upload result: %+v, %v", result, err)
			}
		}
	}
}

func TestHistoricalComparisons(t *testing.T) {
	positive := compareGroups([]float64{89, 90, 93}, []float64{164, 165, 167}, []float64{89, 90, 91})
	if !strings.HasPrefix(positive, "repeatable throughput gain") {
		t.Fatal(positive)
	}
	negative := compareGroups([]float64{329, 350, 364}, []float64{419, 341, 380}, []float64{329, 353, 356})
	if negative != "gain not reproduced; keep original" {
		t.Fatal(negative)
	}
	drift := compareGroups([]float64{89, 90, 93}, []float64{164, 165, 167}, []float64{100, 120, 130})
	if drift != "baseline drift; keep original" {
		t.Fatal(drift)
	}
	if compareGroups([]float64{89, 90}, nil, nil) != "incomplete comparison" {
		t.Fatal("accepted incomplete comparison")
	}
}

func TestBufferCandidatePreservesFirstTwoValues(t *testing.T) {
	if got, err := bufferCandidate("4096 16384 16777216", 32); err != nil || got != "4096 16384 33554432" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, mib := range []int{0, 8, 16, 65} {
		if _, err := bufferCandidate("4096 16384 16777216", mib); err == nil {
			t.Fatalf("accepted %d MiB", mib)
		}
	}
}

func TestTerminalInputSeparatesPasteAndCommands(t *testing.T) {
	d := terminalInput{pending: []byte("\x1b[20")}
	if key := d.next(false); key != "" {
		t.Fatal(key)
	}
	d.pending = append(d.pending, []byte("0~节点1y\n\x1b[20")...)
	if key := d.next(false); key != "" {
		t.Fatal(key)
	}
	d.pending = append(d.pending, []byte("1~q")...)
	if key := d.next(false); key != "paste:节点1y" {
		t.Fatalf("unexpected paste key %q", key)
	}
	if key := d.next(false); key != "text:q" {
		t.Fatalf("unexpected following key %q", key)
	}
	d.pending = []byte("\x1b]0;y\r\x1b\\\x1b[1;5A\x1bOB")
	if key := d.next(false); key != "down" {
		t.Fatalf("unexpected output from control sequences %q", key)
	}
	d.pending = []byte(pasteStart + strings.Repeat("y", inputLimit+1) + pasteEnd)
	if key := d.next(false); key != "paste-too-long" {
		t.Fatalf("oversized paste returned %q", key)
	}
}

func TestManualComparisonValidatesConditions(t *testing.T) {
	var inputs [3]report
	for group, speed := range []float64{100, 200, 101} {
		inputs[group] = report{Target: "http://127.0.0.1:9876", Direction: "download", Bytes: 4096, Timeout: "1m0s", Interval: "1s"}
		for round := 1; round <= 3; round++ {
			inputs[group].Samples = append(inputs[group].Samples, sample{Group: "A", Direction: "download", Round: round, Bytes: 4096, Seconds: 1, Mbps: speed, Outer: fmt.Sprintf("%d-%d", group, round)})
		}
	}
	out, err := compareManual(inputs)
	if err != nil || !strings.HasPrefix(out.Conclusion, "repeatable throughput gain") || len(out.Samples) != 9 ||
		out.Transport != "tcp" || out.Criteria == nil || !out.Criteria.RequireDisjointThroughput || out.Recommendation != nil {
		t.Fatalf("unexpected comparison: %+v, %v", out, err)
	}
	inputs[2].Samples[0].Outer = ""
	out, err = compareManual(inputs)
	if err != nil || out.Transport != "unknown" || !strings.Contains(out.Conclusion, "outer TCP not independently verified") {
		t.Fatalf("expected an outer path limitation: %+v, %v", out, err)
	}
	inputs[2].Bytes++
	if _, err := compareManual(inputs); err == nil {
		t.Fatal("accepted a different recovery transfer size")
	}
}

func TestSocketStatsWithoutSS(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sender, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	stats := socketTCPStats(sender.LocalAddr().(*net.TCPAddr).AddrPort(), sender.RemoteAddr().(*net.TCPAddr).AddrPort())
	if stats == nil || stats.Algorithm == "" || stats.RTT == nil || stats.Retransmissions == nil || stats.SendBuffer == 0 {
		t.Fatalf("incomplete diagnostics: %+v", stats)
	}
	if got := socketTCPStats(sender.LocalAddr().(*net.TCPAddr).AddrPort(), netip.MustParseAddrPort("127.0.0.1:1")); got != nil {
		t.Fatalf("unexpected data for a different socket: %+v", got)
	}
}
