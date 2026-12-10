package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/rivo/uniseg"
	"golang.org/x/sys/unix"
)

func interactiveTerminal() bool {
	_, in := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	_, out := unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS)
	return in == nil && out == nil && !strings.EqualFold(os.Getenv("TERM"), "dumb")
}

type tuiField struct {
	name  string
	value *string
}

type tuiResult struct {
	report              report
	err                 error
	config              testConfig
	restoredEnvironment bool
}

type tuiState struct {
	config             testConfig
	tab, focus         int
	edit               bool
	editBefore         string
	showSQM            bool
	confirm            bool
	confirmAction      bool
	restoring          bool
	restoreEnvironment bool
	resultAction       int

	busy         bool
	exit         bool
	status       string
	failed       bool
	listen       string
	peerTarget   string
	waiting      bool
	connecting   bool
	pairRequests chan pairingRequest
	pair         pairingRequest
	connected    testConfig
	lastTest     testConfig
	applied      report
	environment  report

	result       report
	cancel       context.CancelFunc
	scroll       int
	reportScroll int
	targets      []tuiHit
}

const (
	setupStep = iota
	testStep
	reportStep
	statusStep
)

func runTUI(ctx context.Context) error {
	if err := requireSupportedOS(); err != nil {
		return err
	}
	fd := int(os.Stdin.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return err
	}
	raw := *original
	raw.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG | unix.IEXTEN
	raw.Iflag &^= unix.IXON | unix.ICRNL
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return err
	}
	defer func() {
		fmt.Print("\x1b[0m\x1b[?1006l\x1b[?1000l\x1b[?2004l\x1b[?25h\x1b[?1049l")
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, original)
	}()
	fmt.Print("\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[?1000h\x1b[?1006h")
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	state := tuiState{config: defaultTest(), status: "就绪", listen: listenAddress()}
	state.peerTarget = setting("TCP_BOOST_PEER", "peer-url")
	if state.peerTarget == "" {
		state.peerTarget = loadPeerTrust().Target
	}
	state.pairRequests = make(chan pairingRequest)
	state.config.output, _ = stateReportPath("report.json")
	state.loadApplied()
	state.loadLastTest()
	state.environment = state.readStateReport("environment-applied.json")
	if state.tab == setupStep && state.environment.RestorePoint != "" {
		state.tab, state.status = statusStep, "环境已准备"
	}
	keys := make(chan string)
	go readKeys(ctx, fd, keys)
	resize := make(chan os.Signal, 1)
	signal.Notify(resize, syscall.SIGWINCH)
	defer signal.Stop(resize)
	progress, done := make(chan string), make(chan tuiResult, 1)
	for {
		state.draw()
		select {
		case <-ctx.Done():
			if state.busy {
				state.cancel()
				state.finish(<-done)
			}
			return ctx.Err()
		case key := <-keys:
			if state.key(ctx, key, progress, done) {
				return nil
			}
		case value := <-progress:
			state.status = value
			state.failed = false
		case value := <-done:
			state.finish(value)
			if state.exit {
				return value.err
			}
		case request := <-state.pairRequests:
			state.pair = request
		case <-state.pair.done:
			state.pair = pairingRequest{}
		case <-resize:
		}
	}
}

func (s *tuiState) finish(value tuiResult) {
	s.pair = pairingRequest{}
	s.failed = value.err != nil && !errors.Is(value.err, context.Canceled)
	if s.connecting {
		s.connecting, s.busy = false, false
		if value.err == nil {
			s.connected, s.status = value.config, "对端已连接"
		} else if errors.Is(value.err, context.Canceled) {
			s.status = "已取消连接"
		} else {
			s.lastTest.auth = credentials{}
			s.status = value.err.Error()
		}
		return
	}
	if s.waiting {
		s.waiting = false
		s.busy, s.tab, s.status = false, setupStep, "已停止联调"
		if value.err != nil && !errors.Is(value.err, context.Canceled) {
			s.status = value.err.Error()
		}
		return
	}
	if errors.Is(value.err, errPreparationRequired) {
		s.busy, s.tab, s.failed = false, setupStep, false
		s.result, s.status = value.report, ""
		s.confirm, s.confirmAction, s.scroll = true, false, 0
		return
	}
	s.environment = s.readStateReport("environment-applied.json")
	if value.err != nil && !hasTestData(value.report) && value.report.RestorePoint == "" &&
		(value.config.target != "" || value.report.Conclusion == "Endpoint unavailable") {
		s.busy, s.tab, s.connected = false, setupStep, testConfig{}
		s.status = value.err.Error()
		if s.config.mode == "dual" {
			s.status = "联调未开始 · " + s.status
		}
		return
	}
	s.busy, s.result, s.tab = false, value.report, reportStep
	s.status = value.report.Conclusion
	if value.config.target != "" {
		s.lastTest = value.config
		if hasTestData(value.report) {
			if err := saveStateReport("last-test.json", value.report); err != nil {
				s.status, s.failed = "检测记录保存失败 · "+err.Error(), true
			}
		}
	}
	s.scroll = 0
	s.resultAction = 0
	if s.config.output != "" {
		if err := saveStateReport("report.json", value.report); err != nil {
			s.status, s.failed = err.Error(), true
		}
	}
	switch value.report.Conclusion {
	case "已应用":
		s.applied, s.tab = value.report, statusStep
		if err := s.saveApplied(); err != nil {
			s.status, s.failed = "已应用，状态保存失败 · "+err.Error(), true
		}
	case "已还原":
		var err error
		if value.restoredEnvironment {
			s.environment = report{}
			err = saveStateReport("environment-applied.json", s.environment)
		} else {
			s.applied = report{}
			err = s.saveApplied()
		}
		if err != nil {
			s.status, s.failed = "已还原，状态保存失败 · "+err.Error(), true
		}
	}
	if value.err != nil && (!errors.Is(value.err, context.Canceled) || s.status == "") {
		s.status = value.err.Error()
		if errors.Is(value.err, errTestUnauthorized) && s.config.mode == "dual" {
			s.status = "联调密钥不匹配"
		}
	}
}

var tuiModes = []string{"local", "dual", "wait"}
var tuiModeLabels = map[string]string{"local": "仅本机", "dual": "控制端", "wait": "受控端"}
var tuiDirections = []string{"both", "download", "upload"}

func (s *tuiState) canApply() bool {
	return s.result.Conclusion == "Test complete" && len(s.result.Changes) > 0 && s.result.RestorePoint == ""
}

func (s *tuiState) resultActions() []tuiCell {
	actions := []tuiCell{{label: "重新检测", key: "result:again"}}
	if s.tab == reportStep && s.canApply() {
		apply := tuiCell{label: "应用设置", key: "result:apply"}
		if s.failed {
			actions = append(actions, apply)
		} else {
			actions = []tuiCell{apply, actions[0]}
		}
	}
	if s.applied.RestorePoint != "" {
		actions = append(actions, tuiCell{label: "还原设置", key: "result:restore"})
	} else if s.environment.RestorePoint != "" {
		actions = append(actions, tuiCell{label: "还原测速环境", key: "result:restore-environment"})
	}
	return actions
}

func (s *tuiState) setupError() error {
	if s.config.mode == "wait" {
		addr, err := netip.ParseAddrPort(s.listen)
		if err != nil || addr.Port() == 0 || addr.Addr().IsMulticast() {
			return errors.New("请输入监听地址和端口")
		}
		return nil
	}
	if s.config.target == "" {
		return errors.New("输入测速地址")
	}
	return s.config.validateInputs()

}

func (s *tuiState) setMode(mode string) {
	if s.config.mode == mode {
		return
	}
	switch s.config.mode {
	case "dual":
		s.peerTarget = s.config.target
	}
	s.config.mode, s.focus, s.status, s.failed = mode, 0, "", false
	s.connected = testConfig{}
	switch mode {
	case "local":
		s.config.target, s.config.direction = defaultDownload, "download"
		if !s.canEditSQM() {
			s.config.sqmRates, s.showSQM = "", false
		}
	case "dual":
		s.config.target, s.config.direction = s.peerTarget, "both"
	}
}

func (s *tuiState) connectedTo(config testConfig) bool {
	c := s.connected
	return c.mode == "dual" && config.mode == c.mode && c.target == config.target
}

func (s *tuiState) setupAction() (string, string) {
	if s.setupError() != nil {
		return "", ""
	}
	if s.config.mode == "dual" && !s.connectedTo(s.config) {
		if s.failed {
			return "重试连接", "setup:connect"
		}
		return "连接对端", "setup:connect"
	}
	if s.config.mode == "wait" {
		if s.failed {
			return "重试监听", "setup:next"
		}
		return "开始等待", "setup:next"
	}
	return "下一步", "setup:next"
}

func (s *tuiState) activeFields() []tuiField {
	var fields []tuiField
	if s.config.mode == "dual" {
		fields = append(fields, tuiField{"受控端地址", &s.config.target}, tuiField{"方向", &s.config.direction})
	}
	if s.showSQM && s.canEditSQM() {
		fields = append(fields, tuiField{"SQM 下/上 kbit/s", &s.config.sqmRates})
	}
	return fields
}

func (s *tuiState) canEditSQM() bool {
	return s.config.mode == "dual" || s.config.mode == "local" && requireOS("openwrt") == nil
}

func stateDirectory() (string, error) {
	if dir := os.Getenv("TCP_BOOST_STATE_DIR"); dir != "" {
		if !filepath.IsAbs(dir) {
			return "", errors.New("TCP_BOOST_STATE_DIR must be absolute")
		}
		return dir, nil
	}
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" || !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "tcp-boost"), nil
}

func stateReportPath(name string) (string, error) {
	dir, err := stateDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func (s *tuiState) readStateReport(name string) report {
	path, err := stateReportPath(name)
	if err != nil {
		return report{}
	}
	file, err := os.Open(path)
	if err != nil {
		return report{}
	}
	defer file.Close()
	var out report
	if json.NewDecoder(io.LimitReader(file, 1<<20)).Decode(&out) != nil {
		return report{}
	}
	return out
}

func hasTestData(out report) bool {
	return slices.ContainsFunc(out.Samples, func(row sample) bool { return row.Group == "A" })
}

func (s *tuiState) loadLastTest() {
	last := s.readStateReport("last-test.json")
	if !hasTestData(last) {
		return
	}
	s.result, s.tab = last, statusStep
	if s.status == "就绪" || s.status == "" {
		s.status = "上次检测"
	}
}

func (s *tuiState) loadApplied() {
	saved := s.readStateReport("applied.json")
	if saved.Conclusion != "已应用" || saved.RestorePoint == "" || len(saved.Changes) == 0 {
		return
	}
	for _, change := range saved.Changes {
		if change.Device == "local" {
			current, err := inspectSetting(change.Key)
			hash := fmt.Sprintf("%x", sha256.Sum256(settingContents(change)))
			if err != nil || current.Plan.Path != change.Path || current.Plan.Before != change.After || current.Plan.FileHash != hash {
				s.result, s.tab, s.status = saved, statusStep, "本机设置已变化，请重新检测"
				return
			}
		}
	}
	s.applied, s.result, s.tab = saved, saved, statusStep
	s.status = "上次已应用"
}

func (s *tuiState) saveApplied() error {
	if s.applied.RestorePoint == "" {
		path, err := stateReportPath("applied.json")
		if err != nil {
			return err
		}
		err = os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return saveStateReport("applied.json", s.applied)
}

func saveStateReport(name string, out report) error {
	path, err := stateReportPath(name)
	if err != nil {
		return err
	}
	if err := ensureStateDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return atomicFile(path, append(data, '\n'), 0600)
}

func readKeys(ctx context.Context, fd int, keys chan<- string) {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var decoder terminalInput
	buf := make([]byte, 32)
	send := func(value string) bool {
		select {
		case keys <- value:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for ctx.Err() == nil {
		count, err := unix.Poll(poll, 50)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			send("interrupt")
			return
		}
		if count != 0 {
			if poll[0].Revents&unix.POLLIN == 0 {
				send("interrupt")
				return
			}
			n, err := unix.Read(fd, buf)
			if n <= 0 || err != nil {
				send("interrupt")
				return
			}
			decoder.pending = append(decoder.pending, buf[:n]...)
		}
		for key := decoder.next(count == 0); key != ""; key = decoder.next(count == 0) {
			if !send(key) {
				return
			}
		}
	}
}

func (s *tuiState) key(ctx context.Context, key string, progress chan<- string, done chan<- tuiResult) bool {
	if key == "interrupt" {
		if s.busy {
			s.cancel()
			s.status = "正在取消"
			return false
		}
		return true
	}
	if point, ok := strings.CutPrefix(key, "mouse:"); ok {
		col, row, _ := strings.Cut(point, ":")
		x, _ := strconv.Atoi(col)
		y, _ := strconv.Atoi(row)
		for _, hit := range s.targets {
			if hit.row == y && x >= hit.left && x <= hit.right {
				if s.edit && hit.key == fmt.Sprintf("field:%d", s.focus) {
					return false
				}
				if s.edit {
					*s.activeFields()[s.focus-1].value = s.editBefore
					s.edit = false
				}
				return s.key(ctx, hit.key, progress, done)
			}
		}
		return false
	}
	if s.edit {
		field := s.activeFields()[s.focus-1].value
		switch key {
		case "enter":
			if *field != s.editBefore {
				s.connected, s.status, s.failed = testConfig{}, "", false
			}
			s.edit = false
		case "escape":
			*field = s.editBefore
			s.edit = false
		case "backspace":
			g := uniseg.NewGraphemes(*field)
			for g.Next() {
				from, to := g.Positions()
				if to == len(*field) {
					*field = (*field)[:from]
					break
				}
			}
		default:
			value, plain := strings.CutPrefix(key, "text:")
			if !plain {
				value, plain = strings.CutPrefix(key, "paste:")
			}
			if key == "paste-too-long" || plain && len(*field)+len(value) > inputLimit {
				s.status, s.failed = "输入过长", true
			} else if plain {
				*field += value
			}
		}
		return false
	}
	if s.confirm {
		if key == "enter" {
			key = "confirm:cancel"
			if s.confirmAction {
				key = "confirm:apply"
			}
		}
		switch key {
		case "tab", "backtab":
			s.confirmAction = !s.confirmAction
		case "left":
			s.confirmAction = false
		case "right":
			s.confirmAction = true
		case "up":
			s.scroll = max(0, s.scroll-1)
		case "down":
			s.scroll++
		case "escape", "confirm:cancel":
			s.confirm, s.restoring, s.restoreEnvironment = false, false, false
			s.scroll = s.reportScroll
		case "confirm:apply":
			s.confirm = false
			if s.restoring {
				s.restoring = false
				s.startRestore(ctx, done)
			} else if s.tab == setupStep && s.result.Conclusion == "Preparation required" {
				s.startTest(ctx, progress, done, s.result.Changes)
			} else {
				s.startApply(ctx, progress, done)
			}
		}
		return false
	}
	if key == "text:q" {
		s.exit = s.busy
		if s.busy {
			s.cancel()
		}
		return !s.busy
	}
	if s.busy {
		switch key {
		case "pair:approve", "text:y":
			if s.pair.approve != nil {
				select {
				case s.pair.approve <- struct{}{}:
					s.pair = pairingRequest{}
				default:
				}
			}
		case "escape":
			s.cancel()
			s.status = "正在取消"
		case "enter":
			return s.key(ctx, "escape", progress, done)
		}
		return false
	}
	if s.tab == reportStep || s.tab == statusStep {
		actions := s.resultActions()
		switch key {
		case "left", "backtab":
			s.resultAction = max(0, s.resultAction-1)
		case "right", "tab":
			s.resultAction = min(len(actions)-1, s.resultAction+1)
		case "up":
			s.scroll = max(0, s.scroll-1)
		case "down":
			s.scroll++
		case "enter":
			return s.key(ctx, actions[min(s.resultAction, len(actions)-1)].key, progress, done)
		case "result:apply", "result:restore", "result:restore-environment":
			s.reportScroll = s.scroll
			s.confirm, s.confirmAction, s.restoring, s.scroll = true, false, key != "result:apply", 0
			s.restoreEnvironment = key == "result:restore-environment"
		case "escape":
			if s.tab == reportStep {
				return s.key(ctx, "result:again", progress, done)
			}
		case "result:again":
			s.tab, s.focus, s.scroll, s.status, s.failed = setupStep, 0, 0, "", false
		}
		return false
	}
	fields := s.activeFields()
	next := len(fields) + 1
	switch key {
	case "text:s", "setup:sqm":
		if s.canEditSQM() {
			s.showSQM = true
			s.focus = len(s.activeFields())
			s.edit, s.editBefore = true, s.config.sqmRates
		}
	case "up", "backtab":
		s.focus = max(0, s.focus-1)
	case "down", "tab":
		last := len(fields)
		if s.setupError() == nil {
			last = next
		}
		s.focus = min(last, s.focus+1)
	case "setup:connect", "setup:next":
		if _, active := s.setupAction(); active == key {
			if key == "setup:connect" {
				s.connectPeer(ctx, progress, done)
				return false
			}
			if s.config.mode == "wait" {
				s.startWait(ctx, progress, done)
			} else {
				s.start(ctx, progress, done)
			}
		}
	case "enter", "left", "right":
		step := 1
		if key == "left" {
			step = -1
		}
		switch {
		case s.focus == next && key == "enter":
			_, action := s.setupAction()
			return s.key(ctx, action, progress, done)
		case s.focus == 0 && key == "enter":
			if s.config.mode == "wait" {
				s.startWait(ctx, progress, done)
			} else {
				s.focus = 1
			}
		case s.focus == 0:
			index := slices.Index(tuiModes, s.config.mode)
			s.setMode(tuiModes[(index+step+len(tuiModes))%len(tuiModes)])
		case s.focus < next && fields[s.focus-1].value == &s.config.direction:
			index := slices.Index(tuiDirections, s.config.direction)
			s.config.direction = tuiDirections[(index+step+len(tuiDirections))%len(tuiDirections)]
		case s.focus < next && key == "enter":
			return s.key(ctx, fmt.Sprintf("field:%d", s.focus), progress, done)
		}
	default:
		if value, ok := strings.CutPrefix(key, "field:"); ok {
			index, err := strconv.Atoi(value)
			if err == nil && index > 0 && index <= len(fields) {
				s.focus = index
				s.edit, s.editBefore = true, *fields[index-1].value
			}
		} else if value, ok := strings.CutPrefix(key, "mode:"); ok && slices.Contains(tuiModes, value) {
			s.setMode(value)
			s.focus = 0
			if value == "wait" {
				s.startWait(ctx, progress, done)
			}
		} else if value, ok := strings.CutPrefix(key, "direction:"); ok && s.config.mode == "dual" && slices.Contains(tuiDirections, value) {
			s.config.direction, s.focus = value, 2
		}
	}
	return false
}

func (s *tuiState) connectPeer(ctx context.Context, progress chan<- string, done chan<- tuiResult) {
	ctx, cancel := context.WithCancel(ctx)
	s.connecting, s.busy, s.cancel, s.status, s.failed = true, true, cancel, "等待对端启动", false
	config := s.config
	loadPeerTrust().use(&config)
	requests := s.pairRequests
	go func() {
		defer cancel()
		wait, stop := context.WithTimeout(ctx, 90*time.Second)
		defer stop()
		var peer peerTrust
		var err error
		for {
			if config.pin == "" {
				peer, err = pairPeer(wait, config.target, requests)
				if err == nil {
					peer.use(&config)
				}
			}
			if err == nil || config.pin != "" {
				err = newMeasurement(config).probe(wait)
			}
			var network *net.OpError
			if err == nil || wait.Err() != nil || !(errors.As(err, &network) || errors.Is(err, context.DeadlineExceeded)) {
				break
			}
			select {
			case <-wait.Done():
				err = wait.Err()
			case <-time.After(time.Second):
				continue
			}
			break
		}
		if err == nil && peer.Pin != "" {
			err = peer.save()
		}
		if err != nil && ctx.Err() == nil {
			err = fmt.Errorf("测速服务连接失败 · %w", err)
		}
		done <- tuiResult{config: config, err: err}
	}()
}

func (s *tuiState) startWait(ctx context.Context, progress chan<- string, done chan<- tuiResult) {
	if err := s.setupError(); err != nil {
		s.status, s.failed = err.Error(), true
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	s.busy, s.cancel, s.status, s.failed, s.tab = true, cancel, "正在启动", false, testStep
	s.waiting = true
	auth := environmentCredentials()
	requests := s.pairRequests
	listen := s.listen
	go func() {
		defer cancel()
		err := serveWithPairing(ctx, []string{"--control", "--listen", listen}, auth, requests, func(message string) {
			select {
			case progress <- message:
			case <-ctx.Done():
			}
		})
		done <- tuiResult{err: err}
	}()
}

func (s *tuiState) startRestore(ctx context.Context, done chan<- tuiResult) {
	ctx, cancel := context.WithCancel(ctx)
	s.busy, s.cancel, s.status, s.failed, s.tab = true, cancel, "正在还原", false, testStep
	out := s.applied
	environment := s.restoreEnvironment
	s.restoreEnvironment = false
	if environment {
		out = s.environment
	}
	go func() {
		defer cancel()
		err := restoreAppliedReport(ctx, out, defaultTest())
		if err == nil {
			out.Conclusion = "已还原"
		}
		done <- tuiResult{report: out, err: err, restoredEnvironment: environment}
	}()
}

func (s *tuiState) startApply(ctx context.Context, progress chan<- string, done chan<- tuiResult) {
	ctx, cancel := context.WithCancel(ctx)
	s.busy, s.cancel, s.status, s.failed, s.tab = true, cancel, "正在应用", false, testStep
	out := s.result
	config := s.lastTest
	go func() {
		defer cancel()
		out, err := applyAndRetest(ctx, out, config, func(message string) {
			select {
			case progress <- message:
			case <-ctx.Done():
			}
		})
		done <- tuiResult{report: out, err: err}
	}()
}

func (s *tuiState) start(ctx context.Context, progress chan<- string, done chan<- tuiResult) {
	s.startTest(ctx, progress, done, nil)
}

func (s *tuiState) startTest(ctx context.Context, progress chan<- string, done chan<- tuiResult, preparation []settingPlan) {
	config := s.config
	config.prepare, config.confirmedPreparation = preparation != nil, preparation
	if config.mode == "dual" {
		if !s.connectedTo(config) {
			return
		}
		config.auth, config.pin = s.connected.auth, s.connected.pin
	}
	ctx, cancel := context.WithCancel(ctx)
	s.busy, s.cancel, s.status, s.failed, s.tab = true, cancel, "正在测试", false, testStep
	go func() {
		defer cancel()
		notify := func(message string) {
			select {
			case progress <- message:
			case <-ctx.Done():
			}
		}
		out, err := runPreparedTest(ctx, config, notify)
		if errors.Is(err, errTestUnauthorized) {
			config.auth = credentials{}
		}
		done <- tuiResult{report: out, err: err, config: config}
	}()
}

func clipLine(line string, width int) string {
	line = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, line)
	g := uniseg.NewGraphemes(line)
	for g.Next() {
		start, _ := g.Positions()
		width -= g.Width()
		if width < 0 {
			return line[:start]
		}
	}
	return line
}
