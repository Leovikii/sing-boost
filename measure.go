package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type testConfig struct {
	auth                           credentials
	target, pin, direction, output string
	size                           int64
	timeout, interval              time.Duration
	json                           bool
	prepare                        bool
	confirmedPreparation           []settingPlan
	sqmRates                       string
	mode                           string
}

type transferResult struct {
	Bytes int64     `json:"bytes"`
	TCP   *tcpStats `json:"tcp,omitempty"`
}

type sample struct {
	Group      string    `json:"group"`
	Direction  string    `json:"direction"`
	Round      int       `json:"round"`
	Bytes      int64     `json:"bytes"`
	Seconds    float64   `json:"seconds"`
	Mbps       float64   `json:"mbps"`
	Outer      string    `json:"outer_tcp,omitempty"`
	OuterCheck string    `json:"outer_tcp_check,omitempty"`
	ClientTCP  *tcpStats `json:"local_tcp,omitempty"`
	ServerTCP  *tcpStats `json:"remote_tcp,omitempty"`
	Error      string    `json:"error,omitempty"`
}

func (s *sample) UnmarshalJSON(data []byte) error {
	type fields sample
	value := struct {
		*fields
		OldClient *tcpStats `json:"openwrt_tcp"`
		OldServer *tcpStats `json:"debian_tcp"`
	}{fields: (*fields)(s)}
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if s.ClientTCP == nil {
		s.ClientTCP = value.OldClient
	}
	if s.ServerTCP == nil {
		s.ServerTCP = value.OldServer
	}
	return nil
}

type report struct {
	Direction, Target string
	Mode              string `json:"mode,omitempty"`
	Network           string `json:"network,omitempty"`
	legacyPath        [3]string
	Bytes             int64
	Timeout, Interval string
	Samples           []sample
	Conclusion        string
	Environment       []string
	Trial             string
	Suggestions       []string            `json:",omitempty"`
	Recommendation    *recommendation     `json:",omitempty"`
	Transport         string              `json:"outer_transport"`
	Criteria          *comparisonCriteria `json:"comparison_criteria,omitempty"`
	Changes           []settingPlan       `json:"changes,omitempty"`
	RestorePoint      string              `json:"restore_point,omitempty"`
	SQMRates          string              `json:"sqm_rates,omitempty"`
}

func (r *report) UnmarshalJSON(data []byte) error {
	type fields report
	value := struct {
		*fields
		Node, Proxy, TCPPeer string
	}{fields: (*fields)(r)}
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	r.legacyPath = [3]string{value.Node, value.Proxy, value.TCPPeer}
	return nil
}

const defaultDownload = "https://speed.cloudflare.com/__down?bytes=33554432"

func defaultTest() testConfig {
	return testConfig{auth: environmentCredentials(), pin: setting("TCP_BOOST_PIN", "peer-pin"), mode: "local", target: defaultDownload, direction: "download", size: 32 << 20, timeout: 60 * time.Second, interval: time.Second}
}

func parseTest(args []string) (testConfig, error) {
	c := defaultTest()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.StringVar(&c.target, "target", "", "download URL or HTTPS address of the controlled device")
	fs.StringVar(&c.mode, "mode", c.mode, "local or dual")
	fs.StringVar(&c.direction, "direction", "", "download, upload, or both")
	fs.StringVar(&c.output, "output", "", "write the report to this path")
	fs.Int64Var(&c.size, "bytes", c.size, "bytes transferred per round")
	fs.DurationVar(&c.timeout, "timeout", c.timeout, "timeout per transfer")
	fs.DurationVar(&c.interval, "interval", c.interval, "delay between rounds")
	fs.BoolVar(&c.json, "json", false, "write only JSON to standard output")
	fs.BoolVar(&c.prepare, "prepare", false, "confirm required BBR and queue changes before testing")
	fs.StringVar(&c.sqmRates, "sqm", "", "OpenWrt SQM download/upload in kbit/s")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() != 0 {
		return c, errors.New("unexpected positional argument")
	}
	if c.direction == "" {
		c.direction = "download"
		if c.mode == "dual" {
			c.direction = "both"
		}
	}
	if c.target == "" {
		if c.mode == "dual" {
			c.target = setting("TCP_BOOST_PEER", "peer-url")
			if c.target == "" {
				c.target = loadPeerTrust().Target
			}
		} else {
			c.target = defaultDownload
		}
	}
	loadPeerTrust().use(&c)
	return c, c.validate()
}

func (c testConfig) validate() error {
	if err := c.validateInputs(); err != nil {
		return err
	}
	if c.staticDownload() {
		return nil
	}
	if c.pin == "" {
		return errors.New("configure the controlled device certificate fingerprint")
	}
	return c.auth.validateControl()
}

func (c testConfig) validateInputs() error {
	if c.mode != "local" && c.mode != "dual" {
		return errors.New("mode must be local or dual")
	}
	u, err := url.Parse(c.target)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("invalid HTTP or HTTPS target")
	}
	if c.mode == "dual" {
		if u.Scheme != "https" || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
			return errors.New("dual mode requires an HTTPS endpoint address")
		}
		if _, err := verifyTLS(c.pin); err != nil {
			return err
		}
	}
	if c.size < 1 || c.size > maxBytes || c.timeout <= 0 || c.timeout > 3*time.Minute || c.interval < 0 || c.interval > 30*time.Second {
		return errors.New("valid size, timeout and interval are required")
	}
	if c.direction != "download" && c.direction != "upload" && c.direction != "both" {
		return errors.New("invalid test direction")
	}
	if c.sqmRates != "" {
		if _, err := canonicalSQMRates(c.sqmRates, "/"); err != nil {
			return err
		}
	}
	if c.staticDownload() {
		if c.direction != "download" {
			return errors.New("file targets support download only")
		}
		return nil
	}
	return nil
}

func (c testConfig) staticDownload() bool {
	return c.mode == "local"
}

func parseSize(value string) (int64, error) {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 1 || n > maxBytes {
		return 0, fmt.Errorf("bytes must be within 1..%d", maxBytes)
	}
	return n, nil
}

type measurement struct {
	config testConfig
	data   []byte
}

func newMeasurement(c testConfig) *measurement {
	return &measurement{config: c, data: makePayload()}
}

func noRedirect(_ *http.Request, _ []*http.Request) error { return errors.New("redirect refused") }

func (m *measurement) client(onConnect func(net.Conn)) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
	if m.config.mode == "dual" {
		transport.TLSClientConfig, _ = verifyTLS(m.config.pin)
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err == nil && onConnect != nil {
			onConnect(conn)
		}
		return conn, err
	}
	return &http.Client{Transport: transport, CheckRedirect: noRedirect}
}

func (m *measurement) request(ctx context.Context, client *http.Client, method, path string, body io.Reader, n int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(m.config.target, "/")+path, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = n
	req.Header.Set("Authorization", "Bearer "+m.config.auth.test)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, errTestUnauthorized
		}
		return nil, fmt.Errorf("endpoint returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

var errTestUnauthorized = errors.New("test endpoint rejected credentials (HTTP 401)")

func (m *measurement) probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := m.request(ctx, m.client(nil), http.MethodGet, "/v1/probe", nil, 0)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var val struct {
		Protocol string
		Control  bool
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&val); err != nil || val.Protocol != "tcp-boost/1" || !val.Control {
		return errors.New("unexpected test endpoint")
	}
	return nil
}

func (m *measurement) round(parent context.Context, group, direction string, index int) (row sample) {
	row = sample{Group: group, Direction: direction, Round: index}
	ctx, cancel := context.WithTimeout(parent, m.config.timeout)
	defer cancel()
	var address atomic.Value
	var active atomic.Pointer[net.TCPConn]
	var initial atomic.Pointer[tcpStats]
	check := make(chan *tcpStats, 1)
	go func() {
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		var last *tcpStats
		for {
			select {
			case <-ctx.Done():
				check <- last
				return
			case <-ticker.C:
				if socket, _ := address.Load().(string); socket != "" {
					stats := readTCPStats(ctx, socket)
					if stats == nil {
						stats = connectedTCPStats(active.Load())
					}
					if stats != nil {
						if last != nil {
							stats.ReceiveQueued = max(stats.ReceiveQueued, last.ReceiveQueued)
						}
						last = stats
					}
				}
			}
		}
	}()
	start := time.Now()
	result, err := m.transfer(ctx, direction, m.client(func(conn net.Conn) {
		if tcp, ok := conn.(*net.TCPConn); ok {
			active.Store(tcp)
			initial.Store(connectedTCPStats(tcp))
		}
		address.Store(conn.LocalAddr().String() + " -> " + conn.RemoteAddr().String())
	}))
	row.Seconds = time.Since(start).Seconds()
	cancel()
	row.Outer, _ = address.Load().(string)
	row.Bytes, row.ClientTCP, row.ServerTCP = result.Bytes, <-check, result.TCP
	if row.ClientTCP == nil {
		row.ClientTCP = initial.Load()
	}
	if row.ClientTCP == nil {
		row.OuterCheck = "connection statistics unavailable"
	}
	switch {
	case err != nil:
		row.Error = err.Error()
	default:
		row.Mbps = float64(result.Bytes) * 8 / row.Seconds / 1e6
	}
	return row
}

func (m *measurement) transfer(ctx context.Context, direction string, client *http.Client) (transferResult, error) {
	if m.config.staticDownload() {
		target, _ := url.Parse(m.config.target)
		if m.config.target == defaultDownload {
			query := target.Query()
			query.Set("bytes", strconv.FormatInt(m.config.size, 10))
			target.RawQuery = query.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return transferResult{}, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return transferResult{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return transferResult{}, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		n, err := io.CopyN(io.Discard, resp.Body, m.config.size)
		return transferResult{Bytes: n}, err
	}
	method, n := http.MethodGet, int64(0)
	var body io.Reader
	if direction == "upload" {
		method, n = http.MethodPost, m.config.size
		body = io.LimitReader(&repeatingReader{data: m.data}, n)
	}
	resp, err := m.request(ctx, client, method, fmt.Sprintf("/v1/transfer?bytes=%d", m.config.size), body, n)
	if err != nil {
		return transferResult{}, err
	}
	defer resp.Body.Close()
	var result transferResult
	if method == http.MethodPost {
		err = json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&result)
	} else {
		result.Bytes, err = io.Copy(io.Discard, io.LimitReader(resp.Body, m.config.size+1))
		if raw := resp.Trailer.Get("X-TCP-Boost-Stats"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &result.TCP)
		}
	}
	if err == nil && result.Bytes != m.config.size {
		err = fmt.Errorf("expected %d bytes, got %d", m.config.size, result.Bytes)
	}
	return result, err
}

type repeatingReader struct {
	data   []byte
	offset int
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	n := copy(p, r.data[r.offset:])
	r.offset = (r.offset + n) % len(r.data)
	return n, nil
}

func makePayload() []byte {
	// Test traffic is fixed and reproducible, with a block large enough to avoid
	// compression windows typical of proxy transports.
	data := make([]byte, 1<<20)
	value := uint64(0x398f39ca943dfcab)
	for i := range data {
		value ^= value << 13
		value ^= value >> 7
		value ^= value << 17
		data[i] = byte(value)
	}
	return data
}

func encodeControl(v controlRequest) io.Reader {
	data, _ := json.Marshal(v)
	return bytes.NewReader(data)
}
