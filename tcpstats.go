package main

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type tcpStats struct {
	RTT             *float64 `json:"rtt_ms,omitempty"`
	Retransmissions *uint64  `json:"retransmissions,omitempty"`
	BusyMS          uint64   `json:"busy_ms,omitempty"`
	SendLimitedMS   uint64   `json:"send_limited_ms,omitempty"`
	WindowLimitedMS uint64   `json:"window_limited_ms,omitempty"`
	SendBuffer      uint64   `json:"send_buffer_bytes,omitempty"`
	ReceiveBuffer   uint64   `json:"receive_buffer_bytes,omitempty"`
	ReceiveQueued   uint64   `json:"receive_allocated_bytes,omitempty"`
	Algorithm       string   `json:"algorithm,omitempty"`
}

func connectedTCPStats(conn *net.TCPConn) *tcpStats {
	if conn == nil {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	var result *tcpStats
	if err := raw.Control(func(fd uintptr) {
		socket := int(fd)
		info, err := unix.GetsockoptTCPInfo(socket, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		rtt, retry := float64(info.Rtt)/1000, uint64(info.Total_retrans)
		algorithm, _ := unix.GetsockoptString(socket, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		sndbuf, _ := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_SNDBUF)
		rcvbuf, _ := unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_RCVBUF)
		result = &tcpStats{RTT: &rtt, Retransmissions: &retry, Algorithm: algorithm,
			BusyMS: info.Busy_time / 1000, SendLimitedMS: info.Sndbuf_limited / 1000,
			WindowLimitedMS: info.Rwnd_limited / 1000, SendBuffer: uint64(max(0, sndbuf)),
			ReceiveBuffer: uint64(max(0, rcvbuf))}
	}); err != nil {
		return nil
	}
	return result
}

func readTCPStats(ctx context.Context, socket string) *tcpStats {
	src, dst, ok := strings.Cut(socket, " -> ")
	if !ok {
		return nil
	}
	a, aErr := netip.ParseAddrPort(src)
	b, bErr := netip.ParseAddrPort(dst)
	if aErr != nil || bErr != nil {
		return nil
	}
	if stats := socketTCPStats(a, b); stats != nil {
		return stats
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ss", "-tinmH", "src", a.Addr().String(), "sport", "=", strconv.Itoa(int(a.Port())), "dst", b.Addr().String(), "dport", "=", strconv.Itoa(int(b.Port()))).Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	return parseTCPStats(string(out))
}

func parseTCPStats(text string) *tcpStats {
	stats := tcpStats{}
	for _, field := range strings.Fields(text) {
		key, value, ok := strings.Cut(field, ":")
		if !ok {
			switch field {
			case "bbr", "cubic", "reno":
				stats.Algorithm = field
			}
			continue
		}
		switch key {
		case "rtt":
			ms, _, _ := strings.Cut(value, "/")
			if n, err := strconv.ParseFloat(ms, 64); err == nil && n > 0 {
				stats.RTT = &n
			}
		case "retrans":
			if _, total, ok := strings.Cut(value, "/"); ok {
				if n, err := strconv.ParseUint(total, 10, 64); err == nil {
					stats.Retransmissions = &n
				}
			}
		case "busy":
			stats.BusyMS = millis(value)
		case "sndbuf_limited":
			stats.SendLimitedMS = millis(value)
		case "rwnd_limited":
			stats.WindowLimitedMS = millis(value)
		case "skmem":
			for _, option := range strings.Split(strings.Trim(value, "()"), ",") {
				if n, ok := strings.CutPrefix(option, "r"); ok {
					if bytes, err := strconv.ParseUint(n, 10, 64); err == nil {
						stats.ReceiveQueued = bytes
					}
				}
				if n, ok := strings.CutPrefix(option, "tb"); ok {
					stats.SendBuffer, _ = strconv.ParseUint(n, 10, 64)
				}
				if n, ok := strings.CutPrefix(option, "rb"); ok {
					stats.ReceiveBuffer, _ = strconv.ParseUint(n, 10, 64)
				}
			}
		}
	}
	if stats.RTT == nil {
		return nil
	}
	if stats.Retransmissions == nil {
		zero := uint64(0)
		stats.Retransmissions = &zero
	}
	return &stats
}

func millis(value string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSuffix(value, "ms"), 10, 64)
	return n
}
