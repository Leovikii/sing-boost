package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	sockDiagByFamily = 20
	diagTCPInfo      = 2
	diagCongestion   = 4
	diagSocketMemory = 7
)

func socketTCPStats(source, dest netip.AddrPort) *tcpStats {
	if stats := queryTCPStats(source, dest, source.Addr().Is4()); stats != nil {
		return stats
	}
	// /proc unmaps addresses for comparison. Either end may still be an
	// IPv4-mapped socket on a dual-stack listener.
	if source.Addr().Is4() && dest.Addr().Is4() {
		return queryTCPStats(source, dest, false)
	}
	return nil
}

func queryTCPStats(source, dest netip.AddrPort, ipv4 bool) *tcpStats {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	timeout := unix.Timeval{Usec: 35000}
	if unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout) != nil {
		return nil
	}

	// nlmsghdr followed by inet_diag_req_v2, Linux UAPI layout.
	request := make([]byte, 16+56)
	binary.NativeEndian.PutUint32(request, uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:], sockDiagByFamily)
	binary.NativeEndian.PutUint16(request[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(request[8:], 1)
	body := request[16:]
	body[0], body[1] = unix.AF_INET6, unix.IPPROTO_TCP
	body[2] = 1<<(diagTCPInfo-1) | 1<<(diagCongestion-1) | 1<<(diagSocketMemory-1)
	binary.NativeEndian.PutUint32(body[4:], 1<<1) // TCP_ESTABLISHED
	binary.BigEndian.PutUint16(body[8:], source.Port())
	binary.BigEndian.PutUint16(body[10:], dest.Port())
	if ipv4 {
		body[0] = unix.AF_INET
		a, b := source.Addr().As4(), dest.Addr().As4()
		copy(body[12:16], a[:])
		copy(body[28:32], b[:])
	} else {
		a, b := source.Addr().As16(), dest.Addr().As16()
		copy(body[12:28], a[:])
		copy(body[28:44], b[:])
	}
	binary.NativeEndian.PutUint64(body[48:], ^uint64(0)) // INET_DIAG_NOCOOKIE
	if unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return nil
	}
	response := make([]byte, 4096)
	n, from, err := unix.Recvfrom(fd, response, 0)
	sender, ok := from.(*unix.SockaddrNetlink)
	if err != nil || !ok || sender.Pid != 0 || n < 16+72 ||
		binary.NativeEndian.Uint32(response[8:]) != 1 ||
		binary.NativeEndian.Uint16(response[4:]) != sockDiagByFamily {
		return nil
	}
	length := int(binary.NativeEndian.Uint32(response))
	if length < 16+72 || length > n || response[16] != body[0] ||
		!bytes.Equal(response[20:56], body[8:44]) {
		return nil
	}
	return decodeTCPAttrs(response[16+72 : length])
}

func decodeTCPAttrs(attrs []byte) *tcpStats {
	stats := tcpStats{}
	for len(attrs) >= 4 {
		n := int(binary.NativeEndian.Uint16(attrs))
		kind := binary.NativeEndian.Uint16(attrs[2:]) & 0x3fff
		if n < 4 || n > len(attrs) {
			return nil
		}
		data := attrs[4:n]
		switch kind {
		case diagCongestion:
			stats.Algorithm = strings.TrimRight(string(data), "\x00")
		case diagTCPInfo:
			// Offsets in struct tcp_info. Later kernel fields may be absent.
			if len(data) >= 104 {
				rtt := float64(binary.NativeEndian.Uint32(data[68:])) / 1000
				retrans := uint64(binary.NativeEndian.Uint32(data[100:]))
				stats.RTT, stats.Retransmissions = &rtt, &retrans
			}
			if len(data) >= 192 {
				stats.BusyMS = binary.NativeEndian.Uint64(data[168:]) / 1000
				stats.WindowLimitedMS = binary.NativeEndian.Uint64(data[176:]) / 1000
				stats.SendLimitedMS = binary.NativeEndian.Uint64(data[184:]) / 1000
			}
		case diagSocketMemory:
			if len(data) >= 16 {
				stats.ReceiveQueued = uint64(binary.NativeEndian.Uint32(data))
				stats.ReceiveBuffer = uint64(binary.NativeEndian.Uint32(data[4:]))
				stats.SendBuffer = uint64(binary.NativeEndian.Uint32(data[12:]))
			}
		}
		next := (n + 3) &^ 3
		if next > len(attrs) {
			break
		}
		attrs = attrs[next:]
	}
	if stats.RTT == nil && stats.Algorithm == "" {
		return nil
	}
	return &stats
}
