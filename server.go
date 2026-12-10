package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const maxBytes int64 = 512 << 20

type endpoint struct {
	token string
	data  []byte
}

type tcpConnContextKey struct{}

func serveCommand(ctx context.Context, args []string) error {
	return serveEndpoint(ctx, args, environmentCredentials(), func(status string) { fmt.Fprintln(os.Stderr, status) })
}

func serveEndpoint(ctx context.Context, args []string, auth credentials, status func(string)) error {
	return serveWithPairing(ctx, args, auth, nil, status)
}

func serveWithPairing(ctx context.Context, args []string, auth credentials, requests chan<- pairingRequest, status func(string)) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	bind := flags.String("listen", listenAddress(), "HTTPS listen address")
	life := flags.Duration("lifetime", 20*time.Minute, "maximum listener lifetime")
	control := flags.Bool("control", false, "enable authenticated temporary tuning (root)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *life <= 0 || *life > 2*time.Hour {
		return errors.New("invalid server options")
	}
	if err := requireSupportedOS(); err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(*bind)
	if err != nil || addr.Port() == 0 || addr.Addr().IsMulticast() {
		return errors.New("invalid listen address")
	}
	var secret string
	if requests != nil || auth == (credentials{}) {
		secret, err = listenerSecret()
		if err != nil {
			return fmt.Errorf("初始化联调密钥: %w", err)
		}
		auth = deriveCredentials(secret)
	}
	if err := auth.validateControl(); err != nil {
		return err
	}
	identity, err := serverIdentity()
	if err != nil {
		return err
	}
	e := endpoint{token: auth.test, data: make([]byte, 1<<20)}
	if _, err := rand.Read(e.data); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/probe", e.authorize(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]any{"protocol": "tcp-boost/1", "control": *control})
	}))
	mux.HandleFunc("/v1/transfer", e.authorize(e.transfer))
	mux.HandleFunc("/v1/state", e.authorize(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		key := r.URL.Query().Get("key")
		var result controlResult
		var err error
		switch key {
		case "egress":
			result, err = egressQueuePlan(r.Context(), r.RemoteAddr)
		case "sqm":
			result, err = sqmPlanForPeer(r.Context(), r.RemoteAddr)
		default:
			result, err = inspectSetting(key)
		}
		if err != nil {
			result.Error = err.Error()
		}
		writeJSON(w, result)
	}))
	if *control {
		if os.Geteuid() != 0 {
			return errors.New("server control requires root")
		}
		if err := recoverDevice(); err != nil {
			return err
		}
		mux.HandleFunc("/v1/control", (endpoint{token: auth.control}).authorize(controlHandler))
		if requests != nil {
			mux.HandleFunc("/v1/pair", pairingHandler(secret, requests))
		}
	}
	listener, err := net.Listen("tcp", *bind)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 4 * time.Minute, WriteTimeout: 4 * time.Minute, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS12}}
	server.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		if secured, ok := conn.(*tls.Conn); ok {
			conn = secured.NetConn()
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			return context.WithValue(ctx, tcpConnContextKey{}, tcp)
		}
		return ctx
	}
	ctx, cancel := context.WithTimeout(ctx, *life)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	if *control {
		status("等待联调 " + listener.Addr().String())
	} else {
		status("监听 " + listener.Addr().String())
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return server.Close()
	}
}

func validateToken(token string) error {
	if len(token) < 24 || len(token) > 256 || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("invalid credential")
	}
	return nil
}

func (e endpoint) authorize(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+e.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (e endpoint) transfer(w http.ResponseWriter, r *http.Request) {
	n, err := parseSize(r.URL.Query().Get("bytes"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	stats := func() *tcpStats {
		local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if !ok {
			return nil
		}
		if stat := readTCPStats(r.Context(), local.String()+" -> "+r.RemoteAddr); stat != nil {
			return stat
		}
		conn, _ := r.Context().Value(tcpConnContextKey{}).(*net.TCPConn)
		return connectedTCPStats(conn)
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Trailer", "X-TCP-Boost-Stats")
		for n > 0 {
			size := min(n, int64(len(e.data)))
			written, err := w.Write(e.data[:size])
			if err != nil {
				return
			}
			n -= int64(written)
		}
		if stat := stats(); stat != nil {
			data, _ := json.Marshal(stat)
			w.Header().Set("X-TCP-Boost-Stats", string(data))
		}
	case http.MethodPost:
		if r.ContentLength != n {
			http.Error(w, "incorrect content length", http.StatusBadRequest)
			return
		}
		count, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, n))
		if err != nil || count != n {
			http.Error(w, "incomplete upload", http.StatusBadRequest)
			return
		}
		writeJSON(w, transferResult{Bytes: count, TCP: stats()})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
