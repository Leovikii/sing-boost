package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type peerTrust struct {
	Target string
	Pin    string
	Secret string
}

func loadPeerTrust() peerTrust {
	var peer peerTrust
	path, err := stateReportPath("peer.json")
	if err == nil {
		if data, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(data, &peer)
		}
	}
	return peer
}

func (p peerTrust) use(c *testConfig) {
	if p.Target != "" && p.Target == c.target && c.pin == "" {
		c.pin, c.auth = p.Pin, deriveCredentials(p.Secret)
	}
}

func listenerSecret() (string, error) {
	if secret := setting("TCP_BOOST_SECRET", "secret"); secret != "" {
		return secret, validateToken(secret)
	}
	dir, err := stateDirectory()
	if err != nil {
		return "", err
	}
	if err := ensureStateDirectory(dir); err != nil {
		return "", err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return "", err
	}
	path, err := stateReportPath("listener-secret")
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err == nil {
		return string(data), validateToken(string(data))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(key[:])
	return secret, atomicFile(path, []byte(secret), 0600)
}

type pairingRequest struct {
	code    string
	approve chan struct{}
	done    <-chan struct{}
}

func pairingCode(state *tls.ConnectionState) (string, error) {
	key, err := state.ExportKeyingMaterial("EXPORTER-tcp-boost-pair", nil, 8)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x %x %x %x", key[:2], key[2:4], key[4:6], key[6:]), nil
}

func pairingHandler(secret string, requests chan<- pairingRequest) http.HandlerFunc {
	slot := make(chan struct{}, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.TLS == nil {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			w.WriteHeader(http.StatusConflict)
			return
		}
		code, err := pairingCode(r.TLS)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		pair := pairingRequest{code: code, approve: make(chan struct{}, 1), done: ctx.Done()}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		select {
		case requests <- pair:
		case <-ctx.Done():
			return
		}
		select {
		case <-pair.approve:
			if ctx.Err() == nil {
				_ = json.NewEncoder(w).Encode(secret)
			}
		case <-ctx.Done():
		}
	}
}

func pairPeer(ctx context.Context, target string, requests chan<- pairingRequest) (peerTrust, error) {
	peer := peerTrust{Target: target}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(target, "/")+"/v1/pair", nil)
	if err != nil {
		return peer, err
	}
	// The operator verifies the TLS exporter on both terminals before any key is sent.
	transport := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: noRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return peer, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return peer, fmt.Errorf("受控端无法配对（HTTP %d）", resp.StatusCode)
	}
	code, err := pairingCode(resp.TLS)
	if err != nil {
		return peer, err
	}
	pair := pairingRequest{code: code, approve: make(chan struct{}, 1), done: ctx.Done()}
	select {
	case requests <- pair:
	case <-ctx.Done():
		return peer, ctx.Err()
	}
	select {
	case <-pair.approve:
	case <-ctx.Done():
		return peer, ctx.Err()
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512)).Decode(&peer.Secret); err != nil {
		return peer, errors.New("配对未确认")
	}
	if err := validateToken(peer.Secret); err != nil {
		return peer, err
	}
	peer.Pin = fmt.Sprintf("%x", sha256.Sum256(resp.TLS.PeerCertificates[0].Raw))
	return peer, nil
}

func (p peerTrust) save() error {
	dir, err := stateDirectory()
	if err != nil {
		return err
	}
	if err := ensureStateDirectory(dir); err != nil {
		return err
	}
	path, err := stateReportPath("peer.json")
	if err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return atomicFile(path, data, 0600)
}
