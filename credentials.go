package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type credentials struct{ test, control string }

func environmentCredentials() credentials {
	return deriveCredentials(setting("TCP_BOOST_SECRET", "secret"))
}

func deriveCredentials(secret string) credentials {
	if validateToken(secret) != nil {
		return credentials{}
	}
	derive := func(purpose string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("tcp-boost v1 " + purpose))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	return credentials{derive("measurement"), derive("control")}
}

func setting(variable, file string) string {
	if value := os.Getenv(variable); value != "" {
		return value
	}
	path, err := stateReportPath(file)
	if err != nil {
		return ""
	}
	value, _ := os.ReadFile(path)
	return strings.TrimSpace(string(value))
}

func listenAddress() string {
	if address := setting("TCP_BOOST_LISTEN", "listen"); address != "" {
		return address
	}
	return "[::]:8444"
}

func serverIdentity() (tls.Certificate, error) {
	path, err := stateReportPath("identity.pem")
	if err != nil {
		return tls.Certificate{}, err
	}
	dir, err := stateDirectory()
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := ensureStateDirectory(dir); err != nil {
		return tls.Certificate{}, err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return tls.Certificate{}, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return tls.Certificate{}, errors.New("identity.pem must be a private file (0600)")
		}
		return tls.LoadX509KeyPair(path, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	pk, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pk})...)
	if err := atomicFile(path, data, 0600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(data, data)
}

func ensureStateDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("state directory must be private (0700) and owned by the current user")
	}
	return nil
}

func printIdentity() error {
	cert, err := serverIdentity()
	if err == nil {
		fmt.Printf("%x\n", sha256.Sum256(cert.Certificate[0]))
	}
	return err
}

func (c credentials) validateControl() error {
	if validateToken(c.test) != nil || validateToken(c.control) != nil || c.control == c.test {
		return errors.New("set TCP_BOOST_SECRET to a random secret of at least 24 characters")
	}
	return nil
}

func verifyTLS(pin string) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin == "" {
		return config, nil
	}
	want, err := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("invalid SHA-256 certificate pin")
	}
	// For a pinned certificate, authenticate its exact bytes instead of a CA chain.
	config.InsecureSkipVerify = true
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("missing server certificate")
		}
		cert := state.PeerCertificates[0]
		got := sha256.Sum256(cert.Raw)
		if subtle.ConstantTimeCompare(got[:], want) != 1 {
			return errors.New("server certificate pin mismatch")
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return errors.New("server certificate is expired or not yet valid")
		}
		return nil
	}
	return config, nil
}
