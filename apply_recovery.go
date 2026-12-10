package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type applyRecovery struct {
	ID, Session             string
	Target, Pin             string
	TestToken, ControlToken string
	Local                   bool
}

func recoveryRecordPath(id string) (string, error) {
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 {
		return "", errors.New("invalid transaction ID")
	}
	return stateReportPath(filepath.Join("transactions", id+".json"))
}

func startRecoveryProcess(id string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(binary, "recover-transaction", id)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func (record applyRecovery) arm() (func(bool) error, error) {
	path, err := recoveryRecordPath(record.ID)
	if err != nil {
		return nil, err
	}
	if err := ensureStateDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	lock, err := lockRecoveryRecord(path, unix.LOCK_EX|unix.LOCK_NB, true)
	if err != nil {
		return nil, err
	}
	stop := func(resolved bool) error {
		if !resolved {
			return lock.Close()
		}
		return errors.Join(clearRecoveryRecord(path), lock.Close())
	}
	data, err := json.Marshal(record)
	if err == nil {
		err = atomicFile(path, data, 0600)
	}
	if err == nil {
		err = startRecoveryProcess(record.ID)
	}
	if err != nil {
		return nil, errors.Join(err, stop(true))
	}
	return stop, nil
}

func lockRecoveryRecord(path string, mode int, create bool) (*os.File, error) {
	flags := os.O_RDWR | unix.O_NOFOLLOW
	if create {
		flags |= os.O_CREATE
	}
	lock, err := os.OpenFile(path+".lock", flags, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), mode); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func clearRecoveryRecord(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return err
	}
	_ = os.Remove(path + ".lock")
	return nil
}

func resumeApplyRecoveries() error {
	if os.Geteuid() != 0 {
		return nil
	}
	dir, err := stateReportPath("transactions")
	if err != nil {
		return err
	}
	records, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyStateDir(dir); err != nil {
		return err
	}
	for _, file := range records {
		id, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok || file.IsDir() {
			continue
		}
		path, err := recoveryRecordPath(id)
		if err != nil {
			return err
		}
		lock, err := lockRecoveryRecord(path, unix.LOCK_EX|unix.LOCK_NB, false)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err = startRecoveryProcess(id); err != nil {
			lock.Close()
			return err
		}
		lock.Close()
	}
	return nil
}

func recoverApplyTransaction(ctx context.Context, id string) error {
	path, err := recoveryRecordPath(id)
	if err != nil {
		return err
	}
	if err := verifyStateDir(filepath.Dir(path)); err != nil {
		return err
	}
	lock, err := lockRecoveryRecord(path, unix.LOCK_EX, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var record applyRecovery
	if err := json.Unmarshal(data, &record); err != nil {
		return err
	}
	if record.ID != id {
		return errors.New("transaction recovery record does not match")
	}
	config := defaultTest()
	config.mode, config.target, config.pin = "dual", record.Target, record.Pin
	config.auth = credentials{test: record.TestToken, control: record.ControlToken}
	if err := config.validate(); err != nil {
		return err
	}
	remote := &measurement{config: config}
	pending := []controlFunc{sessionControl(record.Session, remote.remoteControl)}
	if record.Local {
		pending = append([]controlFunc{sessionControl(record.Session, deviceControl)}, pending...)
	}
	for len(pending) != 0 {
		pending = restoreTransactionParticipants(ctx, id, pending)
		if len(pending) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("transaction %s: restore pending: %w", id, ctx.Err())
		case <-time.After(3 * time.Second):
		}
	}
	return clearRecoveryRecord(path)
}

func restoreTransactionParticipants(ctx context.Context, id string, participants []controlFunc) []controlFunc {
	pending := participants[:0]
	for _, control := range participants {
		attempt, cancel := context.WithTimeout(ctx, 25*time.Second)
		_, err := control(attempt, controlRequest{Action: "reserve"})
		if err == nil {
			_, err = control(attempt, controlRequest{Action: "undo-settings", ID: id})
			_, releaseErr := control(attempt, controlRequest{Action: "release"})
			err = errors.Join(err, releaseErr)
		}
		cancel()
		if err != nil {
			pending = append(pending, control)
		}
	}
	return pending
}
