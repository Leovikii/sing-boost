package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const sessionLifetime = 2 * trialLifetime

func withDeviceSession(ctx context.Context, req controlRequest, action func() (controlResult, error)) (controlResult, error) {
	if id, err := hex.DecodeString(req.Session); err != nil || len(id) != 16 {
		return controlResult{}, errors.New("a valid test session is required")
	}
	dir := filepath.Join(trialDir, "session")
	lock, err := lockTrial(dir)
	if err != nil {
		return controlResult{}, err
	}
	defer lock.Close()
	if err := ctx.Err(); err != nil {
		return controlResult{}, err
	}
	current, err := loadChange(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return controlResult{}, err
	}
	owns := current.ID == req.Session
	active := time.Now().Before(current.Deadline)
	switch req.Action {
	case "reserve":
		if active && !owns {
			return controlResult{}, errors.New("another test session is active on this device")
		}
		if !active {
			if err := recoverDevice(); err != nil {
				return controlResult{}, err
			}
			if err := recoverIncompleteSettings(); err != nil {
				return controlResult{}, err
			}
		}
		err := saveChange(dir, change{ID: req.Session, Deadline: time.Now().Add(sessionLifetime)})
		return controlResult{Status: "reserved"}, err
	case "release":
		if !owns {
			return controlResult{Status: "inactive"}, nil
		}
		if err := recoverDevice(); err != nil {
			return controlResult{}, err
		}
		err := os.Remove(filepath.Join(dir, "trial.json"))
		return controlResult{Status: "released"}, err
	default:
		if !owns || !active {
			return controlResult{}, errors.New("the device is not reserved for this test session")
		}
		current.Deadline = time.Now().Add(sessionLifetime)
		if err := saveChange(dir, current); err != nil {
			return controlResult{}, err
		}
		return action()
	}
}

func sessionControl(id string, control controlFunc) controlFunc {
	return func(ctx context.Context, req controlRequest) (controlResult, error) {
		req.Session = id
		return control(ctx, req)
	}
}

func reserveDevices(ctx context.Context, controls ...controlFunc) (func() error, error) {
	acquired := 0
	release := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var errs error
		for i := acquired - 1; i >= 0; i-- {
			if _, err := controls[i](ctx, controlRequest{Action: "release"}); err != nil {
				errs = errors.Join(errs, fmt.Errorf("release device %d: %w", i+1, err))
			}
		}
		acquired = 0
		return errs
	}
	for _, control := range controls {
		acquired++ // A timed-out request might have acquired its reservation.
		if _, err := control(ctx, controlRequest{Action: "reserve"}); err != nil {
			return release, errors.Join(err, release())
		}
	}
	return release, nil
}
