package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	trialDir      = "/run/tcp-boost"
	trialLifetime = 18 * time.Minute
)

type controlRequest struct {
	Action  string        `json:"action"`
	Key     string        `json:"key,omitempty"`
	ID      string        `json:"id,omitempty"`
	Session string        `json:"session,omitempty"`
	Changes []settingPlan `json:"changes,omitempty"`
}

type controlResult struct {
	Value  string       `json:"value,omitempty"`
	Status string       `json:"status,omitempty"`
	Error  string       `json:"error,omitempty"`
	Plan   *settingPlan `json:"plan,omitempty"`
}

type change struct {
	ID, Key, Before, After   string
	Deadline                 time.Time
	PackagedBBRDefaultAbsent bool `json:",omitempty"`
}

func requireOS(id string) error {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "ID="); ok && strings.Trim(value, "\"'") == id && runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
			return nil
		}
	}
	return fmt.Errorf("this mode requires %s on linux/amd64", id)
}

func requireSupportedOS() error {
	if requireOS("openwrt") == nil || requireOS("debian") == nil {
		return nil
	}
	return errors.New("requires x86-64 OpenWrt or Debian")
}

func sysctlPath(key string) (string, error) {
	switch key {
	case "default_qdisc":
		return "/proc/sys/net/core/default_qdisc", nil
	case "tcp_rmem", "tcp_wmem", "tcp_congestion_control", "tcp_available_congestion_control":
		return "/proc/sys/net/ipv4/" + key, nil
	default:
		return "", errors.New("unsupported parameter")
	}
}

func readParameter(key string) (string, error) {
	if strings.HasPrefix(key, "queue:") {
		return readQueue(key)
	}
	path, err := sysctlPath(key)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	return strings.Join(strings.Fields(string(data)), " "), err
}

func writeParameter(key, value string) error {
	if strings.HasPrefix(key, "queue:") {
		return writeQueue(key, value)
	}
	path, err := sysctlPath(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(value+"\n"), 0); err != nil {
		return err
	}
	actual, err := readParameter(key)
	if err == nil && actual != value {
		err = fmt.Errorf("readback mismatch for %s", key)
	}
	return err
}

func bufferCandidate(value string, mib int) (string, error) {
	fields := strings.Fields(value)
	if len(fields) != 3 || mib < 4 || mib > 64 {
		return "", errors.New("invalid buffer candidate")
	}
	current, err := strconv.Atoi(fields[2])
	if err != nil || mib<<20 <= current {
		return "", errors.New("candidate must raise the buffer maximum")
	}
	fields[2] = strconv.Itoa(mib << 20)
	return strings.Join(fields, " "), nil
}

func lockTrial(dir string) (*os.File, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("temporary tuning requires root")
	}
	if err := os.Mkdir(trialDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := verifyStateDir(trialDir); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := verifyStateDir(dir); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func verifyStateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("unsafe tuning state directory")
	}
	return nil
}

func loadChange(dir string) (change, error) {
	var value change
	data, err := os.ReadFile(filepath.Join(dir, "trial.json"))
	if err != nil {
		return value, err
	}
	return value, json.Unmarshal(data, &value)
}

func saveChange(dir string, value change) error {
	file, err := os.CreateTemp(dir, "trial-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(value)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, "trial.json"))
}

func restoreChange(dir string, value change) error {
	if strings.HasPrefix(value.Key, "sqm:") {
		if err := restoreSQM(value); err != nil {
			return err
		}
		return os.Remove(filepath.Join(dir, "trial.json"))
	}
	if strings.HasPrefix(value.Key, "mq:") {
		if err := restoreMQ(value); err != nil {
			return err
		}
		return os.Remove(filepath.Join(dir, "trial.json"))
	}
	current, err := readParameter(value.Key)
	if err != nil {
		return err
	}
	if current != value.Before {
		if current != value.After {
			return fmt.Errorf("%s changed outside tcp-boost; inspect it before restoring", value.Key)
		}
		if err := writeParameter(value.Key, value.Before); err != nil {
			return err
		}
	}
	if value.PackagedBBRDefaultAbsent {
		if err := restorePackagedBBRDefault(); err != nil {
			return err
		}
	}
	return os.Remove(filepath.Join(dir, "trial.json"))
}

func recoveryDir(kind string) (string, error) {
	switch kind {
	case "buffer", "bbr", "queue", "sqm":
		return filepath.Join(trialDir, kind), nil
	default:
		return "", errors.New("invalid recovery scope")
	}
}

func recoverDevice() error {
	for _, kind := range []string{"buffer", "bbr", "queue", "sqm"} {
		if err := recoverTrial(kind, ""); err != nil {
			return err
		}
	}
	return nil
}

func recoverTrial(kind, requestedID string) error {
	dir, err := recoveryDir(kind)
	if err != nil {
		return err
	}
	for {
		lock, err := lockTrial(dir)
		if err != nil {
			return err
		}
		value, err := loadChange(dir)
		if errors.Is(err, os.ErrNotExist) || (requestedID != "" && err == nil && value.ID != requestedID) {
			lock.Close()
			return nil
		}
		if err != nil {
			lock.Close()
			return err
		}
		remaining := time.Until(value.Deadline)
		if remaining <= 0 {
			err = restoreChange(dir, value)
			lock.Close()
			return err
		}
		lock.Close()
		if requestedID == "" {
			return errors.New("another temporary trial is active")
		}
		time.Sleep(min(remaining, time.Second))
	}
}

func deviceControl(ctx context.Context, req controlRequest) (controlResult, error) {
	if err := ctx.Err(); err != nil {
		return controlResult{}, err
	}
	if req.Action == "read" || req.Action == "inspect-setting" {
		return deviceAction(ctx, req)
	}
	return withDeviceSession(ctx, req, func() (controlResult, error) { return deviceAction(ctx, req) })
}

func deviceAction(ctx context.Context, req controlRequest) (controlResult, error) {
	switch req.Action {
	case "read":
		if _, err := sysctlPath(req.Key); err != nil {
			return controlResult{}, err
		}
		value, err := readParameter(req.Key)
		return controlResult{Value: value}, err
	case "inspect-setting":
		return inspectSetting(req.Key)
	case "checkpoint", "write-settings", "finish-settings", "undo-settings":
		return settingsControl(ctx, req)
	default:
		return controlResult{}, errors.New("unknown control action")
	}
}

func validateMemory(mib int) error {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "MemAvailable:"); ok {
			fields := strings.Fields(value)
			if len(fields) == 2 && fields[1] == "kB" {
				kib, err := strconv.ParseInt(fields[0], 10, 64)
				if err == nil && int64(mib)*1024*4 <= kib {
					return nil
				}
			}
		}
	}
	return errors.New("candidate exceeds one quarter of available memory")
}

func controlHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req controlRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid control request", http.StatusBadRequest)
		return
	}
	switch req.Action {
	case "read", "inspect-setting", "reserve", "release", "checkpoint", "write-settings", "finish-settings", "undo-settings":
	default:
		http.Error(w, "unsupported operation", http.StatusBadRequest)
		return
	}
	result, err := deviceControl(r.Context(), req)
	if err != nil {
		result.Error = err.Error()
	}
	writeJSON(w, result)
}
