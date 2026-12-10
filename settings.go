package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type settingPlan struct {
	Device, Key, Before, After, Path, FileHash, Reason string
	Available                                          bool   `json:",omitempty"`
	Preparation                                        string `json:",omitempty"`
}

type settingSnapshot struct {
	Plan           settingPlan
	Original       []byte
	Mode           os.FileMode
	Queues         []egressQueue `json:",omitempty"`
	AppliedQueues  []egressQueue `json:",omitempty"`
	SQMConfigAfter string        `json:",omitempty"`
}

type restorePoint struct {
	ID       string
	State    string
	BootID   string `json:",omitempty"`
	Deadline time.Time
	Created  time.Time
	Changes  []settingSnapshot
}

func systemBootID() string {
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(id))
}

func settingPath(key string) (string, error) {
	switch key {
	case "default_qdisc":
		return "/etc/sysctl.d/99-tcp-boost-default_qdisc.conf", nil
	case "tcp_rmem", "tcp_wmem", "tcp_congestion_control":
		return "/etc/sysctl.d/99-tcp-boost-" + key + ".conf", nil
	default:
		return "", errors.New("unsupported setting")
	}
}

func settingFile(path string) ([]byte, os.FileMode, string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, "absent", nil
	}
	if err != nil {
		return nil, 0, "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return nil, 0, "", errors.New("unsupported configuration file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	return data, info.Mode().Perm(), fmt.Sprintf("%x", sha256.Sum256(data)), err
}

func inspectSetting(key string) (controlResult, error) {
	path, err := settingPath(key)
	if err != nil {
		return controlResult{}, err
	}
	before, err := readParameter(key)
	if err != nil {
		return controlResult{}, err
	}
	_, _, hash, err := settingFile(path)
	plan := &settingPlan{Key: key, Before: before, Path: path, FileHash: hash}
	if key == "tcp_congestion_control" {
		preparation, prepErr := bbrPreparation()
		plan.Available = prepErr == nil && preparation == ""
		plan.Preparation = preparation
	}
	return controlResult{Plan: plan}, err
}

func validatePlan(plan settingPlan) error {
	if strings.HasPrefix(plan.Key, "sqm:") {
		rates, err := canonicalSQMRates(plan.After, ":")
		if err != nil || rates != plan.After || plan.Path != sqmConfig || plan.Before != "noqueue" {
			return errors.New("invalid SQM plan")
		}
		return requireOS("openwrt")
	}
	if device, ok := strings.CutPrefix(plan.Key, "egress:"); ok {
		_, err := queueInterface("queue:" + device)
		if err != nil || plan.Path != device || plan.After != queueTarget() || plan.Preparation != "" {
			return errors.New("invalid egress queue plan")
		}
		return nil
	}
	path, err := settingPath(plan.Key)
	if err != nil || path != plan.Path {
		return errors.New("invalid setting path")
	}
	if plan.Key == "tcp_congestion_control" {
		preparation, err := bbrPreparation()
		if err != nil {
			return err
		}
		if plan.After != "bbr" || preparation != plan.Preparation {
			return errors.New("BBR preparation changed; run a new check")
		}
		return nil
	}
	if plan.Key == "default_qdisc" {
		if plan.After != queueTarget() || plan.Preparation != "" {
			return errors.New("invalid default queue plan")
		}
		return nil
	}
	var bytes int
	fields := strings.Fields(plan.After)
	if len(fields) != 3 {
		return errors.New("invalid TCP buffer")
	}
	if _, err := fmt.Sscan(fields[2], &bytes); err != nil || bytes%(1<<20) != 0 {
		return errors.New("invalid TCP buffer limit")
	}
	value, err := bufferCandidate(plan.Before, bytes>>20)
	if err != nil || value != plan.After {
		return errors.New("invalid TCP buffer change")
	}
	return validateMemory(bytes >> 20)
}

func restorePath(id string) (string, error) {
	if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 {
		return "", errors.New("invalid restore point")
	}
	dir, err := stateDirectory()
	if err != nil {
		return "", err
	}
	if err := ensureStateDirectory(dir); err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "restore")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := verifyStateDir(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, id+".json"), nil
}

func atomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tcp-boost-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = f.Chmod(mode)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	root, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Sync()
}

func writePoint(path string, point restorePoint) error {
	data, err := json.Marshal(point)
	if err != nil {
		return err
	}
	return atomicFile(path, data, 0600)
}

func verifySetting(plan settingPlan) error {
	if strings.HasPrefix(plan.Key, "sqm:") {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		current, err := inspectSQMPlan(ctx, plan.Key)
		if err != nil {
			return err
		}
		if current.Plan == nil || current.Plan.FileHash != plan.FileHash || current.Plan.Preparation != plan.Preparation {
			return errors.New("SQM configuration changed; run a new check")
		}
		return nil
	}
	if device, ok := strings.CutPrefix(plan.Key, "egress:"); ok {
		current, _, _, err := inspectEgressQueue(device)
		if err != nil {
			return err
		}
		if current == nil || current.FileHash != plan.FileHash || current.Before != plan.Before || current.After != plan.After {
			return errors.New("egress queue changed; run a new check")
		}
		return nil
	}
	current, err := inspectSetting(plan.Key)
	if err != nil {
		return err
	}
	if current.Plan.Before != plan.Before || current.Plan.FileHash != plan.FileHash || current.Plan.Preparation != plan.Preparation {
		return fmt.Errorf("%s changed; run a new test", plan.Key)
	}
	return nil
}

func settingContents(plan settingPlan) []byte {
	if plan.Key == "default_qdisc" {
		return []byte("net.core.default_qdisc = " + plan.After + "\n")
	}
	return []byte("net.ipv4." + plan.Key + " = " + plan.After + "\n")
}

func settingsControl(ctx context.Context, req controlRequest) (controlResult, error) {
	path, err := restorePath(req.ID)
	if err != nil {
		return controlResult{}, err
	}
	var point restorePoint
	data, err := os.ReadFile(path)
	if req.Action == "checkpoint" {
		if err == nil {
			return controlResult{}, errors.New("restore point already exists")
		}
		if !errors.Is(err, os.ErrNotExist) || len(req.Changes) < 1 || len(req.Changes) > 3 {
			return controlResult{}, errors.New("invalid restore point plan")
		}
		now := time.Now()
		point = restorePoint{ID: req.ID, State: "ready", BootID: systemBootID(), Created: now, Deadline: now.Add(trialLifetime)}
		keys := map[string]bool{}
		for _, plan := range req.Changes {
			if keys[plan.Key] {
				return controlResult{}, errors.New("duplicate setting")
			}
			keys[plan.Key] = true
			if err := validatePlan(plan); err != nil {
				return controlResult{}, err
			}
			if err := verifySetting(plan); err != nil {
				return controlResult{}, err
			}
			if device, ok := strings.CutPrefix(plan.Key, "egress:"); ok {
				current, queues, _, err := inspectEgressQueue(device)
				if err != nil || current == nil || current.FileHash != plan.FileHash {
					return controlResult{}, errors.New("egress queue changed before backup")
				}
				point.Changes = append(point.Changes, settingSnapshot{Plan: plan, Queues: queues})
				continue
			}
			if plan.Key == "tcp_congestion_control" && plan.Preparation == bbrPackage {
				if _, err := os.Lstat(packagedBBRDefault); !errors.Is(err, os.ErrNotExist) {
					return controlResult{}, errors.New("cannot install BBR over an existing default configuration")
				}
				installed, err := openWrtPackageInstalled(ctx, bbrPackage)
				if err != nil {
					return controlResult{}, err
				}
				if installed {
					return controlResult{}, errors.New("the installed BBR package does not provide the running kernel module")
				}
			}
			if strings.HasPrefix(plan.Key, "sqm:") && plan.Preparation == sqmPackage {
				installed, err := openWrtPackageInstalled(ctx, sqmPackage)
				if err != nil {
					return controlResult{}, err
				}
				if installed {
					return controlResult{}, errors.New("installed SQM package is missing its native scripts")
				}
			}
			data, mode, hash, err := settingFile(plan.Path)
			if err != nil || hash != plan.FileHash {
				return controlResult{}, errors.New("configuration changed before backup")
			}
			point.Changes = append(point.Changes, settingSnapshot{Plan: plan, Original: data, Mode: mode})
		}
		if err := writePoint(path, point); err != nil {
			return controlResult{}, err
		}
		binary, err := os.Executable()
		if err == nil {
			cmd := exec.Command(binary, "recover-settings", req.ID)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			err = cmd.Start()
			if err == nil {
				go func() { _ = cmd.Wait() }()
			}
		}
		return controlResult{Status: "ready"}, err
	}
	if errors.Is(err, os.ErrNotExist) && req.Action == "undo-settings" {
		return controlResult{Status: "inactive"}, nil
	}
	if err != nil {
		return controlResult{}, err
	}
	if err := json.Unmarshal(data, &point); err != nil {
		return controlResult{}, err
	}
	switch req.Action {
	case "write-settings":
		if point.State != "ready" || time.Now().After(point.Deadline) {
			return controlResult{}, errors.New("restore point is not ready")
		}
		for _, entry := range point.Changes {
			if err := verifySetting(entry.Plan); err != nil {
				return controlResult{}, err
			}
		}
		point.State = "writing"
		if err := writePoint(path, point); err != nil {
			return controlResult{}, err
		}
		for i, entry := range point.Changes {
			if err := ctx.Err(); err != nil {
				return controlResult{}, err
			}
			plan := entry.Plan
			if strings.HasPrefix(plan.Key, "sqm:") {
				if plan.Preparation == sqmPackage {
					if err := installPackage(ctx, sqmPackage); err != nil {
						return controlResult{}, err
					}
					_, _, hash, err := settingFile(sqmConfig)
					if err != nil {
						return controlResult{}, err
					}
					point.Changes[i].SQMConfigAfter = hash
					if err := writePoint(path, point); err != nil {
						return controlResult{}, err
					}
				}
				if err := applySQM(change{Key: plan.Key, After: plan.After}); err != nil {
					return controlResult{}, err
				}
				continue
			}
			if len(entry.Queues) != 0 {
				applied, err := writeEgressQueues(entry)
				if err != nil {
					return controlResult{}, err
				}
				point.Changes[i].AppliedQueues = applied
				if err := writePoint(path, point); err != nil {
					return controlResult{}, err
				}
				continue
			}
			if plan.Key == "tcp_congestion_control" {
				if err := enableBBR(ctx, plan.Preparation); err != nil {
					return controlResult{}, err
				}
			}
			if err := atomicFile(plan.Path, settingContents(plan), 0644); err != nil {
				return controlResult{}, err
			}
			if err := writeParameter(plan.Key, plan.After); err != nil {
				return controlResult{}, err
			}
		}
		return controlResult{Status: "applied"}, nil
	case "finish-settings":
		if point.State != "writing" {
			return controlResult{}, errors.New("restore point has no applied settings")
		}
		point.State = "applied"
		return controlResult{Status: "applied"}, writePoint(path, point)
	case "undo-settings":
		return controlResult{Status: "restored"}, undoPoint(path, point)
	default:
		return controlResult{}, errors.New("unknown settings action")
	}
}

func undoPoint(path string, point restorePoint) error {
	if point.State == "restored" {
		return nil
	}
	if point.State != "ready" {
		currentBoot := systemBootID()
		rebooted := point.BootID != "" && currentBoot != "" && point.BootID != currentBoot
		for _, entry := range point.Changes {
			plan := entry.Plan
			if strings.HasPrefix(plan.Key, "sqm:") {
				if point.State == "applied" {
					iface, err := sqmInterface(plan.Key)
					if err != nil {
						return err
					}
					if _, err := inspectSQM(plan.Key); err != nil {
						if err := verifySQM(iface, plan.After); err != nil {
							return fmt.Errorf("SQM changed outside tcp-boost; review before restoring: %w", err)
						}
					}
				}
				data, _, hash, err := settingFile(sqmConfig)
				if err != nil {
					return err
				}
				if hash == plan.FileHash || hash == entry.SQMConfigAfter {
					continue
				}
				if plan.Preparation == sqmPackage && plan.FileHash == "absent" && entry.SQMConfigAfter == "" {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					packaged := isPackagedSQMConfig(ctx, data, hash)
					cancel()
					if packaged {
						continue
					}
				}
				return errors.New("SQM configuration changed outside tcp-boost; review before restoring")
			}
			if len(entry.Queues) != 0 {
				continue
			}
			value, err := readParameter(plan.Key)
			_, _, hash, fileErr := settingFile(plan.Path)
			candidate := fmt.Sprintf("%x", sha256.Sum256(settingContents(plan)))
			if err != nil || fileErr != nil || (value != plan.Before && value != plan.After) || (hash != plan.FileHash && hash != candidate) {
				return fmt.Errorf("%s changed outside tcp-boost; review before restoring", plan.Key)
			}
		}
		for _, entry := range point.Changes {
			plan := entry.Plan
			if strings.HasPrefix(plan.Key, "sqm:") {
				if err := restoreSQM(change{Key: plan.Key, After: plan.After}); err != nil {
					return err
				}
				if plan.Preparation == sqmPackage {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					err := removeSQMIfInstalled(ctx)
					cancel()
					if err != nil {
						return err
					}
				}
				continue
			}
			if len(entry.Queues) != 0 {
				if err := restoreEgressQueues(entry, rebooted); err != nil {
					return err
				}
				continue
			}
			if plan.FileHash == "absent" {
				if err := os.Remove(plan.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			} else if err := atomicFile(plan.Path, entry.Original, entry.Mode); err != nil {
				return err
			}
			if err := writeParameter(plan.Key, plan.Before); err != nil {
				return err
			}
			if plan.Key == "tcp_congestion_control" && plan.Preparation == bbrPackage {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				err := undoBBRPackage(ctx)
				cancel()
				if err != nil {
					return err
				}
			}
		}
	}
	point.State = "restored"
	return writePoint(path, point)
}

func recoverSettings(id string) error {
	path, err := restorePath(id)
	if err != nil {
		return err
	}
	for {
		lock, err := lockTrial(filepath.Join(trialDir, "session"))
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		var point restorePoint
		if err == nil {
			err = json.Unmarshal(data, &point)
		}
		if err != nil || point.State == "applied" || point.State == "restored" {
			lock.Close()
			return err
		}
		if time.Now().After(point.Deadline) {
			err := undoPoint(path, point)
			lock.Close()
			return err
		}
		lock.Close()
		time.Sleep(2 * time.Second)
	}
}

func settingsFiles() ([]string, error) {
	dir, err := stateDirectory()
	if err != nil {
		return nil, err
	}
	root := filepath.Join(dir, "restore")
	if err := verifyStateDir(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return filepath.Glob(filepath.Join(root, "*.json"))
}

func recoverIncompleteSettings() error {
	paths, err := settingsFiles()
	if err != nil {
		return err
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var point restorePoint
		if err := json.Unmarshal(data, &point); err != nil {
			return err
		}
		if point.State != "writing" && point.State != "ready" {
			continue
		}
		if err := undoPoint(path, point); err != nil {
			return err
		}
	}
	return nil
}
