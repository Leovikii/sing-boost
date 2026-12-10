package main

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const sqmLib = "/usr/lib/sqm"
const sqmPackage = "sqm-scripts"
const sqmConfig = "/etc/config/sqm"

func validSQMRates(download, upload int) bool {
	return download > 0 && download <= 10_000_000 && upload > 0 && upload <= 10_000_000
}

func canonicalSQMRates(value, separator string) (string, error) {
	download, upload, ok := strings.Cut(strings.TrimSpace(value), separator)
	down, downErr := strconv.Atoi(strings.TrimSpace(download))
	up, upErr := strconv.Atoi(strings.TrimSpace(upload))
	if !ok || downErr != nil || upErr != nil || !validSQMRates(down, up) {
		return "", errors.New("SQM 请输入下行/上行速率（kbit/s）")
	}
	return fmt.Sprintf("%d:%d", down, up), nil
}

func sqmPlanForPeer(ctx context.Context, connection string) (controlResult, error) {
	if requireOS("openwrt") != nil {
		return controlResult{Status: "unsupported"}, nil
	}
	peer, err := netip.ParseAddrPort(connection)
	if err != nil {
		return controlResult{}, err
	}
	iface, err := lookupEgress(ctx, peer.Addr().Unmap().String(), false)
	if err != nil {
		return controlResult{}, err
	}
	return inspectSQMPlan(ctx, "sqm:"+iface)
}

func inspectSQMPlan(ctx context.Context, key string) (controlResult, error) {
	if err := requireOS("openwrt"); err != nil {
		return controlResult{}, err
	}
	iface, err := sqmInterface(key)
	if err != nil {
		return controlResult{}, err
	}
	_, _, hash, err := settingFile(sqmConfig)
	if err != nil {
		return controlResult{}, err
	}
	if hash != "absent" {
		out, err := exec.CommandContext(ctx, "uci", "-q", "show", "sqm").Output()
		if err != nil {
			return controlResult{}, fmt.Errorf("inspect existing SQM configuration: %w", err)
		}
		if strings.Contains(string(out), ".enabled='1'") || strings.Contains(string(out), ".enabled=1") {
			return controlResult{Status: "preserved", Value: "existing SQM preserved"}, nil
		}
	}
	if _, err := os.Stat(sqmState(iface)); err == nil {
		return controlResult{Status: "preserved", Value: iface + ": existing SQM preserved"}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return controlResult{}, err
	}
	before, err := inspectSQM(key)
	if err != nil {
		return controlResult{}, err
	}
	plan := &settingPlan{Key: key, Before: before, Path: sqmConfig, FileHash: hash, Reason: "SQM " + iface}
	if _, err := os.Stat(filepath.Join(sqmLib, "start-sqm")); errors.Is(err, os.ErrNotExist) {
		if hash != "absent" {
			return controlResult{}, errors.New("existing SQM configuration requires its installed package")
		}
		plan.Preparation = sqmPackage
	} else if err != nil {
		return controlResult{}, err
	}
	return controlResult{Plan: plan}, nil
}

func sqmInterface(key string) (string, error) {
	iface, err := queueInterface("queue:" + strings.TrimPrefix(key, "sqm:"))
	if err == nil && iface == "lo" {
		err = errors.New("SQM requires a routed interface")
	}
	return iface, err
}

func sqmState(iface string) string { return "/var/run/sqm/" + iface + ".state" }

func sqmIFB(iface string) string {
	value := "ifb4" + iface
	return value[:min(len(value), 15)]
}

func inspectSQM(key string) (string, error) {
	iface, err := sqmInterface(key)
	if err != nil {
		return "", err
	}
	for _, path := range []string{sqmState(iface), "/sys/class/net/" + sqmIFB(iface)} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("SQM state or IFB already exists for %s", iface)
		}
	}
	device, err := net.InterfaceByName(iface)
	if err != nil {
		return "", err
	}
	queues, err := kernelQueues(device.Index)
	if err != nil {
		return "", err
	}
	if len(queues) == 1 && queues[0].Parent == queueRoot && queues[0].Kind == "noqueue" {
		return "noqueue", nil
	}
	return "", errors.New("temporary SQM requires a logical egress with only its original noqueue")
}

func sqmCommand(iface, action, rates string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	download, upload, ok := strings.Cut(rates, ":")
	down, _ := strconv.Atoi(download)
	up, _ := strconv.Atoi(upload)
	if !ok || !validSQMRates(down, up) {
		return errors.New("invalid saved SQM rates")
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sqmLib, action+"-sqm"))
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "IFACE=" + iface, "SCRIPT=piece_of_cake.qos",
		"QDISC=cake", "LINKLAYER=none", "USE_MQ=0", "SQM_DEBUG=0",
		"DOWNLINK=" + download, "UPLINK=" + upload, "CLEANUP=0",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s SQM on %s: %w: %s", action, iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func hasSQMQueue(iface string, root bool, kind string) bool {
	device, err := net.InterfaceByName(iface)
	if err != nil {
		return false
	}
	list, err := kernelQueues(device.Index)
	return err == nil && slices.ContainsFunc(list, func(q egressQueue) bool {
		return (q.Parent == queueRoot) == root && q.Kind == kind
	})
}

func cakeRate(options []byte) uint64 {
	const cakeBaseRate64 = 2 // TCA_CAKE_BASE_RATE64
	for len(options) >= 4 {
		length := int(binary.NativeEndian.Uint16(options))
		aligned := (length + 3) &^ 3
		if length < 4 || aligned > len(options) {
			break
		}
		if binary.NativeEndian.Uint16(options[2:])&0x3fff == cakeBaseRate64 && length == 12 {
			return binary.NativeEndian.Uint64(options[4:12])
		}
		options = options[aligned:]
	}
	return 0
}

func checkCakeRate(iface, rate string) error {
	kbit, err := strconv.ParseUint(rate, 10, 32)
	if err != nil || kbit == 0 {
		return errors.New("invalid saved SQM rate")
	}
	device, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	queues, err := kernelQueues(device.Index)
	if err != nil {
		return err
	}
	for _, q := range queues {
		if q.Parent == queueRoot && q.Kind == "cake" {
			actual := cakeRate(q.Options)
			if actual == kbit*125 {
				return nil
			}
			return fmt.Errorf("SQM %s rate is %d bit/s, expected %d kbit/s", iface, actual*8, kbit)
		}
	}
	return fmt.Errorf("SQM CAKE root is missing on %s", iface)
}

func verifySQM(iface, rates string) error {
	if _, err := os.Stat(sqmState(iface)); err != nil {
		return fmt.Errorf("SQM active state unavailable: %w", err)
	}
	if !hasSQMQueue(iface, false, "ingress") {
		return errors.New("SQM ingress readback failed")
	}
	download, upload, _ := strings.Cut(rates, ":")
	if err := checkCakeRate(iface, upload); err != nil {
		return err
	}
	return checkCakeRate(sqmIFB(iface), download)
}

func applySQM(value change) error {
	iface, err := sqmInterface(value.Key)
	if err != nil {
		return err
	}
	if err := sqmCommand(iface, "start", value.After); err != nil {
		return err
	}
	return verifySQM(iface, value.After)
}

func restoreSQM(value change) error {
	iface, err := sqmInterface(value.Key)
	if err != nil {
		return err
	}
	if _, err := inspectSQM(value.Key); err == nil {
		return nil
	}
	if _, err := os.Stat(sqmState(iface)); err != nil {
		return fmt.Errorf("SQM startup left no state file; inspect %s before undoing partial changes: %w", iface, err)
	}
	if err := sqmCommand(iface, "stop", value.After); err != nil {
		return err
	}
	_, err = inspectSQM(value.Key)
	return err
}

func removeSQMIfInstalled(ctx context.Context) error {
	installed, err := openWrtPackageInstalled(ctx, sqmPackage)
	if err != nil || !installed {
		return err
	}
	if err := removeOpenWrtPackage(ctx, sqmPackage); err != nil {
		return err
	}
	if _, err := os.Lstat(sqmConfig); !errors.Is(err, os.ErrNotExist) {
		return errors.New("SQM package configuration was not removed")
	}
	return nil
}

func isPackagedSQMConfig(ctx context.Context, data []byte, hash string) bool {
	if _, err := exec.LookPath("apk"); err == nil {
		out, err := exec.CommandContext(ctx, "apk", "--no-network", "manifest", sqmPackage).Output()
		return err == nil && matchesSQMAPKManifest(out, hash)
	}
	out, err := exec.CommandContext(ctx, "opkg", "status", sqmPackage).Output()
	if err != nil {
		return false
	}
	// opkg lists its conffile digests in the installed package record.
	digest := fmt.Sprintf("%x", md5.Sum(data))
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == sqmConfig && fields[1] == digest {
			return true
		}
	}
	return false
}

func matchesSQMAPKManifest(out []byte, hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && "/"+strings.TrimPrefix(fields[1], "/") == sqmConfig {
			return fields[0] == "sha256-160:"+hash[:40] || fields[0] == "sha256:"+hash
		}
	}
	return false
}
