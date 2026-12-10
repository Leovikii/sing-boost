package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const bbrPackage = "kmod-tcp-bbr"

func bbrAvailable() bool {
	algorithms, _ := readParameter("tcp_available_congestion_control")
	return slices.Contains(strings.Fields(algorithms), "bbr")
}

func bbrPreparation() (string, error) {
	if bbrAvailable() {
		return "", nil
	}
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		return "", err
	}
	root := filepath.Join("/lib/modules", unix.ByteSliceToString(uname.Release[:]))
	for _, pattern := range []string{"tcp_bbr.ko*", "kernel/net/ipv4/tcp_bbr.ko*"} {
		files, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return "", err
		}
		if len(files) != 0 {
			return "tcp_bbr", nil
		}
	}
	if requireOS("openwrt") == nil {
		for _, manager := range []string{"apk", "opkg"} {
			if _, err := exec.LookPath(manager); err == nil {
				return bbrPackage, nil
			}
		}
	}
	return "", errors.New("BBR is unavailable in the running kernel")
}

func enableBBR(ctx context.Context, preparation string) error {
	if bbrAvailable() {
		return nil
	}
	if preparation == bbrPackage {
		if err := installPackage(ctx, bbrPackage); err != nil {
			return err
		}
	}
	if bbrAvailable() {
		return nil
	}
	if out, err := exec.CommandContext(ctx, "modprobe", "tcp_bbr").CombinedOutput(); err != nil {
		return fmt.Errorf("load tcp_bbr: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if !bbrAvailable() {
		return errors.New("tcp_bbr did not register BBR")
	}
	return nil
}

func openWrtPackageInstalled(ctx context.Context, name string) (bool, error) {
	if _, err := exec.LookPath("apk"); err == nil {
		err := exec.CommandContext(ctx, "apk", "--no-network", "info", "-e", name).Run()
		var status *exec.ExitError
		if errors.As(err, &status) && status.ExitCode() == 1 && ctx.Err() == nil {
			return false, nil
		}
		return err == nil, err
	}
	out, err := exec.CommandContext(ctx, "opkg", "status", name).Output()
	return strings.Contains(string(out), " installed"), err
}

func removeOpenWrtPackage(ctx context.Context, name string) error {
	manager, args := "opkg", []string{"--autoremove", "remove", name}
	if _, err := exec.LookPath("apk"); err == nil {
		manager, args = "apk", []string{"del", name}
	}
	if out, err := exec.CommandContext(ctx, manager, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("remove %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func undoBBRPackage(ctx context.Context) error {
	installed, err := openWrtPackageInstalled(ctx, bbrPackage)
	if err != nil {
		return err
	}
	_, fileErr := os.Lstat(packagedBBRDefault)
	if !installed {
		if errors.Is(fileErr, os.ErrNotExist) {
			return nil
		}
		return errors.New("unexpected BBR configuration after package removal")
	}
	if err := checkPackagedBBRDefault(); err != nil {
		return err
	}
	if err := removeOpenWrtPackage(ctx, bbrPackage); err != nil {
		return err
	}
	if _, err := os.Lstat(packagedBBRDefault); !errors.Is(err, os.ErrNotExist) {
		return errors.New("BBR package configuration was not removed")
	}
	return nil
}

const packagedBBRDefault = "/etc/sysctl.d/12-tcp-bbr.conf"

func checkPackagedBBRDefault() error {
	info, err := os.Lstat(packagedBBRDefault)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("unexpected packaged BBR default file type")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var owner *exec.Cmd
	if _, err := exec.LookPath("apk"); err == nil {
		owner = exec.CommandContext(ctx, "apk", "info", "-W", packagedBBRDefault)
	} else {
		owner = exec.CommandContext(ctx, "opkg", "search", packagedBBRDefault)
	}
	if out, err := owner.Output(); err != nil || !strings.Contains(string(out), "kmod-tcp-bbr") {
		return errors.New("BBR default file ownership could not be verified")
	}
	config, err := os.ReadFile(packagedBBRDefault)
	if err != nil {
		return err
	}
	lines := []string{}
	for _, line := range strings.Split(string(config), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, strings.Join(strings.Fields(line), ""))
		}
	}
	if len(lines) != 1 || lines[0] != "net.ipv4.tcp_congestion_control=bbr" {
		return errors.New("packaged BBR default contains unexpected settings")
	}
	return nil
}

func restorePackagedBBRDefault() error {
	if err := checkPackagedBBRDefault(); err != nil {
		return err
	}
	config, err := os.ReadFile(packagedBBRDefault)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Keep the package and its configuration text without leaving a new
	// boot-time sysctl override after a temporary test.
	backup := packagedBBRDefault + ".tcp-boost-disabled"
	if err := os.Link(packagedBBRDefault, backup); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		old, err := os.ReadFile(backup)
		if err != nil || string(old) != string(config) {
			return errors.New("BBR default backup is already occupied")
		}
	}
	return os.Remove(packagedBBRDefault)
}

func installPackage(ctx context.Context, name string) error {
	// Package names come from the program, never from API requests.
	var manager string
	var install, query []string
	switch {
	case requireOS("debian") == nil:
		manager = "apt-get"
		install = []string{"-y", "--no-install-recommends", "install", name}
		query = []string{"apt-cache", "show", name}
	case requireOS("openwrt") == nil:
		if _, err := exec.LookPath("apk"); err == nil {
			manager = "apk"
			install = []string{"add", name}
			query = []string{"apk", "search", "--exact", name}
		} else {
			manager = "opkg"
			install = []string{"install", name}
			query = []string{"opkg", "list", name}
		}
	default:
		return errors.New("unsupported package manager")
	}
	resolved, err := exec.CommandContext(ctx, query[0], query[1:]...).Output()
	if err != nil || len(strings.TrimSpace(string(resolved))) == 0 {
		if err := exec.CommandContext(ctx, manager, "update").Run(); err != nil {
			return fmt.Errorf("refresh %s package index: %w", manager, err)
		}
	}
	if err := exec.CommandContext(ctx, manager, install...).Run(); err != nil {
		return fmt.Errorf("install %s: %w", name, err)
	}
	return nil
}

type qdisc struct {
	Kind, Handle string
	Root         bool
	Parent       string
	Options      map[string]json.RawMessage
}

func queueList(iface string) ([]qdisc, error) {
	out, err := exec.Command("tc", "-j", "qdisc", "show", "dev", iface).Output()
	if err != nil {
		return nil, fmt.Errorf("inspect %s queue: %w", iface, err)
	}
	var values []qdisc
	if err := json.Unmarshal(out, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func routeDevice(ctx context.Context, peer string) (string, error) {
	return lookupEgress(ctx, peer, true)
}

func lookupEgress(ctx context.Context, peer string, physical bool) (string, error) {
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return "", errors.New("a numeric peer IP is required for queue inspection")
	}
	out, err := exec.CommandContext(ctx, "ip", "-o", "route", "get", addr.String()).Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	i := slices.Index(fields, "dev")
	if i < 0 || i+1 == len(fields) {
		return "", errors.New("could not determine the egress device")
	}
	iface := fields[i+1]
	if physical && strings.HasPrefix(iface, "pppoe-") {
		out, err := exec.CommandContext(ctx, "ifstatus", strings.TrimPrefix(iface, "pppoe-")).Output()
		var status struct{ Device string }
		if err != nil || json.Unmarshal(out, &status) != nil || status.Device == "" {
			return "", errors.New("could not determine the physical PPPoE egress")
		}
		iface = status.Device
	}
	return iface, nil
}

func readQueue(key string) (string, error) {
	iface, err := queueInterface(key)
	if err != nil {
		return "", err
	}
	list, err := queueList(iface)
	if err != nil {
		return "", err
	}
	for _, q := range list {
		if q.Root {
			switch q.Handle {
			case "0:":
				return q.Kind, nil
			case "1:":
				return q.Handle + q.Kind, nil
			}
		}
	}
	return "", errors.New("could not verify the root queue")
}

func queueInterface(key string) (string, error) {
	iface, _ := strings.CutPrefix(key, "queue:")
	for _, ch := range iface {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.') {
			return "", errors.New("invalid queue interface")
		}
	}
	if iface == "" || len(iface) >= 16 {
		return "", errors.New("invalid queue interface")
	}
	return iface, nil
}

func writeQueue(key, value string) error {
	iface, err := queueInterface(key)
	if err != nil {
		return err
	}
	args := []string{"qdisc"}
	switch value {
	case "fq", "fq_codel":
		args = append(args, "del", "dev", iface, "root")
	case "1:fq", "1:fq_codel":
		args = append(args, "replace", "dev", iface, "root", "handle", "1:", strings.TrimPrefix(value, "1:"))
	default:
		return errors.New("unsupported root queue")
	}
	if err := exec.Command("tc", args...).Run(); err != nil {
		return err
	}
	actual, err := readQueue(key)
	if err == nil && actual != value {
		err = fmt.Errorf("queue readback %s instead of %s", actual, value)
	}
	return err
}
