package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestApplyCheckpointsBothDevicesBeforeWriting(t *testing.T) {
	for _, fail := range []string{"", "debian:checkpoint", "debian:write-settings", "debian:finish-settings"} {
		t.Run(fail, func(t *testing.T) {
			var log []string
			fake := func(device string) controlFunc {
				return func(_ context.Context, req controlRequest) (controlResult, error) {
					event := device + ":" + req.Action
					log = append(log, event)
					if event == fail {
						return controlResult{}, errors.New("failed")
					}
					return controlResult{}, nil
				}
			}
			err := applySettings(t.Context(), []controlFunc{fake("openwrt"), fake("debian")}, [][]settingPlan{{{}}, {{}}}, "test", nil)
			want := []string{"openwrt:reserve", "debian:reserve", "openwrt:checkpoint", "debian:checkpoint"}
			if fail != "debian:checkpoint" {
				want = append(want, "openwrt:write-settings", "debian:write-settings")
			}
			if fail == "" || fail == "debian:finish-settings" {
				want = append(want, "openwrt:finish-settings", "debian:finish-settings")
			}
			if fail != "" {
				want = append(want, "debian:undo-settings", "openwrt:undo-settings")
			}
			want = append(want, "debian:release", "openwrt:release")
			if (err != nil) != (fail != "") || !reflect.DeepEqual(log, want) {
				t.Fatalf("%v, %v; want %v", err, log, want)
			}
		})
	}
}

func TestLocalReportRejectsRemoteWrite(t *testing.T) {
	_, err := applyReport(t.Context(), report{Mode: "local", Conclusion: "Test complete", Changes: []settingPlan{{Device: "remote"}}}, defaultTest())
	if err == nil || err.Error() != "local mode cannot change the remote device" {
		t.Fatal(err)
	}
}

func TestTransactionRecoveryRetriesOnlyPendingDevice(t *testing.T) {
	var calls []string
	online := false
	local := func(_ context.Context, req controlRequest) (controlResult, error) {
		calls = append(calls, "local:"+req.Action)
		return controlResult{}, nil
	}
	remote := func(_ context.Context, req controlRequest) (controlResult, error) {
		calls = append(calls, "remote:"+req.Action)
		if !online {
			return controlResult{}, errors.New("offline")
		}
		return controlResult{}, nil
	}
	pending := restoreTransactionParticipants(t.Context(), "test", []controlFunc{local, remote})
	if len(pending) != 1 {
		t.Fatalf("pending participants: %d", len(pending))
	}
	online = true
	if pending = restoreTransactionParticipants(t.Context(), "test", pending); len(pending) != 0 {
		t.Fatalf("pending participants after recovery: %d", len(pending))
	}
	want := []string{"local:reserve", "local:undo-settings", "local:release",
		"remote:reserve", "remote:reserve", "remote:undo-settings", "remote:release"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %v; want %v", calls, want)
	}
}
