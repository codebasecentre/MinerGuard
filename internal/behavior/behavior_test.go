package behavior

import (
	"context"
	"errors"
	"math"
	"strconv"
	"testing"
	"time"
)

var errToolNotFound = errors.New("executable file not found")

// BEH-01: Normalized sliding-window CPU (8-core host, 640% raw -> 80% normalized over 30s @ 2s).
func TestBEH01_NormalizedSlidingWindowCPU(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	mon := NewMonitor(30*time.Second, 2*time.Second)
	mon.NumCPU = 8
	mon.nowFunc = func() time.Time { return now }
	mon.getIdle = func() (float64, bool, error) { return 0, false, ErrIdleUnsupported }
	mon.sampleGPU = func(context.Context) float64 { return 0 }
	mon.sampleProcs = func(context.Context) ([]RawProcSample, error) {
		return []RawProcSample{
			{PID: 777, Name: "miner", RawCPUPct: 640.0, Normalized: false},
		}, nil
	}

	for i := 0; i < 15; i++ {
		mon.SampleOnce(context.Background())
		now = now.Add(2 * time.Second)
	}

	avg := mon.AverageCPU(777)
	if math.Abs(avg-80.0) > 0.01 {
		t.Fatalf("BEH-01 failed: expected normalized average 80.0%%, got %.2f%%", avg)
	}
	sig := mon.SignalsForPID(777)
	if !sig.SustainedHighCPU {
		t.Fatalf("BEH-01 failed: expected sustained high CPU indicator (>70%%)")
	}
}

// BEH-02: GPU CLI parsing & graceful fallback when absent.
func TestBEH02_GPUCLIParsingAndFallback(t *testing.T) {
	val := sampleGPUWith(context.Background(),
		func(bin string) (string, error) {
			if bin == "nvidia-smi" {
				return "/usr/bin/nvidia-smi", nil
			}
			return "", errToolNotFound
		},
		func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("88\n12\n"), nil
		},
	)
	if val != 88.0 {
		t.Fatalf("BEH-02 failed: expected 88.0 from nvidia-smi, got %.1f", val)
	}

	rocmVal := sampleGPUWith(context.Background(),
		func(bin string) (string, error) {
			if bin == "rocm-smi" {
				return "/usr/bin/rocm-smi", nil
			}
			return "", errToolNotFound
		},
		func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("device,GPU use (%)\ncard0,91%\n"), nil
		},
	)
	if rocmVal != 91.0 {
		t.Fatalf("BEH-02 failed: expected 91.0 from rocm-smi, got %.1f", rocmVal)
	}

	absentVal := sampleGPUWith(context.Background(),
		func(string) (string, error) { return "", errToolNotFound },
		nil,
	)
	if absentVal != 0 {
		t.Fatalf("BEH-02 failed: expected 0 when GPU tools absent, got %.1f", absentVal)
	}
}

// BEH-03: Pure-Go macOS ioreg idle parser.
func TestBEH03_MacOSIORegIdleParser(t *testing.T) {
	sample := `+-o IOHIDSystem  <class IOHIDSystem, id 0x100000412, registered, matched, active, busy 0 (0 ms), retain 15>
    {
      "HIDIdleTime" = 95000000000
    }`
	sec, ok, err := ParseIORegIdleOutput(sample)
	if err != nil || !ok {
		t.Fatalf("BEH-03 failed: err=%v ok=%v", err, ok)
	}
	if math.Abs(sec-95.0) > 0.001 {
		t.Fatalf("BEH-03 failed: expected 95.0s, got %.3f", sec)
	}
}

// BEH-04: Linux headless idle fallback returns ErrIdleUnsupported.
func TestBEH04_LinuxHeadlessIdleFallback(t *testing.T) {
	sec, ok, err := QueryLinuxIdleWith(
		func(string) (string, error) { return "", errToolNotFound },
		nil,
	)
	if ok || sec != 0 || !errors.Is(err, ErrIdleUnsupported) {
		t.Fatalf("BEH-04 failed: expected ErrIdleUnsupported, got sec=%.1f ok=%v err=%v", sec, ok, err)
	}

	// Also verify xprintidle and busctl parsing branches.
	secXP, okXP, errXP := QueryLinuxIdleWith(
		func(name string) (string, error) {
			if name == "xprintidle" {
				return "/usr/bin/xprintidle", nil
			}
			return "", errToolNotFound
		},
		func(string, ...string) ([]byte, error) { return []byte("45000\n"), nil },
	)
	if errXP != nil || !okXP || math.Abs(secXP-45.0) > 0.01 {
		t.Fatalf("expected 45.0s from xprintidle, got sec=%.2f ok=%v err=%v", secXP, okXP, errXP)
	}

	usecAgo := uint64(time.Now().Add(-30 * time.Second).UnixMicro())
	secBus, okBus, errBus := QueryLinuxIdleWith(
		func(name string) (string, error) {
			if name == "busctl" {
				return "/usr/bin/busctl", nil
			}
			return "", errToolNotFound
		},
		func(string, ...string) ([]byte, error) {
			return []byte("t " + strconv.FormatUint(usecAgo, 10) + "\n"), nil
		},
	)
	if errBus != nil || !okBus || secBus < 25.0 {
		t.Fatalf("expected ~30s from busctl, got sec=%.2f ok=%v err=%v", secBus, okBus, errBus)
	}
}

// Covers live default providers, window trimming, and empty-window edge cases.
func TestBehavior_LiveSmokeAndWindowTrimming(t *testing.T) {
	mon := NewMonitor(0, 0)
	if mon.WindowDuration != DefaultWindowDuration || mon.SampleInterval != DefaultSampleInterval {
		t.Fatalf("expected default window/interval")
	}
	mon.SampleOnce(context.Background())
	if avg := mon.AverageCPU(999999); avg != 0 {
		t.Fatalf("expected 0 average CPU for unknown PID")
	}
	if sig := EvaluateWindow(nil); sig.IdleEvasion || sig.SustainedHighCPU {
		t.Fatalf("expected empty signals for nil window")
	}

	// Verify window trimming removes samples older than WindowDuration and evicts exited PIDs.
	t0 := time.Now()
	mon.nowFunc = func() time.Time { return t0 }
	mon.getIdle = func() (float64, bool, error) { return 10, true, nil }
	mon.sampleGPU = func(context.Context) float64 { return 0 }
	mon.sampleProcs = func(context.Context) ([]RawProcSample, error) {
		return []RawProcSample{{PID: 10, Name: "app", RawCPUPct: 20, Normalized: true}}, nil
	}
	mon.SampleOnce(context.Background())
	t0 = t0.Add(40 * time.Second)
	mon.sampleProcs = func(context.Context) ([]RawProcSample, error) {
		return []RawProcSample{{PID: 20, Name: "app2", RawCPUPct: 30, Normalized: true}}, nil
	}
	mon.SampleOnce(context.Background())
	if len(mon.history[10]) != 0 || len(mon.history[20]) != 1 {
		t.Fatalf("expected exited PID 10 evicted and PID 20 retained")
	}

	// Verify purego GetUserIdleSeconds executes without error or returns ErrIdleUnsupported.
	if sec, ok, err := GetUserIdleSeconds(); err != nil && !errors.Is(err, ErrIdleUnsupported) {
		t.Fatalf("GetUserIdleSeconds unexpected error: sec=%.2f ok=%v err=%v", sec, ok, err)
	}
}

// BEH-05 & BEH-06: Idle-evasion positive trigger and negative control.
func TestBEH05_BEH06_IdleEvasionPositiveAndNegative(t *testing.T) {
	now := time.Now()

	// BEH-05 (input return): 75% while idle >60s -> drops to 15% within 3s of user input.
	ptsInput := []SamplePoint{
		{Timestamp: now.Add(-3 * time.Second), CPUPercent: 75.0, UserIdleSec: 120.0, IdleSupported: true},
		{Timestamp: now, CPUPercent: 15.0, UserIdleSec: 1.0, IdleSupported: true},
	}
	if sig := EvaluateWindow(ptsInput); !sig.IdleEvasion {
		t.Fatalf("BEH-05 failed: expected IDLE_EVASION on >40%% drop after user input")
	}

	// BEH-05 (htop / Taskmgr.exe launch): 75% while idle >60s -> drops to 15% within 3s of monitor launch.
	ptsMon := []SamplePoint{
		{Timestamp: now.Add(-3 * time.Second), CPUPercent: 75.0, UserIdleSec: 90.0, IdleSupported: true, MonitorActive: false},
		{Timestamp: now, CPUPercent: 15.0, UserIdleSec: 93.0, IdleSupported: true, MonitorActive: true},
	}
	if sig := EvaluateWindow(ptsMon); !sig.IdleEvasion {
		t.Fatalf("BEH-05 failed: expected IDLE_EVASION on >40%% drop after Taskmgr.exe/htop launch")
	}

	// BEH-06 (negative control): stays at 80% before and after user input (e.g., ffmpeg render).
	ptsSteady := []SamplePoint{
		{Timestamp: now.Add(-4 * time.Second), CPUPercent: 80.0, UserIdleSec: 120.0, IdleSupported: true},
		{Timestamp: now, CPUPercent: 80.0, UserIdleSec: 1.0, IdleSupported: true},
	}
	if sig := EvaluateWindow(ptsSteady); sig.IdleEvasion {
		t.Fatalf("BEH-06 failed: steady 80%% CPU workload must NOT trigger idle-evasion")
	}
}
