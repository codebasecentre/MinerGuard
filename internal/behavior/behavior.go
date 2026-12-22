package behavior

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"minerguard/internal/types"
)

var (
	// ErrIdleUnsupported indicates headless/non-interactive environments without an idle timer.
	ErrIdleUnsupported = errors.New("idle_unsupported")

	processMonitorNames = map[string]bool{
		"taskmgr.exe":      true,
		"procexp.exe":      true,
		"procexp64.exe":    true,
		"activity monitor": true,
		"htop":             true,
		"top":              true,
		"btop":             true,
	}
)

const (
	DefaultWindowDuration = 30 * time.Second
	DefaultSampleInterval = 2 * time.Second
)

// RawProcSample holds raw process CPU/name reading before core-count normalization.
type RawProcSample struct {
	PID        int32
	Name       string
	RawCPUPct  float64
	Normalized bool // true if RawCPUPct is already normalized across all logical cores (e.g. Windows gopsutil)
}

// SamplePoint records one timestamped CPU/GPU sample for a process alongside system idle state.
type SamplePoint struct {
	Timestamp     time.Time
	CPUPercent    float64
	GPUPercent    float64
	UserIdleSec   float64
	IdleSupported bool
	MonitorActive bool
}

// Monitor tracks sliding-window CPU/GPU samples per PID to detect sustained load and idle-evasion (FR-03).
type Monitor struct {
	WindowDuration time.Duration
	SampleInterval time.Duration
	NumCPU         int
	history        map[int32][]SamplePoint
	sampleProcs    func(ctx context.Context) ([]RawProcSample, error)
	getIdle        func() (float64, bool, error)
	sampleGPU      func(ctx context.Context) float64
	nowFunc        func() time.Time
}

// NewMonitor creates a behavioral Monitor with 30s window and 2s interval defaults.
func NewMonitor(window, interval time.Duration) *Monitor {
	if window <= 0 {
		window = DefaultWindowDuration
	}
	if interval <= 0 {
		interval = DefaultSampleInterval
	}
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	return &Monitor{
		WindowDuration: window,
		SampleInterval: interval,
		NumCPU:         cpus,
		history:        make(map[int32][]SamplePoint),
		sampleProcs:    defaultSampleProcs,
		getIdle:        GetUserIdleSeconds,
		sampleGPU:      sampleGPUUtilization,
		nowFunc:        time.Now,
	}
}

func defaultSampleProcs(ctx context.Context) ([]RawProcSample, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]RawProcSample, 0, len(procs))
	for _, p := range procs {
		name, err := p.Name()
		if err != nil {
			continue
		}
		cpuPct, err := p.CPUPercent()
		if err != nil {
			continue
		}
		out = append(out, RawProcSample{
			PID:        p.Pid,
			Name:       name,
			RawCPUPct:  cpuPct,
			Normalized: runtime.GOOS == "windows",
		})
	}
	return out, nil
}

// SampleOnce collects current CPU, optional GPU, user-idle time, and process-monitor presence.
func (m *Monitor) SampleOnce(ctx context.Context) (warnings []string) {
	now := m.nowFunc()
	idleSec, idleSupported, idleErr := m.getIdle()
	if idleErr != nil && !errors.Is(idleErr, ErrIdleUnsupported) {
		warnings = append(warnings, idleErr.Error())
	}

	gpuPct := m.sampleGPU(ctx)

	rawSamples, err := m.sampleProcs(ctx)
	if err != nil {
		return warnings
	}

	numCPU := float64(m.NumCPU)
	if numCPU < 1 {
		numCPU = 1
	}

	monitorActive := false
	type normSample struct {
		pid int32
		cpu float64
	}
	samples := make([]normSample, 0, len(rawSamples))
	for _, rs := range rawSamples {
		if processMonitorNames[strings.ToLower(strings.TrimSpace(rs.Name))] {
			monitorActive = true
		}
		cpuPct := rs.RawCPUPct
		if !rs.Normalized && numCPU > 1 {
			cpuPct = cpuPct / numCPU
		}
		samples = append(samples, normSample{pid: rs.PID, cpu: cpuPct})
	}

	cutoff := now.Add(-m.WindowDuration)
	activePIDs := make(map[int32]bool, len(samples))
	for _, s := range samples {
		activePIDs[s.pid] = true
		pts := append(m.history[s.pid], SamplePoint{
			Timestamp:     now,
			CPUPercent:    s.cpu,
			GPUPercent:    gpuPct,
			UserIdleSec:   idleSec,
			IdleSupported: idleSupported,
			MonitorActive: monitorActive,
		})
		trimmed := pts[:0]
		for _, pt := range pts {
			if !pt.Timestamp.Before(cutoff) {
				trimmed = append(trimmed, pt)
			}
		}
		m.history[s.pid] = trimmed
	}

	for pid := range m.history {
		if !activePIDs[pid] {
			delete(m.history, pid)
		}
	}

	return warnings
}

// SignalsForPID computes FR-03 behavioral signals for a PID from its sliding-window history.
func (m *Monitor) SignalsForPID(pid int32) types.BehavioralSignals {
	return EvaluateWindow(m.history[pid])
}

// AverageCPU returns the normalized sliding-window average CPU% for a PID.
func (m *Monitor) AverageCPU(pid int32) float64 {
	pts := m.history[pid]
	if len(pts) == 0 {
		return 0
	}
	var sum float64
	for _, pt := range pts {
		sum += pt.CPUPercent
	}
	return sum / float64(len(pts))
}

// EvaluateWindow evaluates sustained high CPU (>70%) and idle-evasion throttling per FR-03.3.
func EvaluateWindow(pts []SamplePoint) types.BehavioralSignals {
	if len(pts) == 0 {
		return types.BehavioralSignals{}
	}

	var sumCPU float64
	highCount := 0
	for _, pt := range pts {
		sumCPU += pt.CPUPercent
		if pt.CPUPercent > 70.0 {
			highCount++
		}
	}
	avgCPU := sumCPU / float64(len(pts))
	sustained := len(pts) >= 2 && (avgCPU > 70.0 || highCount*2 >= len(pts))

	// Idle-evasion heuristic (FR-03.3):
	// (1) > 60% CPU/GPU while user idle > 60s, AND
	// (2) throttles down by > 40% within 5s of user input or launch of a process monitor.
	evasion := false
	for i := 0; i < len(pts); i++ {
		hi := pts[i]
		peakLoad := maxFloat(hi.CPUPercent, hi.GPUPercent)
		if !hi.IdleSupported || hi.UserIdleSec <= 60.0 || peakLoad <= 60.0 {
			continue
		}
		for j := i + 1; j < len(pts); j++ {
			lo := pts[j]
			dt := lo.Timestamp.Sub(hi.Timestamp)
			if dt < 0 || dt > 5*time.Second {
				continue
			}
			userReturned := lo.UserIdleSec < 5.0 || lo.MonitorActive
			if !userReturned {
				continue
			}
			postLoad := maxFloat(lo.CPUPercent, lo.GPUPercent)
			dropRatio := (peakLoad - postLoad) / peakLoad
			if dropRatio > 0.40 {
				evasion = true
				break
			}
		}
		if evasion {
			break
		}
	}

	return types.BehavioralSignals{
		SustainedHighCPU: sustained,
		IdleEvasion:      evasion,
	}
}

func sampleGPUUtilization(ctx context.Context) float64 {
	return sampleGPUWith(ctx, exec.LookPath, func(c context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(c, name, args...).Output()
	})
}

func sampleGPUWith(ctx context.Context, lookPath func(string) (string, error), runCmd func(context.Context, string, ...string) ([]byte, error)) float64 {
	if path, err := lookPath("nvidia-smi"); err == nil && path != "" {
		qCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		defer cancel()
		if out, err := runCmd(qCtx, path, "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"); err == nil {
			if v := ParseNvidiaSMIOutput(string(out)); v > 0 {
				return v
			}
		}
	}

	if path, err := lookPath("rocm-smi"); err == nil && path != "" {
		qCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		defer cancel()
		if out, err := runCmd(qCtx, path, "--showuse", "--csv"); err == nil {
			if v := ParseROCmSMIOutput(string(out)); v > 0 {
				return v
			}
		}
	}
	return 0
}

// ParseNvidiaSMIOutput parses stdout from `nvidia-smi --query-gpu=utilization.gpu --format=csv,noheader,nounits`.
func ParseNvidiaSMIOutput(raw string) float64 {
	var maxGPU float64
	for _, line := range strings.Split(raw, "\n") {
		if v, err := strconv.ParseFloat(strings.TrimSpace(line), 64); err == nil && v > maxGPU {
			maxGPU = v
		}
	}
	return maxGPU
}

// ParseROCmSMIOutput parses stdout from `rocm-smi --showuse --csv`.
func ParseROCmSMIOutput(raw string) float64 {
	var maxGPU float64
	for _, line := range strings.Split(raw, "\n") {
		for _, field := range strings.Split(line, ",") {
			field = strings.TrimSuffix(strings.TrimSpace(field), "%")
			if v, err := strconv.ParseFloat(field, 64); err == nil && v > maxGPU && v <= 100 {
				maxGPU = v
			}
		}
	}
	return maxGPU
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
