//go:build linux

package behavior

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/ebitengine/purego"
)

type nvmlUtilization struct {
	gpu    uint32
	memory uint32
}

var (
	nvmlOnce       sync.Once
	nvmlAvailable  bool
	nvmlInitFn     func() int32
	nvmlShutdownFn func() int32
	nvmlCountFn    func(count *uint32) int32
	nvmlHandleFn   func(index uint32, device *uintptr) int32
	nvmlUtilFn     func(device uintptr, util *nvmlUtilization) int32
)

func initLinuxNVML() bool {
	nvmlOnce.Do(func() {
		lib, err := purego.Dlopen("libnvidia-ml.so.1", purego.RTLD_LAZY)
		if err != nil {
			return
		}
		purego.RegisterLibFunc(&nvmlInitFn, lib, "nvmlInit_v2")
		purego.RegisterLibFunc(&nvmlShutdownFn, lib, "nvmlShutdown")
		purego.RegisterLibFunc(&nvmlCountFn, lib, "nvmlDeviceGetCount_v2")
		purego.RegisterLibFunc(&nvmlHandleFn, lib, "nvmlDeviceGetHandleByIndex_v2")
		purego.RegisterLibFunc(&nvmlUtilFn, lib, "nvmlDeviceGetUtilizationRates")
		nvmlAvailable = true
	})
	return nvmlAvailable
}

func sampleNativeGPU(_ context.Context) float64 {
	var maxGPU float64

	if initLinuxNVML() && nvmlInitFn() == 0 {
		defer nvmlShutdownFn()
		var count uint32
		if nvmlCountFn(&count) == 0 {
			for i := uint32(0); i < count; i++ {
				var dev uintptr
				var util nvmlUtilization
				if nvmlHandleFn(i, &dev) == 0 && nvmlUtilFn(dev, &util) == 0 {
					if float64(util.gpu) > maxGPU {
						maxGPU = float64(util.gpu)
					}
				}
			}
		}
	}

	// Read AMDGPU sysfs busy percent when present on Linux.
	if matches, err := filepath.Glob("/sys/class/drm/card*/device/gpu_busy_percent"); err == nil {
		for _, m := range matches {
			if raw, err := os.ReadFile(m); err == nil {
				if v, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64); err == nil && v > maxGPU && v <= 100 {
					maxGPU = v
				}
			}
		}
	}

	return maxGPU
}
