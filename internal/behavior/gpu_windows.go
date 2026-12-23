//go:build windows

package behavior

import (
	"context"
	"os"
	"path/filepath"
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/windows"
)

type nvmlUtilization struct {
	gpu    uint32
	memory uint32
}

var (
	winNVMLOnce      sync.Once
	winNVMLAvailable bool
	nvmlInitFn       func() int32
	nvmlShutdownFn   func() int32
	nvmlCountFn      func(count *uint32) int32
	nvmlHandleFn     func(index uint32, device *uintptr) int32
	nvmlUtilFn       func(device uintptr, util *nvmlUtilization) int32
)

func initWindowsNVML() bool {
	winNVMLOnce.Do(func() {
		candidates := []string{"nvml.dll"}
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			candidates = append(candidates, filepath.Join(pf, "NVIDIA Corporation", "NVSMI", "nvml.dll"))
		}
		var dll *windows.DLL
		for _, path := range candidates {
			if d, err := windows.LoadDLL(path); err == nil {
				dll = d
				break
			}
		}
		if dll == nil {
			return
		}
		pInit, e1 := dll.FindProc("nvmlInit_v2")
		pShut, e2 := dll.FindProc("nvmlShutdown")
		pCount, e3 := dll.FindProc("nvmlDeviceGetCount_v2")
		pHandle, e4 := dll.FindProc("nvmlDeviceGetHandleByIndex_v2")
		pUtil, e5 := dll.FindProc("nvmlDeviceGetUtilizationRates")
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
			return
		}
		purego.RegisterFunc(&nvmlInitFn, pInit.Addr())
		purego.RegisterFunc(&nvmlShutdownFn, pShut.Addr())
		purego.RegisterFunc(&nvmlCountFn, pCount.Addr())
		purego.RegisterFunc(&nvmlHandleFn, pHandle.Addr())
		purego.RegisterFunc(&nvmlUtilFn, pUtil.Addr())
		winNVMLAvailable = true
	})
	return winNVMLAvailable
}

func sampleNativeGPU(_ context.Context) float64 {
	if !initWindowsNVML() || nvmlInitFn() != 0 {
		return 0
	}
	defer nvmlShutdownFn()

	var maxGPU float64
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
	return maxGPU
}
