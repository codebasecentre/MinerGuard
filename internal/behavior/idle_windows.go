//go:build windows

package behavior

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32DLL            = windows.NewLazySystemDLL("user32.dll")
	procGetLastInputInfo = user32DLL.NewProc("GetLastInputInfo")
	kernel32DLL          = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount     = kernel32DLL.NewProc("GetTickCount")
)

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

// GetUserIdleSeconds returns user idle time in seconds using Windows GetLastInputInfo (pure Go, zero CGO).
func GetUserIdleSeconds() (float64, bool, error) {
	if err := user32DLL.Load(); err != nil {
		return 0, false, ErrIdleUnsupported
	}
	if err := kernel32DLL.Load(); err != nil {
		return 0, false, ErrIdleUnsupported
	}

	lii := lastInputInfo{cbSize: uint32(unsafe.Sizeof(lastInputInfo{}))}
	r1, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii)))
	if r1 == 0 {
		return 0, false, ErrIdleUnsupported
	}

	tick, _, _ := procGetTickCount.Call()
	nowMs := uint32(tick)
	idleMs := nowMs - lii.dwTime
	return float64(idleMs) / 1000.0, true, nil
}
