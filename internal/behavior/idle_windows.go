//go:build windows

package behavior

import (
	"encoding/binary"
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/windows"
)

var (
	user32DLL            = windows.NewLazySystemDLL("user32.dll")
	procGetLastInputInfo = user32DLL.NewProc("GetLastInputInfo")
	kernel32DLL          = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount     = kernel32DLL.NewProc("GetTickCount")

	idleOnce           sync.Once
	idleLoadErr        error
	getLastInputInfoFn func(*lastInputInfo) uint32
	getTickCountFn     func() uint32
)

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

func initIdleProcs() error {
	idleOnce.Do(func() {
		if err := user32DLL.Load(); err != nil {
			idleLoadErr = err
			return
		}
		if err := kernel32DLL.Load(); err != nil {
			idleLoadErr = err
			return
		}
		if err := procGetLastInputInfo.Find(); err != nil {
			idleLoadErr = err
			return
		}
		if err := procGetTickCount.Find(); err != nil {
			idleLoadErr = err
			return
		}
		purego.RegisterFunc(&getLastInputInfoFn, procGetLastInputInfo.Addr())
		purego.RegisterFunc(&getTickCountFn, procGetTickCount.Addr())
	})
	return idleLoadErr
}

// GetUserIdleSeconds returns user idle time in seconds using Windows GetLastInputInfo (pure Go, zero CGO, zero unsafe).
func GetUserIdleSeconds() (float64, bool, error) {
	if err := initIdleProcs(); err != nil {
		return 0, false, ErrIdleUnsupported
	}

	lii := lastInputInfo{cbSize: uint32(binary.Size(lastInputInfo{}))}
	if getLastInputInfoFn(&lii) == 0 {
		return 0, false, ErrIdleUnsupported
	}

	nowMs := getTickCountFn()
	idleMs := nowMs - lii.dwTime
	return float64(idleMs) / 1000.0, true, nil
}
