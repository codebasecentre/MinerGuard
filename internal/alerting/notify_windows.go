//go:build windows

package alerting

import (
	"encoding/binary"
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/windows"
)

const (
	nimAdd      uint32 = 0x00000000
	nimDelete   uint32 = 0x00000002
	nifInfo     uint32 = 0x00000010
	niifWarning uint32 = 0x00000002
)

type notifyIconDataW struct {
	cbSize            uint32
	pad0              uint32
	hWnd              uint64
	uID               uint32
	uFlags            uint32
	uCallbackMessage  uint32
	pad1              uint32
	hIcon             uint64
	szTip             [128]uint16
	dwState           uint32
	dwStateMask       uint32
	szInfo            [256]uint16
	uTimeoutOrVersion uint32
	szInfoTitle       [64]uint16
	dwInfoFlags       uint32
	guidItem          windows.GUID
	hBalloonIcon      uint64
}

var (
	shell32DLL          = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIcon = shell32DLL.NewProc("Shell_NotifyIconW")
	notifyOnce          sync.Once
	shellNotifyIconWFn  func(dwMessage uint32, lpData *notifyIconDataW) uint32
	notifyLoadErr       error
)

func initShellNotifyIcon() error {
	notifyOnce.Do(func() {
		if err := shell32DLL.Load(); err != nil {
			notifyLoadErr = err
			return
		}
		if err := procShellNotifyIcon.Find(); err != nil {
			notifyLoadErr = err
			return
		}
		purego.RegisterFunc(&shellNotifyIconWFn, procShellNotifyIcon.Addr())
	})
	return notifyLoadErr
}

func copyUTF16Fixed(dst []uint16, s string) {
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	n := copy(dst, u16)
	if n > 0 && n == len(dst) {
		dst[len(dst)-1] = 0
	}
}

func sendNativeNotification(title, body string) error {
	if err := initShellNotifyIcon(); err != nil {
		return err
	}

	nid := notifyIconDataW{
		cbSize:            uint32(binary.Size(notifyIconDataW{})),
		uID:               1,
		uFlags:            nifInfo,
		uTimeoutOrVersion: 5000,
		dwInfoFlags:       niifWarning,
	}
	copyUTF16Fixed(nid.szInfoTitle[:], title)
	copyUTF16Fixed(nid.szInfo[:], body)

	_ = shellNotifyIconWFn(nimAdd, &nid)
	_ = shellNotifyIconWFn(nimDelete, &nid)
	return nil
}
