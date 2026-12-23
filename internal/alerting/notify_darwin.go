//go:build darwin

package alerting

import (
	"sync"

	"github.com/ebitengine/purego"
)

const (
	kCFStringEncodingUTF8          uint32  = 0x08000100
	kCFUserNotificationCautionFlag uintptr = 2
)

var (
	cfOnce          sync.Once
	cfLoadErr       error
	cfStrCreateFn   func(alloc uintptr, cStr string, encoding uint32) uintptr
	cfNotifyNotice  func(timeout float64, flags uintptr, iconURL, soundURL, locURL, header, message, btnTitle uintptr) int32
	cfReleaseFn     func(cf uintptr)
)

func initCoreFoundationNotify() error {
	cfOnce.Do(func() {
		cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY)
		if err != nil {
			cfLoadErr = err
			return
		}
		purego.RegisterLibFunc(&cfStrCreateFn, cf, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&cfNotifyNotice, cf, "CFUserNotificationDisplayNotice")
		purego.RegisterLibFunc(&cfReleaseFn, cf, "CFRelease")
	})
	return cfLoadErr
}

func sendNativeNotification(title, body string) error {
	if err := initCoreFoundationNotify(); err != nil {
		return err
	}
	hdr := cfStrCreateFn(0, title, kCFStringEncodingUTF8)
	if hdr != 0 {
		defer cfReleaseFn(hdr)
	}
	msg := cfStrCreateFn(0, body, kCFStringEncodingUTF8)
	if msg != 0 {
		defer cfReleaseFn(msg)
	}
	_ = cfNotifyNotice(5.0, kCFUserNotificationCautionFlag, 0, 0, 0, hdr, msg, 0)
	return nil
}
