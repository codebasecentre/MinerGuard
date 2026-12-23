//go:build darwin

package behavior

import (
	"sync"

	"github.com/ebitengine/purego"
)

var (
	cgIdleOnce      sync.Once
	cgIdleLoadErr   error
	cgIdleSecondsFn func(sourceStateID int32, eventType uint32) float64
)

func initDarwinIdle() error {
	cgIdleOnce.Do(func() {
		cg, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_LAZY)
		if err != nil {
			cgIdleLoadErr = err
			return
		}
		purego.RegisterLibFunc(&cgIdleSecondsFn, cg, "CGEventSourceSecondsSinceLastEventType")
	})
	return cgIdleLoadErr
}

// GetUserIdleSeconds queries CoreGraphics CGEventSourceSecondsSinceLastEventType via purego (zero CGO, zero os/exec).
func GetUserIdleSeconds() (float64, bool, error) {
	if err := initDarwinIdle(); err != nil {
		return 0, false, ErrIdleUnsupported
	}
	// kCGEventSourceStateCombinedSessionState = 0, kCGAnyInputEventType = 0xFFFFFFFF
	sec := cgIdleSecondsFn(0, 0xFFFFFFFF)
	if sec < 0 {
		return 0, false, ErrIdleUnsupported
	}
	return sec, true, nil
}
