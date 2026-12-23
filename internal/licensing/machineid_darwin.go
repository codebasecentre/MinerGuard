//go:build darwin

package licensing

import (
	"fmt"
	"sync"

	"github.com/ebitengine/purego"
)

type darwinTimespec struct {
	sec  int64
	nsec int64
}

var (
	darwinUUIDOnce  sync.Once
	darwinUUIDErr   error
	getHostUUIDFn   func(id *byte, wait *darwinTimespec) int32
)

func initDarwinUUID() error {
	darwinUUIDOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_LAZY)
		if err != nil {
			darwinUUIDErr = err
			return
		}
		purego.RegisterLibFunc(&getHostUUIDFn, lib, "gethostuuid")
	})
	return darwinUUIDErr
}

func readOSMachineID() string {
	if err := initDarwinUUID(); err != nil {
		return "darwin-unknown-platform-uuid"
	}
	var uuid [16]byte
	wait := darwinTimespec{sec: 1, nsec: 0}
	if getHostUUIDFn(&uuid[0], &wait) != 0 {
		return "darwin-unknown-platform-uuid"
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}
