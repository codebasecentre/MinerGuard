//go:build windows

package remediation

import (
	"os"
	"strings"
	"testing"
)

func verifySymlinkFallback(t *testing.T, q *Quarantiner, linkPath string, symErr error) {
	t.Helper()
	if err := os.WriteFile(linkPath, []byte("dummy"), 0600); err != nil {
		t.Fatal(err)
	}
	q.copySafeFn = func(src, vault string) (string, string, error) {
		return copySafeToVaultWithAttrs(src, vault, func(string) (uint32, error) {
			return 0x400, nil // windows.FILE_ATTRIBUTE_REPARSE_POINT
		})
	}
	_, err := q.QuarantineProcess(55555, linkPath, "miner-link", []string{"reparse test"}, 90)
	if err == nil || !strings.Contains(err.Error(), "symlink/reparse point") {
		t.Fatalf("REM-03 failed: expected reparse point rejection (orig symlink err=%v), got %v", symErr, err)
	}
}
