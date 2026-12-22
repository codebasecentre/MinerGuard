//go:build !windows

package remediation

import "testing"

func verifySymlinkFallback(t *testing.T, _ *Quarantiner, _ string, symErr error) {
	t.Helper()
	t.Fatalf("REM-03 failed: os.Symlink unexpectedly failed on Unix: %v", symErr)
}
