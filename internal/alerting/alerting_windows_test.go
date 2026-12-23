//go:build windows

package alerting

import "testing"

func TestCopyUTF16Fixed_TruncationAndNulTermination(t *testing.T) {
	var buf [8]uint16
	copyUTF16Fixed(buf[:], "MinerGuardAlertLongTitle")
	if buf[len(buf)-1] != 0 {
		t.Fatalf("expected trailing NUL terminator after truncation")
	}
	var empty [4]uint16
	copyUTF16Fixed(empty[:], "abc\x00def") // embedded NUL returns err safely without panic
}
