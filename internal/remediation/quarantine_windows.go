//go:build windows

package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

func terminatePID(pid int32, exePath string) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(h)

	if err := windows.TerminateProcess(h, 1); err != nil {
		var exitCode uint32
		if getErr := windows.GetExitCodeProcess(h, &exitCode); getErr == nil && exitCode != 259 { // STILL_ACTIVE = 259
			return nil
		}
		return err
	}

	_, _ = windows.WaitForSingleObject(h, 3000)

	// Poll up to 3s for file-handle release on Windows before attempting copy/unlink.
	if exePath != "" {
		ptr, err := windows.UTF16PtrFromString(exePath)
		if err == nil {
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				fh, err := windows.CreateFile(ptr, windows.DELETE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
				if err == nil {
					_ = windows.CloseHandle(fh)
					break
				}
				if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	return nil
}

func copySafeToVault(srcPath, vaultDir string) (string, string, error) {
	return copySafeToVaultWithAttrs(srcPath, vaultDir, getWindowsFileAttributes)
}

func getWindowsFileAttributes(srcPath string) (uint32, error) {
	ptr, err := windows.UTF16PtrFromString(srcPath)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(ptr)
}

func copySafeToVaultWithAttrs(srcPath, vaultDir string, attrFn func(string) (uint32, error)) (string, string, error) {
	attrs, err := attrFn(srcPath)
	if err != nil {
		return "", "", err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", "", fmt.Errorf("refusing to quarantine symlink/reparse point %s", srcPath)
	}

	srcFile, err := os.Open(srcPath)
	if err != nil {
		return "", "", err
	}
	defer srcFile.Close()

	tmpPath := filepath.Join(vaultDir, fmt.Sprintf(".staging-%d.bin.tmp", time.Now().UnixNano()))
	dstFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return "", "", err
	}

	cleanup := true
	defer func() {
		if cleanup {
			dstFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dstFile, hasher), srcFile); err != nil {
		return "", "", err
	}
	if err := dstFile.Sync(); err != nil {
		return "", "", err
	}
	if err := dstFile.Close(); err != nil {
		return "", "", err
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	finalPath := filepath.Join(vaultDir, sum+".bin")
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return "", "", err
	}
	if err := applyRestrictiveNonExecuteACL(finalPath); err != nil {
		_ = os.Chmod(finalPath, 0600)
	}
	cleanup = false
	return sum, finalPath, nil
}

// applyRestrictiveNonExecuteACL sets a protected DACL granting the current user read/write only (no execute bits).
func applyRestrictiveNonExecuteACL(path string) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()

	tokUser, err := token.GetTokenUser()
	if err != nil {
		return err
	}

	access := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.DELETE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(tokUser.User.Sid),
		},
	}

	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{access}, nil)
	if err != nil {
		return err
	}

	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
}
