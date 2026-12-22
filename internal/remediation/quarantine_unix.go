//go:build !windows

package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func terminatePID(pid int32, _ string) error {
	if err := syscall.Kill(int(pid), syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(int(pid), 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}

	if err := syscall.Kill(int(pid), syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	// Give OS brief moment to reap process fd.
	time.Sleep(100 * time.Millisecond)
	return nil
}

func copySafeToVault(srcPath, vaultDir string) (string, string, error) {
	fd, err := syscall.Open(srcPath, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", "", fmt.Errorf("O_NOFOLLOW open %s: %w", srcPath, err)
	}
	srcFile := os.NewFile(uintptr(fd), srcPath)
	defer srcFile.Close()

	info, err := srcFile.Stat()
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("refusing to quarantine non-regular file %s", srcPath)
	}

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
	if err := dstFile.Chmod(0600); err != nil {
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
	if err := os.Chmod(finalPath, 0600); err != nil {
		return "", "", err
	}
	cleanup = false
	return sum, finalPath, nil
}
