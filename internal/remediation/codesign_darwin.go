//go:build darwin

package remediation

import (
	"strings"
	"sync"

	"github.com/ebitengine/purego"
)

const (
	kCFStringEncodingUTF8        uint32 = 0x08000100
	kSecCSCheckAllArchitectures  uint32 = 1 << 0
	kSecCSCheckNestedCode        uint32 = 1 << 3
	kSecCSStrictValidate         uint32 = 1 << 4
	kSecCSSigningInformation     uint32 = 1 << 1
)

var (
	secOnce              sync.Once
	secLoadErr           error
	cfURLCreatePathFn    func(alloc uintptr, buffer *byte, bufLen int, isDir bool) uintptr
	cfStrCreateCStrFn    func(alloc uintptr, cStr string, encoding uint32) uintptr
	cfDictGetValFn       func(dict, key uintptr) uintptr
	cfArrayCountFn       func(arr uintptr) int
	cfArrayGetValFn      func(arr uintptr, idx int) uintptr
	cfStrGetCStrFn       func(cfStr uintptr, buf *byte, bufSize int, encoding uint32) bool
	cfReleaseFn          func(cf uintptr)
	secStaticCodePathFn  func(url uintptr, flags uint32, code *uintptr) int32
	secStaticCheckValFn  func(code uintptr, flags uint32, req uintptr) int32
	secCopySignInfoFn    func(code uintptr, flags uint32, info *uintptr) int32
	secCertCopyCNFn      func(cert uintptr, commonName *uintptr) int32
)

func initDarwinCodesign() error {
	secOnce.Do(func() {
		cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY)
		if err != nil {
			secLoadErr = err
			return
		}
		sec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_LAZY)
		if err != nil {
			secLoadErr = err
			return
		}
		purego.RegisterLibFunc(&cfURLCreatePathFn, cf, "CFURLCreateFromFileSystemRepresentation")
		purego.RegisterLibFunc(&cfStrCreateCStrFn, cf, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&cfDictGetValFn, cf, "CFDictionaryGetValue")
		purego.RegisterLibFunc(&cfArrayCountFn, cf, "CFArrayGetCount")
		purego.RegisterLibFunc(&cfArrayGetValFn, cf, "CFArrayGetValueAtIndex")
		purego.RegisterLibFunc(&cfStrGetCStrFn, cf, "CFStringGetCString")
		purego.RegisterLibFunc(&cfReleaseFn, cf, "CFRelease")

		purego.RegisterLibFunc(&secStaticCodePathFn, sec, "SecStaticCodeCreateWithPath")
		purego.RegisterLibFunc(&secStaticCheckValFn, sec, "SecStaticCodeCheckValidity")
		purego.RegisterLibFunc(&secCopySignInfoFn, sec, "SecCodeCopySigningInformation")
		purego.RegisterLibFunc(&secCertCopyCNFn, sec, "SecCertificateCopyCommonName")
	})
	return secLoadErr
}

// VerifyPublisherSignature verifies macOS code signatures natively via Apple Security.framework (FR-06.4, zero os/exec, zero CGO).
func VerifyPublisherSignature(exePath string, allowedPublishers []string) (bool, string) {
	if exePath == "" || len(allowedPublishers) == 0 {
		return false, ""
	}
	if err := initDarwinCodesign(); err != nil {
		return false, ""
	}

	pathBytes := []byte(exePath)
	if len(pathBytes) == 0 {
		return false, ""
	}
	urlRef := cfURLCreatePathFn(0, &pathBytes[0], len(pathBytes), false)
	if urlRef == 0 {
		return false, ""
	}
	defer cfReleaseFn(urlRef)

	var staticCode uintptr
	if secStaticCodePathFn(urlRef, 0, &staticCode) != 0 || staticCode == 0 {
		return false, ""
	}
	defer cfReleaseFn(staticCode)

	strictFlags := kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode
	if secStaticCheckValFn(staticCode, strictFlags, 0) != 0 {
		return false, ""
	}

	var infoDict uintptr
	if secCopySignInfoFn(staticCode, kSecCSSigningInformation, &infoDict) != 0 || infoDict == 0 {
		return false, ""
	}
	defer cfReleaseFn(infoDict)

	certsKey := cfStrCreateCStrFn(0, "certificates", kCFStringEncodingUTF8)
	if certsKey == 0 {
		return false, ""
	}
	defer cfReleaseFn(certsKey)

	certsArr := cfDictGetValFn(infoDict, certsKey)
	if certsArr == 0 {
		return false, ""
	}

	count := cfArrayCountFn(certsArr)
	for i := 0; i < count; i++ {
		certRef := cfArrayGetValFn(certsArr, i)
		if certRef == 0 {
			continue
		}
		var cnRef uintptr
		if secCertCopyCNFn(certRef, &cnRef) != 0 || cnRef == 0 {
			continue
		}
		buf := make([]byte, 512)
		ok := cfStrGetCStrFn(cnRef, &buf[0], len(buf), kCFStringEncodingUTF8)
		cfReleaseFn(cnRef)
		if !ok {
			continue
		}
		auth := strings.TrimRight(string(buf), "\x00")
		authLower := strings.ToLower(auth)
		for _, pub := range allowedPublishers {
			pub = strings.TrimSpace(pub)
			if pub != "" && strings.Contains(authLower, strings.ToLower(pub)) {
				return true, strings.TrimSpace(auth)
			}
		}
	}
	return false, ""
}
