//go:build windows

package remediation

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrustDLL        = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust = wintrustDLL.NewProc("WinVerifyTrust")
	crypt32DLL         = windows.NewLazySystemDLL("crypt32.dll")
	procCryptQueryObj  = crypt32DLL.NewProc("CryptQueryObject")
	procCertGetNameW   = crypt32DLL.NewProc("CertGetNameStringW")
)

var winTrustActionGenericVerifyV2 = windows.GUID{
	Data1: 0x00AAC56B,
	Data2: 0xCD44,
	Data3: 0x11d0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

type winTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          windows.Handle
	pgKnownSubject *windows.GUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

const (
	wtdUIAll          = 1
	wtdUINone         = 2
	wtdRevokeNone     = 0
	wtdChoiceFile     = 1
	wtdStateVerify    = 1
	wtdStateClose     = 2
	certQueryObjFile  = 1
	certQueryFmtFlag  = 1 << 1
	certNameSimple    = 4
	certStoreCloseDef = 0
)

// VerifyPublisherSignature verifies Authenticode signatures via WinVerifyTrust and checks the signer name (FR-06.4).
func VerifyPublisherSignature(exePath string, allowedPublishers []string) (bool, string) {
	if exePath == "" || len(allowedPublishers) == 0 {
		return false, ""
	}
	if err := wintrustDLL.Load(); err != nil {
		return false, ""
	}

	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return false, ""
	}

	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: pathPtr,
	}

	trustData := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pFile:               &fileInfo,
		dwStateAction:       wtdStateVerify,
	}

	ret, _, _ := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&trustData)),
	)

	trustData.dwStateAction = wtdStateClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&trustData)),
	)

	if ret != 0 {
		return false, ""
	}

	signerName := extractAuthenticodeSigner(pathPtr)
	if signerName == "" {
		return false, ""
	}

	lowerSigner := strings.ToLower(signerName)
	for _, pub := range allowedPublishers {
		pub = strings.TrimSpace(pub)
		if pub != "" && strings.Contains(lowerSigner, strings.ToLower(pub)) {
			return true, signerName
		}
	}
	return false, ""
}

func extractAuthenticodeSigner(pathPtr *uint16) string {
	if err := crypt32DLL.Load(); err != nil {
		return ""
	}
	var encoding, contentType, formatType uint32
	var hStore windows.Handle
	var hMsg windows.Handle

	const (
		certQueryContentFlagPKCS7SignedEmbed = 1 << 10
		certQueryFormatFlagBinary            = 1 << 1
	)
	r1, _, _ := procCryptQueryObj.Call(
		certQueryObjFile,
		uintptr(unsafe.Pointer(pathPtr)),
		certQueryContentFlagPKCS7SignedEmbed,
		certQueryFormatFlagBinary,
		0,
		uintptr(unsafe.Pointer(&encoding)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&hStore)),
		uintptr(unsafe.Pointer(&hMsg)),
		0,
	)
	if r1 == 0 || hStore == 0 {
		return ""
	}
	defer windows.CertCloseStore(hStore, certStoreCloseDef)

	var ctx *windows.CertContext
	for {
		var err error
		ctx, err = windows.CertEnumCertificatesInStore(hStore, ctx)
		if err != nil || ctx == nil {
			break
		}
		buf := make([]uint16, 256)
		n, _, _ := procCertGetNameW.Call(
			uintptr(unsafe.Pointer(ctx)),
			certNameSimple,
			0,
			0,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if n > 1 {
			name := windows.UTF16ToString(buf[:n-1])
			if name != "" {
				windows.CertFreeCertificateContext(ctx)
				return name
			}
		}
	}
	return ""
}
