//go:build windows

package remediation

import (
	"math/bits"
	"strings"
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/windows"
)

var (
	wintrustDLL        = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust = wintrustDLL.NewProc("WinVerifyTrust")
	crypt32DLL         = windows.NewLazySystemDLL("crypt32.dll")
	procCryptQueryObj  = crypt32DLL.NewProc("CryptQueryObject")
	procCertGetNameW   = crypt32DLL.NewProc("CertGetNameStringW")

	codesignOnce       sync.Once
	codesignLoadErr    error
	winVerifyTrustFn   func(hwnd uintptr, pgActionID *windows.GUID, pWVTData *winTrustData) uint32
	cryptQueryObjectFn func(dwObjectType uint32, pvObject *uint16, dwExpectedContentTypeFlags, dwExpectedFormatTypeFlags, dwFlags uint32, pdwMsgAndCertEncodingType, pdwContentType, pdwFormatType *uint32, phCertStore, phMsg *windows.Handle, ppvContext *uintptr) uint32
	certGetNameWFn     func(pCertContext *windows.CertContext, dwType, dwFlags uint32, pvTypePara uintptr, pszNameString *uint16, cchNameString uint32) uint32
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
	wtdUINone         = 2
	wtdRevokeNone     = 0
	wtdChoiceFile     = 1
	wtdStateVerify    = 1
	wtdStateClose     = 2
	certQueryObjFile  = 1
	certNameSimple    = 4
	certStoreCloseDef = 0
)

func winTrustStructSizes() (uint32, uint32) {
	if bits.UintSize == 64 {
		return 32, 88
	}
	return 16, 52
}

func initCodesignProcs() error {
	codesignOnce.Do(func() {
		if err := wintrustDLL.Load(); err != nil {
			codesignLoadErr = err
			return
		}
		if err := crypt32DLL.Load(); err != nil {
			codesignLoadErr = err
			return
		}
		for _, p := range []*windows.LazyProc{procWinVerifyTrust, procCryptQueryObj, procCertGetNameW} {
			if err := p.Find(); err != nil {
				codesignLoadErr = err
				return
			}
		}
		purego.RegisterFunc(&winVerifyTrustFn, procWinVerifyTrust.Addr())
		purego.RegisterFunc(&cryptQueryObjectFn, procCryptQueryObj.Addr())
		purego.RegisterFunc(&certGetNameWFn, procCertGetNameW.Addr())
	})
	return codesignLoadErr
}

// VerifyPublisherSignature verifies Authenticode signatures via WinVerifyTrust and checks the signer name (FR-06.4).
func VerifyPublisherSignature(exePath string, allowedPublishers []string) (bool, string) {
	if exePath == "" || len(allowedPublishers) == 0 {
		return false, ""
	}
	if err := initCodesignProcs(); err != nil {
		return false, ""
	}

	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return false, ""
	}

	fileInfoSize, trustDataSize := winTrustStructSizes()
	fileInfo := winTrustFileInfo{
		cbStruct:      fileInfoSize,
		pcwszFilePath: pathPtr,
	}

	trustData := winTrustData{
		cbStruct:            trustDataSize,
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pFile:               &fileInfo,
		dwStateAction:       wtdStateVerify,
	}

	ret := winVerifyTrustFn(0, &winTrustActionGenericVerifyV2, &trustData)

	trustData.dwStateAction = wtdStateClose
	_ = winVerifyTrustFn(0, &winTrustActionGenericVerifyV2, &trustData)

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
	var encoding, contentType, formatType uint32
	var hStore windows.Handle
	var hMsg windows.Handle
	var ppvCtx uintptr

	const (
		certQueryContentFlagPKCS7SignedEmbed = 1 << 10
		certQueryFormatFlagBinary            = 1 << 1
	)
	r1 := cryptQueryObjectFn(
		certQueryObjFile,
		pathPtr,
		certQueryContentFlagPKCS7SignedEmbed,
		certQueryFormatFlagBinary,
		0,
		&encoding,
		&contentType,
		&formatType,
		&hStore,
		&hMsg,
		&ppvCtx,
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
		n := certGetNameWFn(ctx, certNameSimple, 0, 0, &buf[0], uint32(len(buf)))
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
