//go:build linux

package remediation

// VerifyPublisherSignature returns false on Linux; Linux relies on SHA-256 and canonical non-temp paths (FR-06.4).
func VerifyPublisherSignature(_ string, _ []string) (bool, string) {
	return false, ""
}
