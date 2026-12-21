package certificates

import (
	"crypto/tls"
	"slices"
)

// PreferRSA returns cfg changed so that an ACME assignment, which holds an
// ECDSA and an RSA certificate for each name, presents the RSA certificate to
// every client that accepts one. Mail servers are such clients: Exchange
// Online's TLS 1.3 client ends the handshake without an alert when it is
// given an ECDSA chain, while it completes TLS 1.3 with an RSA one and TLS
// 1.2 with either. A client that accepts only ECDSA still gets ECDSA, and a
// configuration without per-handshake selection is returned unchanged.
func PreferRSA(cfg *tls.Config) *tls.Config {
	if cfg == nil || cfg.GetCertificate == nil {
		return cfg
	}
	out := cfg.Clone()
	get := cfg.GetCertificate
	out.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if rsaHello, ok := withoutECDSA(hello); ok {
			return get(rsaHello)
		}
		return get(hello)
	}
	return out
}

// withoutECDSA returns a copy of hello without its ECDSA signature schemes
// and ECDSA cipher suites, so certificate selection sees an RSA-only client.
// It reports false when the client could not complete a handshake with an
// RSA certificate.
func withoutECDSA(hello *tls.ClientHelloInfo) (*tls.ClientHelloInfo, bool) {
	if hello.SignatureSchemes != nil && !slices.ContainsFunc(hello.SignatureSchemes, isRSAScheme) {
		return nil, false
	}
	tls13 := slices.Contains(hello.SupportedVersions, tls.VersionTLS13)
	suites := slices.DeleteFunc(slices.Clone(hello.CipherSuites), isECDSASuite)
	if !tls13 && !slices.ContainsFunc(suites, isRSASuite) {
		return nil, false
	}
	copied := *hello
	copied.CipherSuites = suites
	if hello.SignatureSchemes != nil {
		copied.SignatureSchemes = slices.DeleteFunc(slices.Clone(hello.SignatureSchemes), func(s tls.SignatureScheme) bool { return !isRSAScheme(s) })
	}
	return &copied, true
}

func isRSAScheme(s tls.SignatureScheme) bool {
	switch s {
	case tls.PKCS1WithSHA1, tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512,
		tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512:
		return true
	}
	return false
}

func isECDSASuite(id uint16) bool {
	switch id {
	case tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:
		return true
	}
	return false
}

func isRSASuite(id uint16) bool {
	switch id {
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA256:
		return true
	}
	return false
}
