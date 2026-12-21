package certificates

import (
	"crypto/tls"
	"slices"
	"testing"
)

func TestPreferRSAShowsCertificateSelectionAnRSAClient(t *testing.T) {
	var seen *tls.ClientHelloInfo
	cfg := PreferRSA(&tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		seen = hello
		return &tls.Certificate{}, nil
	}})

	// A Schannel-style hello offering TLS 1.3 and 1.2 with both key types.
	both := &tls.ClientHelloInfo{
		ServerName:        "mx.example.com",
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites: []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		SupportedCurves:  []tls.CurveID{tls.CurveP384, tls.CurveP256},
		SignatureSchemes: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PKCS1WithSHA256, tls.ECDSAWithP256AndSHA256},
	}
	if _, err := cfg.GetCertificate(both); err != nil {
		t.Fatal(err)
	}
	if seen == both || slices.Contains(seen.CipherSuites, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384) || slices.Contains(seen.SignatureSchemes, tls.ECDSAWithP256AndSHA256) {
		t.Fatalf("selection saw ECDSA support: %+v", seen)
	}
	if seen.ServerName != "mx.example.com" || !slices.Contains(seen.CipherSuites, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) {
		t.Fatalf("selection lost the rest of the hello: %+v", seen)
	}
	if len(both.CipherSuites) != 4 || len(both.SignatureSchemes) != 3 {
		t.Fatalf("the client's hello was changed: %+v", both)
	}

	for name, hello := range map[string]*tls.ClientHelloInfo{
		"ECDSA signatures only": {
			SupportedVersions: []uint16{tls.VersionTLS13},
			CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		},
		"TLS 1.2 with ECDSA suites only": {
			SupportedVersions: []uint16{tls.VersionTLS12},
			CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			SignatureSchemes:  []tls.SignatureScheme{tls.PKCS1WithSHA256, tls.ECDSAWithP256AndSHA256},
		},
	} {
		if _, err := cfg.GetCertificate(hello); err != nil {
			t.Fatal(err)
		}
		if seen != hello {
			t.Errorf("%s: selection did not see the client's own hello", name)
		}
	}

	if PreferRSA(nil) != nil {
		t.Fatal("nil configuration changed")
	}
	static := &tls.Config{Certificates: []tls.Certificate{{}}}
	if PreferRSA(static) != static {
		t.Fatal("configuration without per-handshake selection changed")
	}
}
