package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"

	"testing"
)

const TestCAName = "Aegis Test Root CA"
const NodeID uint16 = 1
const TestSignerAlgorithm = ECDSAP384

// Erstellt eine Root CA mit lokalem KeyProvider.
func newTestRootCA(t *testing.T) *RootCA {
	t.Helper()

	provider := NewLocalKeyProvider()
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close key provider: %v", err)
		}
	})

	return NewRootCA(TestCAName, NodeID, provider)
}

// Erstellt eine Root CA mit Schlüssel und Zertifikat.
func newTestRootCAWithCertificate(t *testing.T) *RootCA {
	t.Helper()

	ca := newTestRootCA(t)

	if err := ca.CreateECDSA_P384(); err != nil {
		t.Fatalf("failed to create ECDSA P-384 key: %v", err)
	}

	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatalf("failed to create root CA certificate: %v", err)
	}

	return ca
}

func TestNewRootCA(t *testing.T) {
	ca := newTestRootCA(t)

	if ca == nil {
		t.Fatal("expected a non-nil CA, got nil")
	}

	if ca.Name != TestCAName {
		t.Fatalf(
			"expected name %q, got %q",
			TestCAName,
			ca.Name,
		)
	}

	if ca.KeyProvider == nil {
		t.Fatal("expected a non-nil KeyProvider")
	}

	if ca.SerialGen == nil {
		t.Fatal("expected a non-nil SerialGenerator")
	}
}

func TestCreateECDSA_P384(t *testing.T) {
	ca := newTestRootCA(t)

	err := ca.CreateECDSA_P384()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if ca.Signer == nil {
		t.Fatal("expected a non-nil signer")
	}

	publicKey, ok := ca.Signer.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf(
			"expected ECDSA public key, got %T",
			ca.Signer.Public(),
		)
	}

	if publicKey.Curve != elliptic.P384() {
		t.Fatalf(
			"expected ECDSA P-384 curve, got %s",
			publicKey.Curve.Params().Name,
		)
	}
}

func TestCreateRootCACertificate(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if ca.Certificate == nil {
		t.Fatal("expected certificate, got nil")
	}
}

func TestCreateRootCACertificate_IsCA(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if !ca.Certificate.IsCA {
		t.Fatal("expected CA certificate")
	}

	if !ca.Certificate.BasicConstraintsValid {
		t.Fatal("expected valid basic constraints")
	}
}

func TestCreateRootCACertificate_CommonName(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if ca.Certificate.Subject.CommonName != TestCAName {
		t.Fatalf(
			"expected common name %q, got %q",
			TestCAName,
			ca.Certificate.Subject.CommonName,
		)
	}
}

func TestCreateRootCACertificate_PublicKey(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	publicKey, ok := ca.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf(
			"expected ECDSA public key, got %T",
			ca.Certificate.PublicKey,
		)
	}

	if publicKey.Curve != elliptic.P384() {
		t.Fatalf(
			"expected P-384 curve, got %s",
			publicKey.Curve.Params().Name,
		)
	}

	// Prüfen, ob das Zertifikat den öffentlichen
	// Schlüssel des Signers enthält.
	if !publicKey.Equal(ca.Signer.Public()) {
		t.Fatal("certificate public key does not match signer public key")
	}
}

func TestCreateRootCACertificate_WithoutSigner(t *testing.T) {
	ca := newTestRootCA(t)

	err := ca.CreateRootCACertificate()

	if !errors.Is(err, ErrSignerNotInitialized) {
		t.Fatalf(
			"expected %v, got %v",
			ErrSignerNotInitialized,
			err,
		)
	}
}

func TestCreateRootCACertificate_SerialNumber(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if ca.Certificate.SerialNumber == nil {
		t.Fatal("expected serial number")
	}

	if ca.Certificate.SerialNumber.Sign() <= 0 {
		t.Fatal("expected positive serial number")
	}

	if ca.Certificate.SerialNumber.BitLen() > 128 {
		t.Fatalf(
			"expected maximum 128 bits, got %d",
			ca.Certificate.SerialNumber.BitLen(),
		)
	}
}

func TestCreateRootCACertificate_KeyUsage(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if ca.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("expected KeyUsageCertSign")
	}

	if ca.Certificate.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatal("expected KeyUsageCRLSign")
	}
}

func TestCreateRootCACertificate_SignatureAlgorithm(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if ca.Certificate.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf(
			"expected ECDSAWithSHA384, got %v",
			ca.Certificate.SignatureAlgorithm,
		)
	}
}

func TestCreateRootCACertificate_SelfSigned(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if err := ca.Certificate.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf(
			"expected valid self-signed certificate, got %v",
			err,
		)
	}
}

func TestCreateRootCACertificate_Validity(t *testing.T) {
	ca := newTestRootCAWithCertificate(t)

	if !ca.Certificate.NotAfter.After(ca.Certificate.NotBefore) {
		t.Fatal("expected NotAfter to be after NotBefore")
	}
}
