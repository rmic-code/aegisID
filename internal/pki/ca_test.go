package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"
)

const TestCAName = "Aegis Test Root CA"
const NodeID uint16 = 1

func TestNewRootCA(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)
	if ca == nil {
		t.Fatal("expected a non-nil CA, got nil")
	}

	if ca.Name != TestCAName {
		t.Fatalf("expected name %q, got %q", TestCAName, ca.Name)
	}
}

func TestCreateECDSA_P384(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)
	err := ca.CreateECDSA_P384()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if ca.PrivateKey == nil {
		t.Fatal("expected a non-nil private key, got nil")
	}

	key, ok := ca.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected ECDSA private key got %v, ok: %v", ca.PrivateKey, ok)
	}
	if key.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384 private key curve, got %v", key.Curve.Params().Name)
	}
}

func TestCreateRootCACertificate(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)

	err := ca.CreateECDSA_P384()
	if err != nil {
		t.Fatal(err)
	}

	err = ca.CreateRootCACertificate()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if ca.Certificate == nil {
		t.Fatal("expected certificate, got nil")
	}
}

func TestCreateRootCACertificate_IsCA(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)

	if err := ca.CreateECDSA_P384(); err != nil {
		t.Fatal(err)
	}

	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatal(err)
	}

	if !ca.Certificate.IsCA {
		t.Fatal("expected CA certificate")
	}
}

func TestCreateRootCACertificate_CommonName(t *testing.T) {

	ca := NewRootCA(TestCAName, NodeID)

	if err := ca.CreateECDSA_P384(); err != nil {
		t.Fatal(err)
	}

	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatal(err)
	}

	if ca.Certificate.Subject.CommonName != TestCAName {
		t.Fatalf(
			"expected common name %q, got %q",
			TestCAName,
			ca.Certificate.Subject.CommonName,
		)
	}
}

func TestCreateRootCACertificate_PublicKey(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)

	if err := ca.CreateECDSA_P384(); err != nil {
		t.Fatal(err)
	}

	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatal(err)
	}

	pub, ok := ca.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected ECDSA public key")
	}

	if pub.Curve != elliptic.P384() {
		t.Fatalf(
			"expected P-384 curve, got %s",
			pub.Curve.Params().Name,
		)
	}
}

func TestCreateRootCACertificate_WithoutPrivateKey(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)

	err := ca.CreateRootCACertificate()

	if err != ErrPrivateKeyNotInitialized {
		t.Fatalf(
			"expected %v, got %v",
			ErrPrivateKeyNotInitialized,
			err,
		)
	}
}

func TestCreateRootCACertificate_SerialNumber(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)

	if err := ca.CreateECDSA_P384(); err != nil {
		t.Fatal(err)
	}

	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatal(err)
	}

	if ca.Certificate.SerialNumber == nil {
		t.Fatal("expected serial number")
	}

	if ca.Certificate.SerialNumber.Sign() <= 0 {
		t.Fatal("expected positive serial number")
	}
}

func TestCreateRootCACertificate_KeyUsage(t *testing.T) {
	ca := NewRootCA(TestCAName, NodeID)

	if err := ca.CreateECDSA_P384(); err != nil {
		t.Fatal(err)
	}

	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatal(err)
	}

	if ca.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("expected KeyUsageCertSign")
	}

	if ca.Certificate.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatal("expected KeyUsageCRLSign")
	}
}
