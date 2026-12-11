package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"testing"
)

func TestNewRootCA(t *testing.T) {
	name := "Aegis Root CA"
	ca := NewRootCA(name)
	if ca == nil {
		t.Fatal("expected a non-nil CA, got nil")
	}

	if ca.Name != name {
		t.Fatalf("expected name %q, got %q", name, ca.Name)
	}
}

func TestCreateECDSA_P384(t *testing.T) {
	ca := NewRootCA("Test CA")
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
