package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"testing"
)

func TestLocalKeyProvider_GenerateECDSAP384(t *testing.T) {
	provider := NewLocalKeyProvider()

	signer, err := provider.GenerateKey("root-ca", ECDSAP384)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if signer == nil {
		t.Fatal("expected signer, got nil")
	}

	publicKey, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected ECDSA public key")
	}

	if publicKey.Curve != elliptic.P384() {
		t.Fatalf(
			"expected P-384, got %s",
			publicKey.Curve.Params().Name,
		)
	}
}

func TestLocalKeyProvider_GetSigner(t *testing.T) {
	provider := NewLocalKeyProvider()

	created, err := provider.GenerateKey("root-ca", ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := provider.GetSigner("root-ca")
	if err != nil {
		t.Fatal(err)
	}

	if !created.Public().(*ecdsa.PublicKey).Equal(loaded.Public()) {
		t.Fatal("expected identical public keys")
	}
}

func TestLocalKeyProvider_UnsupportedAlgorithm(t *testing.T) {
	provider := NewLocalKeyProvider()

	_, err := provider.GenerateKey("root-ca", "MLDSA65")

	if !errors.Is(err, ErrUnsupportedKeyAlgorithm) {
		t.Fatalf(
			"expected ErrUnsupportedKeyAlgorithm, got %v",
			err,
		)
	}
}

func TestLocalKeyProvider_UnknownKey(t *testing.T) {
	provider := NewLocalKeyProvider()

	_, err := provider.GetSigner("unknown")

	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got %v", err)
	}
}

func TestLocalKeyProvider_DuplicateLabel(t *testing.T) {
	provider := NewLocalKeyProvider()

	if _, err := provider.GenerateKey("root-ca", ECDSAP384); err != nil {
		t.Fatal(err)
	}

	_, err := provider.GenerateKey("root-ca", ECDSAP384)

	if !errors.Is(err, ErrKeyAlreadyExists) {
		t.Fatalf("expected ErrKeyAlreadyExists, got %v", err)
	}
}

func TestLocalKeyProvider_Closed(t *testing.T) {
	provider := NewLocalKeyProvider()

	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}

	_, err := provider.GenerateKey("root-ca", ECDSAP384)

	if !errors.Is(err, ErrProviderClosed) {
		t.Fatalf("expected ErrProviderClosed, got %v", err)
	}
}
