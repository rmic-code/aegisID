package windowscng

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"testing"
	"time"
)

func TestWindowsCNGSigner_Sign(t *testing.T) {
	provider, err := NewWindowsCNGKeyProvider(Config{
		Provider: ProviderTPM,
	})
	if err != nil {
		t.Skipf("TPM provider unavailable: %v", err)
	}

	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close provider: %v", err)
		}
	})

	label := fmt.Sprintf(
		"AegisID-TPM-Sign-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatalf("failed to create TPM key: %v", err)
	}

	t.Cleanup(func() {
		if err := provider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete TPM test key: %v", err)
		}
	})

	t.Cleanup(func() {
		if keyHandle != 0 {
			status, _, _ := procFreeObject.Call(keyHandle)
			if status != 0 {
				t.Errorf(
					"failed to free key handle: 0x%08X",
					uint32(status),
				)
			}
		}
	})

	// WindowsCNGSigner erstellen.
	signer, err := provider.NewSigner(keyHandle)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	// Testnachricht hashen.
	message := []byte("AegisID TPM signature test")
	digest := sha512.Sum384(message)

	// Hash über TPM signieren.
	signature, err := signer.Sign(
		rand.Reader,
		digest[:],
		crypto.SHA384,
	)
	if err != nil {
		t.Fatalf("failed to sign digest: %v", err)
	}

	if len(signature) == 0 {
		t.Fatal("expected non-empty signature")
	}

	// Öffentlichen Schlüssel auslesen.
	publicKey, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf(
			"expected ECDSA public key, got %T",
			signer.Public(),
		)
	}

	// Signatur überprüfen.
	if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
		t.Fatal("ECDSA signature verification failed")
	}
}

func TestWindowsCNGSigner_InvalidDigest(t *testing.T) {
	provider, err := NewWindowsCNGKeyProvider(Config{
		Provider: ProviderTPM,
	})
	if err != nil {
		t.Skipf("TPM provider unavailable: %v", err)
	}

	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close provider: %v", err)
		}
	})

	label := fmt.Sprintf(
		"AegisID-TPM-Sign-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatalf("failed to create TPM key: %v", err)
	}

	t.Cleanup(func() {
		if err := provider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete TPM test key: %v", err)
		}
	})

	t.Cleanup(func() {
		if keyHandle != 0 {
			status, _, _ := procFreeObject.Call(keyHandle)
			if status != 0 {
				t.Errorf(
					"failed to free key handle: 0x%08X",
					uint32(status),
				)
			}
		}
	})

	signer, err := provider.NewSigner(keyHandle)
	if err != nil {
		t.Fatal(err)
	}

	// SHA-384 benötigt 48 Byte.
	invalidDigest := []byte("invalid")

	_, err = signer.Sign(
		rand.Reader,
		invalidDigest,
		crypto.SHA384,
	)

	if err == nil {
		t.Fatal("expected error for invalid digest size")
	}
}

func TestWindowsCNGSigner_InvalidHashAlgorithm(t *testing.T) {
	signer := &WindowsCNGSigner{
		keyHandle: 1,
		publicKey: &ecdsa.PublicKey{},
	}

	digest := sha512.Sum384([]byte("AegisID"))

	_, err := signer.Sign(
		rand.Reader,
		digest[:],
		crypto.SHA256,
	)

	if err == nil {
		t.Fatal("expected error for unsupported hash algorithm")
	}
}

func TestWindowsCNGSigner_InvalidHandle(t *testing.T) {
	signer := &WindowsCNGSigner{}

	digest := sha512.Sum384([]byte("AegisID"))

	_, err := signer.Sign(
		rand.Reader,
		digest[:],
		crypto.SHA384,
	)

	if err == nil {
		t.Fatal("expected error for invalid key handle")
	}
}
