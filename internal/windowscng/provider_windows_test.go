package windowscng

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"

	"testing"
	"time"

	"github.com/rmic-code/aegisID/aegisID/internal/pki"
)

func TestNewWindowsCNGKeyProvider(t *testing.T) {
	config := Config{
		Provider: ProviderSoftware,
	}

	provider, err := NewWindowsCNGKeyProvider(config)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if provider == nil {
		t.Fatal("expected non-nil provider")
	}

	if provider.handle == 0 {
		t.Fatal("expected valid provider handle")
	}

	if err := provider.Close(); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestNewWindowsCNGKeyProvider_InvalidConfig(t *testing.T) {
	config := Config{
		Provider: "Invalid Provider",
	}

	provider, err := NewWindowsCNGKeyProvider(config)

	if err == nil {
		t.Fatal("expected error")
	}

	if provider != nil {
		t.Fatal("expected nil provider")
	}
}

func TestWindowsCNGKeyProvider_CloseTwice(t *testing.T) {
	provider, err := NewWindowsCNGKeyProvider(Config{
		Provider: ProviderSoftware,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}

	if err := provider.Close(); err != nil {
		t.Fatalf("expected second close to succeed, got %v", err)
	}
}

func TestWindowsCNG_CreateAndOpenKey(t *testing.T) {
	provider, err := NewWindowsCNGKeyProvider(Config{
		Provider: ProviderSoftware,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close provider: %v", err)
		}
	})

	label := fmt.Sprintf(
		"AegisID-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := provider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete test key: %v", err)
		}
	})

	// Erzeugtes Handle freigeben.
	status, _, _ := procFreeObject.Call(keyHandle)
	if status != 0 {
		t.Fatalf("NCryptFreeObject failed: 0x%08X", uint32(status))
	}

	// Schlüssel erneut öffnen.
	openedHandle, err := provider.OpenKey(label)
	if err != nil {
		t.Fatal(err)
	}

	status, _, _ = procFreeObject.Call(openedHandle)
	if status != 0 {
		t.Fatalf("NCryptFreeObject failed: 0x%08X", uint32(status))
	}
}

func TestWindowsCNG_DeleteKey(t *testing.T) {
	provider, err := NewWindowsCNGKeyProvider(Config{
		Provider: ProviderSoftware,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()

	label := fmt.Sprintf(
		"AegisID-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatal(err)
	}

	// Das ursprüngliche Handle freigeben.
	status, _, _ := procFreeObject.Call(keyHandle)
	if status != 0 {
		t.Fatalf("NCryptFreeObject failed: 0x%08X", uint32(status))
	}

	// Schlüssel löschen.
	if err := provider.DeleteKey(label); err != nil {
		t.Fatalf("failed to delete key: %v", err)
	}

	// Der Schlüssel darf nicht mehr existieren.
	openedHandle, err := provider.OpenKey(label)
	if err == nil {
		procFreeObject.Call(openedHandle)
		t.Fatal("expected error when opening deleted key")
	}
}

func TestWindowsCNG_TPM_CreateAndOpenKey(t *testing.T) {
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
		"AegisID-TPM-Test-%d",
		time.Now().UnixNano(),
	)

	// ECDSA-P384-Schlüssel im TPM erzeugen.
	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatalf("TPM key generation failed: %v", err)
	}

	// Testschlüssel nach dem Test löschen.
	t.Cleanup(func() {
		if err := provider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete TPM test key: %v", err)
		}
	})

	status, _, _ := procFreeObject.Call(keyHandle)
	if status != 0 {
		t.Fatalf("failed to free key handle: 0x%08X", uint32(status))
	}

	// Schlüssel erneut öffnen.
	openedHandle, err := provider.OpenKey(label)
	if err != nil {
		t.Fatalf("failed to reopen TPM key: %v", err)
	}

	status, _, _ = procFreeObject.Call(openedHandle)
	if status != 0 {
		t.Fatalf("failed to free reopened handle: 0x%08X", uint32(status))
	}
}

func TestWindowsCNG_TPM_ExportPolicy(t *testing.T) {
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
		"AegisID-TPM-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatalf("TPM key generation failed: %v", err)
	}

	t.Cleanup(func() {
		if err := provider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete TPM test key: %v", err)
		}
	})

	// Handle auch bei fehlgeschlagenen Assertions freigeben.
	t.Cleanup(func() {
		if keyHandle != 0 {
			status, _, _ := procFreeObject.Call(keyHandle)
			if status != 0 {
				t.Errorf(
					"NCryptFreeObject failed: 0x%08X",
					uint32(status),
				)
			}
		}
	})

	policy, err := provider.GetExportPolicy(keyHandle)
	if err != nil {
		t.Fatalf("failed to read export policy: %v", err)
	}

	if policy != 0 {
		t.Fatalf(
			"expected non-exportable key, got policy 0x%08X",
			policy,
		)
	}
}

func TestWindowsCNG_TPM_PrivateKeyNotExportable(t *testing.T) {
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
		"AegisID-TPM-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatalf("TPM key generation failed: %v", err)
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

	// 1. Exportrichtlinie prüfen.
	policy, err := provider.GetExportPolicy(keyHandle)
	if err != nil {
		t.Fatalf("failed to read export policy: %v", err)
	}

	if policy != 0 {
		t.Fatalf(
			"expected non-exportable key, got policy 0x%08X",
			policy,
		)
	}

	// 2. Exportanfrage prüfen.
	exportPossible, err := provider.CanExportPrivateKey(keyHandle)
	if err != nil {
		t.Fatalf("failed to check private key export: %v", err)
	}

	if exportPossible {
		t.Fatal("private key export request was unexpectedly accepted")
	}
}

func TestWindowsCNG_TPM_ExportPublicKey(t *testing.T) {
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
		"AegisID-TPM-Test-%d",
		time.Now().UnixNano(),
	)

	keyHandle, err := provider.CreatePersistedKey(label)
	if err != nil {
		t.Fatalf("TPM key generation failed: %v", err)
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

	publicKey, err := provider.ExportPublicKey(keyHandle)
	if err != nil {
		t.Fatalf("failed to export public key: %v", err)
	}

	if publicKey == nil {
		t.Fatal("expected public key")
	}

	if publicKey.Curve != elliptic.P384() {
		t.Fatalf(
			"expected P-384 curve, got %s",
			publicKey.Curve.Params().Name,
		)
	}

	if !publicKey.Curve.IsOnCurve(publicKey.X, publicKey.Y) {
		t.Fatal("public key is not on P-384 curve")
	}
}

func TestWindowsCNGKeyProvider_GenerateAndGetSigner(t *testing.T) {
	provider, err := NewWindowsCNGKeyProvider(Config{
		Provider: ProviderTPM,
	})
	if err != nil {
		t.Skipf("TPM provider unavailable: %v", err)
	}

	label := fmt.Sprintf(
		"AegisID-TPM-Test-%d",
		time.Now().UnixNano(),
	)

	// Cleanup wird zuerst registriert.
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close provider: %v", err)
		}

		cleanupProvider, err := NewWindowsCNGKeyProvider(Config{
			Provider: ProviderTPM,
		})
		if err != nil {
			t.Errorf("failed to open cleanup provider: %v", err)
			return
		}
		defer cleanupProvider.Close()

		if err := cleanupProvider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete test key: %v", err)
		}
	})

	// Schlüssel erzeugen.
	created, err := provider.GenerateKey(
		label,
		pki.ECDSAP384,
	)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	// Vorhandenen Schlüssel erneut öffnen.
	loaded, err := provider.GetSigner(label)
	if err != nil {
		t.Fatalf("GetSigner failed: %v", err)
	}

	createdPublic := created.Public().(*ecdsa.PublicKey)
	loadedPublic := loaded.Public().(*ecdsa.PublicKey)

	if !createdPublic.Equal(loadedPublic) {
		t.Fatal("expected identical public keys")
	}
}
