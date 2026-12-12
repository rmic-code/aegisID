package pkitest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	"github.com/rmic-code/aegisID/aegisID/internal/pki"
	"github.com/rmic-code/aegisID/aegisID/internal/windowscng"
)

func TestRootCA_WithTPM(t *testing.T) {
	provider, err := windowscng.NewWindowsCNGKeyProvider(
		windowscng.Config{
			Provider: windowscng.ProviderTPM,
		},
	)
	if err != nil {
		t.Skipf("TPM provider unavailable: %v", err)
	}

	label := fmt.Sprintf(
		"AegisID-RootCA-Test-%d",
		time.Now().UnixNano(),
	)

	// Testschlüssel nach Abschluss entfernen.
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close provider: %v", err)
		}

		cleanupProvider, err := windowscng.NewWindowsCNGKeyProvider(
			windowscng.Config{
				Provider: windowscng.ProviderTPM,
			},
		)
		if err != nil {
			t.Errorf("failed to open cleanup provider: %v", err)
			return
		}
		defer cleanupProvider.Close()

		// Hier benötigen wir eine öffentliche DeleteKey-Methode.
		if err := cleanupProvider.DeleteKey(label); err != nil {
			t.Errorf("failed to delete test key: %v", err)
		}
	})

	// Root CA erstellen.
	ca := pki.NewRootCA(
		"AegisID Test Root CA",
		1,
		provider,
	)

	// Schlüssel über den TPM-Provider erzeugen.
	signer, err := provider.GenerateKey(
		label,
		pki.ECDSAP384,
	)
	if err != nil {
		t.Fatalf("failed to generate TPM key: %v", err)
	}

	ca.Signer = signer

	// Selbstsigniertes Root-Zertifikat erstellen.
	if err := ca.CreateRootCACertificate(); err != nil {
		t.Fatalf("failed to create root CA certificate: %v", err)
	}

	cert := ca.Certificate
	if cert == nil {
		t.Fatal("expected root CA certificate")
	}

	// CA-Eigenschaft prüfen.
	if !cert.IsCA {
		t.Fatal("expected CA certificate")
	}

	// Öffentlichen Schlüssel prüfen.
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected ECDSA public key, got %T", cert.PublicKey)
	}

	if pub.Curve != elliptic.P384() {
		t.Fatal("expected ECDSA P-384")
	}

	if !pub.Equal(signer.Public()) {
		t.Fatal("certificate public key does not match TPM key")
	}

	// Signaturalgorithmus prüfen.
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf(
			"expected ECDSAWithSHA384, got %v",
			cert.SignatureAlgorithm,
		)
	}

	// Selbstsignatur prüfen.
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("invalid root CA self-signature: %v", err)
	}
}
