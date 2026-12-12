package pki

import "crypto"

// KeyAlgorithm identifiziert ein unterstütztes Schlüsselverfahren.
type KeyAlgorithm string

const (
	ECDSAP384 KeyAlgorithm = "ECDSA-P384"

	// Zukünftige Erweiterungen
	//MLDSA65 KeyAlgorithm = "ML-DSA-65"
	// MLDSA87 KeyAlgorithm = "ML-DSA-87"
)

// KeyProvider abstrahiert die Verwaltung kryptographischer Schlüssel.
type KeyProvider interface {
	GenerateKey(
		label string,
		algorithm KeyAlgorithm,
	) (crypto.Signer, error)

	GetSigner(label string) (crypto.Signer, error)

	Close() error
}