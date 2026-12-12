package windowscng

import "errors"

// ProviderType bezeichnet einen Windows CNG Key Storage Provider.
type ProviderType string

const (
	ProviderTPM ProviderType = "Microsoft Platform Crypto Provider"

	ProviderSoftware ProviderType = "Microsoft Software Key Storage Provider"
)

var (
	ErrInvalidProvider = errors.New("invalid Windows CNG provider")
)

// Config enthält die Konfiguration des Windows CNG KeyProviders.
type Config struct {
	Provider ProviderType
}

// Validate prüft, ob ein unterstützter Provider konfiguriert wurde.
func (c Config) Validate() error {
	switch c.Provider {
	case ProviderTPM, ProviderSoftware:
		return nil

	default:
		return ErrInvalidProvider
	}
}
