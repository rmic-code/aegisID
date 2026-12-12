package windowscng

import (
	"errors"
	"testing"
)

func TestConfig_ValidateTPM(t *testing.T) {
	config := Config{
		Provider: ProviderTPM,
	}

	err := config.Validate()

	if err != nil {
		t.Fatalf("expected valid TPM provider, got %v", err)
	}
}

func TestConfig_ValidateSoftware(t *testing.T) {
	config := Config{
		Provider: ProviderSoftware,
	}

	err := config.Validate()

	if err != nil {
		t.Fatalf("expected valid software provider, got %v", err)
	}
}

func TestConfig_ValidateInvalidProvider(t *testing.T) {
	config := Config{
		Provider: "Unknown Provider",
	}

	err := config.Validate()

	if !errors.Is(err, ErrInvalidProvider) {
		t.Fatalf(
			"expected ErrInvalidProvider, got %v",
			err,
		)
	}
}
func TestConfig_ValidateEmptyProvider(t *testing.T) {
	config := Config{}

	err := config.Validate()

	if !errors.Is(err, ErrInvalidProvider) {
		t.Fatalf(
			"expected ErrInvalidProvider, got %v",
			err,
		)
	}
}
