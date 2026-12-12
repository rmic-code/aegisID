package pki

import "errors"

var (
	ErrSerialGeneratorNotInitialized = errors.New(
		"serial generator is not initialized",
	)

	ErrSignerNotInitialized = errors.New(
		"signer is not initialized",
	)

	ErrCounterExhausted = errors.New(
		"serial number counter exhausted for the current timestamp",
	)

	ErrUnsupportedKeyAlgorithm = errors.New(
		"unsupported key algorithm",
	)

	ErrKeyNotFound = errors.New(
		"key not found",
	)

	ErrKeyAlreadyExists = errors.New(
		"key already exists",
	)

	ErrInvalidKeyLabel = errors.New(
		"invalid key label",
	)

	ErrProviderClosed = errors.New(
		"key provider is closed",
	)
)
