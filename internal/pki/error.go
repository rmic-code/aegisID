package pki

import "errors"

var (
	ErrInvalidPrivateKey        = errors.New("invalid private key: must implement crypto.Signer")
	ErrPrivateKeyNotInitialized = errors.New("private key is not initialized")
	ErrCounterExhausted = errors.New("serial number counter exhausted for the current timestamp")
)
