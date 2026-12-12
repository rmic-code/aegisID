package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"sync"
)

// LocalKeyProvider verwaltet Schlüssel ausschließlich im Arbeitsspeicher.
// Nur für Entwicklung und Tests vorgesehen.
type LocalKeyProvider struct {
	mu     sync.Mutex
	keys   map[string]crypto.Signer
	closed bool
}

var _ KeyProvider = (*LocalKeyProvider)(nil)

func  NewLocalKeyProvider() *LocalKeyProvider {
	return &LocalKeyProvider{
		keys: make(map[string]crypto.Signer),
	}
}

func (p *LocalKeyProvider) GenerateKey(
	label string,
	algorithm KeyAlgorithm,
) (crypto.Signer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, ErrProviderClosed
	}

	if label == "" {
		return nil, ErrInvalidKeyLabel
	}

	if _, exists := p.keys[label]; exists {
		return nil, ErrKeyAlreadyExists
	}

	var signer crypto.Signer

	switch algorithm {
	case ECDSAP384:
		key, err := ecdsa.GenerateKey(
			elliptic.P384(),
			rand.Reader,
		)
		if err != nil {
			return nil, err
		}
		signer = key

	default:
		return nil, ErrUnsupportedKeyAlgorithm
	}

	p.keys[label] = signer

	return signer, nil
}

func (p *LocalKeyProvider) GetSigner(
	label string,
) (crypto.Signer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, ErrProviderClosed
	}

	signer, exists := p.keys[label]
	if !exists {
		return nil, ErrKeyNotFound
	}

	return signer, nil
}

func (p *LocalKeyProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.closed = true
	p.keys = nil

	return nil
}
