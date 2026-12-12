package windowscng

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"unsafe"
)

var procSignHash = ncryptDLL.NewProc("NCryptSignHash")

// WindowsCNGSigner implementiert crypto.Signer für
// einen ECDSA-P384-Schlüssel im Windows Key Storage Provider.
type WindowsCNGSigner struct {
	keyHandle uintptr
	publicKey *ecdsa.PublicKey
	provider  *WindowsCNGKeyProvider
}

var _ crypto.Signer = (*WindowsCNGSigner)(nil)

func (p *WindowsCNGKeyProvider) NewSigner(
	keyHandle uintptr,
) (*WindowsCNGSigner, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == 0 {
		return nil, errors.New("CNG provider is closed")
	}

	if keyHandle == 0 {
		return nil, errors.New("invalid CNG key handle")
	}

	publicKey, err := p.ExportPublicKey(keyHandle)
	if err != nil {
		return nil, err
	}

	signer := &WindowsCNGSigner{
		keyHandle: keyHandle,
		publicKey: publicKey,
		provider:  p,
	}
	p.signers[signer] = struct{}{}
	return signer, nil
}

func (s *WindowsCNGSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signiert einen bereits berechneten SHA-384-Hash
// über Windows CNG.
func (s *WindowsCNGSigner) Sign(
	_ io.Reader,
	digest []byte,
	opts crypto.SignerOpts,
) ([]byte, error) {

	if s == nil || s.provider == nil {
		return nil, errors.New("invalid CNG signer")
	}
	s.provider.mu.Lock()
	defer s.provider.mu.Unlock()
	if s == nil || s.keyHandle == 0 {
		return nil, errors.New("invalid CNG key handle")
	}

	if s.publicKey == nil {
		return nil, errors.New("public key not initialized")
	}

	if opts == nil || opts.HashFunc() != crypto.SHA384 {
		return nil, errors.New("expected SHA-384")
	}

	if len(digest) != crypto.SHA384.Size() {
		return nil, fmt.Errorf(
			"invalid SHA-384 digest size: %d",
			len(digest),
		)
	}

	var requiredSize uint32

	// Größe der Signatur ermitteln.
	status, _, _ := procSignHash.Call(
		s.keyHandle,
		0,
		uintptr(unsafe.Pointer(&digest[0])),
		uintptr(len(digest)),
		0,
		0,
		uintptr(unsafe.Pointer(&requiredSize)),
		0,
	)

	if status != 0 {
		return nil, fmt.Errorf(
			"NCryptSignHash size query failed: 0x%08X",
			uint32(status),
		)
	}

	if requiredSize == 0 {
		return nil, errors.New("invalid signature size")
	}

	signature := make([]byte, requiredSize)

	// Signatur durch Windows CNG erstellen.
	status, _, _ = procSignHash.Call(
		s.keyHandle,
		0,
		uintptr(unsafe.Pointer(&digest[0])),
		uintptr(len(digest)),
		uintptr(unsafe.Pointer(&signature[0])),
		uintptr(len(signature)),
		uintptr(unsafe.Pointer(&requiredSize)),
		0,
	)

	if status != 0 {
		return nil, fmt.Errorf(
			"NCryptSignHash failed: 0x%08X",
			uint32(status),
		)
	}

	return encodeECDSASignatureDER(signature[:requiredSize])
}

// encodeECDSASignatureDER konvertiert eine Windows-CNG-
// ECDSA-Signatur von r||s nach ASN.1-DER.
func encodeECDSASignatureDER(
	signature []byte,
) ([]byte, error) {

	const componentSize = 48

	if len(signature) != 2*componentSize {
		return nil, fmt.Errorf(
			"invalid ECDSA P-384 signature size: %d",
			len(signature),
		)
	}

	r := new(big.Int).SetBytes(signature[:componentSize])
	s := new(big.Int).SetBytes(signature[componentSize:])

	return asn1.Marshal(struct {
		R *big.Int
		S *big.Int
	}{
		R: r,
		S: s,
	})
}
