package windowscng

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"syscall"
	"unsafe"

	"github.com/rmic-code/aegisID/aegisID/internal/pki"
)

var (
	ncryptDLL = syscall.NewLazyDLL("ncrypt.dll")

	procOpenStorageProvider = ncryptDLL.NewProc(
		"NCryptOpenStorageProvider",
	)

	procFreeObject = ncryptDLL.NewProc(
		"NCryptFreeObject",
	)

	procCreatePersistedKey = ncryptDLL.NewProc(
		"NCryptCreatePersistedKey",
	)

	procFinalizeKey = ncryptDLL.NewProc(
		"NCryptFinalizeKey",
	)

	procOpenKey = ncryptDLL.NewProc(
		"NCryptOpenKey",
	)

	procDeleteKey = ncryptDLL.NewProc(
		"NCryptDeleteKey",
	)

	procGetProperty = ncryptDLL.NewProc(
		"NCryptGetProperty",
	)

	procExportKey = ncryptDLL.NewProc(
		"NCryptExportKey",
	)
)

// WindowsCNGKeyProvider verwaltet die Verbindung zu einem
// Windows Key Storage Provider.
type WindowsCNGKeyProvider struct {
	handle  uintptr
	mu      sync.Mutex
	signers map[*WindowsCNGSigner]struct{}
}

var _ pki.KeyProvider = (*WindowsCNGKeyProvider)(nil)

// NewWindowsCNGKeyProvider öffnet den konfigurierten
// Windows Key Storage Provider.
func NewWindowsCNGKeyProvider(
	config Config,
) (*WindowsCNGKeyProvider, error) {

	if err := config.Validate(); err != nil {
		return nil, err
	}

	providerName, err := syscall.UTF16PtrFromString(
		string(config.Provider),
	)
	if err != nil {
		return nil, err
	}

	var handle uintptr

	status, _, _ := procOpenStorageProvider.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(providerName)),
		0,
	)

	// NCrypt gibt den Fehlerstatus direkt zurück.
	if status != 0 {
		return nil, fmt.Errorf(
			"NCryptOpenStorageProvider failed: 0x%08X",
			uint32(status),
		)
	}

	return &WindowsCNGKeyProvider{
		handle:  handle,
		signers: make(map[*WindowsCNGSigner]struct{}),
	}, nil
}

// Close gibt das Windows-CNG-Provider-Handle frei.
func (p *WindowsCNGKeyProvider) Close() error {
	if p == nil {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	var errs []error
	for signer := range p.signers {
		if signer.keyHandle == 0 {
			continue
		}
		status, _, _ := procFreeObject.Call(signer.keyHandle)
		if status != 0 {
			errs = append(errs, fmt.Errorf("NCryptFreeObject failed for signer: 0x%08X", uint32(status)))
		}
		signer.keyHandle = 0
		delete(p.signers, signer)
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	if p.handle != 0 {
		status, _, _ := procFreeObject.Call(p.handle)
		if status != 0 {
			return fmt.Errorf(
				"failed to close CNG provider: 0x%08X",
				uint32(status),
			)
		}
		p.handle = 0
	}
	return nil
}

// CreatePersistedKey erzeugt einen persistenten
// ECDSA-P384-Schlüssel im konfigurierten Windows KSP.
func (p *WindowsCNGKeyProvider) CreatePersistedKey(
	label string,
) (uintptr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.handle == 0 {
		return 0, errors.New("CNG provider is closed")
	}

	if label == "" {
		return 0, errors.New("key label is required")
	}

	algorithm, err := syscall.UTF16PtrFromString("ECDSA_P384")
	if err != nil {
		return 0, err
	}

	keyName, err := syscall.UTF16PtrFromString(label)
	if err != nil {
		return 0, err
	}

	var keyHandle uintptr

	status, _, _ := procCreatePersistedKey.Call(
		p.handle,
		uintptr(unsafe.Pointer(&keyHandle)),
		uintptr(unsafe.Pointer(algorithm)),
		uintptr(unsafe.Pointer(keyName)),
		0,
		0,
	)

	if status != 0 {
		return 0, fmt.Errorf(
			"NCryptCreatePersistedKey failed: 0x%08X",
			uint32(status),
		)
	}

	// Handle bei Fehlern freigeben.
	success := false
	defer func() {
		if !success && keyHandle != 0 {
			procFreeObject.Call(keyHandle)
		}
	}()

	status, _, _ = procFinalizeKey.Call(
		keyHandle,
		0,
	)

	if status != 0 {
		return 0, fmt.Errorf(
			"NCryptFinalizeKey failed: 0x%08X",
			uint32(status),
		)
	}

	success = true

	return keyHandle, nil
}

// OpenKey öffnet einen bereits vorhandenen
// persistenten Schlüssel.
func (p *WindowsCNGKeyProvider) OpenKey(
	label string,
) (uintptr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.handle == 0 {
		return 0, errors.New("CNG provider is closed")
	}

	if label == "" {
		return 0, errors.New("key label is required")
	}

	keyName, err := syscall.UTF16PtrFromString(label)
	if err != nil {
		return 0, err
	}

	var keyHandle uintptr

	status, _, _ := procOpenKey.Call(
		p.handle,
		uintptr(unsafe.Pointer(&keyHandle)),
		uintptr(unsafe.Pointer(keyName)),
		0,
		0,
	)

	if status != 0 {
		return 0, fmt.Errorf(
			"NCryptOpenKey failed: 0x%08X",
			uint32(status),
		)
	}

	return keyHandle, nil
}

// DeleteKey löscht einen persistenten Schlüssel anhand seines Namens.
func (p *WindowsCNGKeyProvider) DeleteKey(label string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.handle == 0 {
		return errors.New("CNG provider is closed")
	}

	if label == "" {
		return errors.New("key label is required")
	}

	keyName, err := syscall.UTF16PtrFromString(label)
	if err != nil {
		return err
	}

	var keyHandle uintptr

	// Vorhandenen Schlüssel öffnen.
	status, _, _ := procOpenKey.Call(
		p.handle,
		uintptr(unsafe.Pointer(&keyHandle)),
		uintptr(unsafe.Pointer(keyName)),
		0,
		0,
	)

	if status != 0 {
		return fmt.Errorf(
			"NCryptOpenKey failed: 0x%08X",
			uint32(status),
		)
	}

	// Schlüssel löschen.
	status, _, _ = procDeleteKey.Call(
		keyHandle,
		0,
	)

	if status != 0 {
		// Nur bei fehlgeschlagenem Löschen das Handle freigeben.
		procFreeObject.Call(keyHandle)

		return fmt.Errorf(
			"NCryptDeleteKey failed: 0x%08X",
			uint32(status),
		)
	}

	return nil
}

// GetExportPolicy liest die Exportrichtlinie eines CNG-Schlüssels.
func (p *WindowsCNGKeyProvider) GetExportPolicy(
	keyHandle uintptr,
) (uint32, error) {

	if keyHandle == 0 {
		return 0, errors.New("invalid key handle")
	}

	property, err := syscall.UTF16PtrFromString("Export Policy")
	if err != nil {
		return 0, err
	}

	var policy uint32
	var resultSize uint32

	status, _, _ := procGetProperty.Call(
		keyHandle,
		uintptr(unsafe.Pointer(property)),
		uintptr(unsafe.Pointer(&policy)),
		unsafe.Sizeof(policy),
		uintptr(unsafe.Pointer(&resultSize)),
		0,
	)

	if status != 0 {
		return 0, fmt.Errorf(
			"NCryptGetProperty failed: 0x%08X",
			uint32(status),
		)
	}

	if resultSize != uint32(unsafe.Sizeof(policy)) {
		return 0, fmt.Errorf(
			"unexpected export policy size: %d",
			resultSize,
		)
	}

	return policy, nil
}

// CanExportPrivateKey prüft, ob ein privater ECC-Schlüssel
// über Windows CNG exportiert werden kann.
//
// Es werden keine privaten Schlüsseldaten zurückgegeben,
// gespeichert oder protokolliert.
func (p *WindowsCNGKeyProvider) CanExportPrivateKey(
	keyHandle uintptr,
) (bool, error) {
	if keyHandle == 0 {
		return false, errors.New("invalid key handle")
	}

	blobType, err := syscall.UTF16PtrFromString("ECCPRIVATEBLOB")
	if err != nil {
		return false, err
	}

	var requiredSize uint32

	status, _, _ := procExportKey.Call(
		keyHandle,
		0,
		uintptr(unsafe.Pointer(blobType)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&requiredSize)),
		0,
	)

	if status != 0 {
		return false, nil
	}

	// Nur die Größenabfrage war erfolgreich.
	// Es wurden noch keine privaten Schlüsselbytes exportiert.
	return true, nil
}

func (p *WindowsCNGKeyProvider) ExportPublicKey(
	keyHandle uintptr,
) (*ecdsa.PublicKey, error) {
	if keyHandle == 0 {
		return nil, errors.New("invalid key handle")
	}
	blobType, err := syscall.UTF16PtrFromString("ECCPUBLICBLOB")
	if err != nil {
		return nil, err
	}

	var requiredSize uint32

	status, _, _ := procExportKey.Call(
		keyHandle,
		0,
		uintptr(unsafe.Pointer(blobType)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&requiredSize)),
		0,
	)

	if status != 0 {
		return nil, errors.New("failed to export public key")
	}

	if requiredSize != 104 {
		return nil, errors.New("unexpected public key size")
	}

	blob := make([]byte, requiredSize)

	status, _, _ = procExportKey.Call(
		keyHandle,
		0,
		uintptr(unsafe.Pointer(blobType)),
		0,
		uintptr(unsafe.Pointer(&blob[0])),
		uintptr(len(blob)),
		uintptr(unsafe.Pointer(&requiredSize)),
		0,
	)
	if status != 0 {
		return nil, errors.New("NCryptExport key failed")
	}
	return parseECDSAP384PublicKey(blob)
}

func (p *WindowsCNGKeyProvider) GenerateKey(
	label string,
	algorithm pki.KeyAlgorithm,
) (crypto.Signer, error) {
	if algorithm != pki.ECDSAP384 {
		return nil, pki.ErrUnsupportedKeyAlgorithm
	}
	if label == "" {
		return nil, pki.ErrInvalidKeyLabel
	}
	keyHandle, err := p.CreatePersistedKey(label)
	if err != nil {
		return nil, err
	}
	signer, err := p.NewSigner(keyHandle)
	if err != nil {
		procFreeObject.Call(keyHandle)
		return nil, fmt.Errorf(
			"failed to initialize CNG signer: %w",
			err,
		)
	}

	return signer, nil
}

func (p *WindowsCNGKeyProvider) GetSigner(
	label string,
) (crypto.Signer, error) {
	if label == "" {
		return nil, pki.ErrInvalidKeyLabel
	}

	keyHandle, err := p.OpenKey(label)
	if err != nil {
		return nil, err
	}
	signer, err := p.NewSigner(keyHandle)

	if err != nil {
		procFreeObject.Call(keyHandle)
		return nil, fmt.Errorf(
			"failed to initialize existing CNG signer: %w",
			err,
		)
	}
	return signer, nil
}

func parseECDSAP384PublicKey(
	blob []byte,
) (*ecdsa.PublicKey, error) {

	const (
		headerSize = 8
		keySize    = 48
		blobSize   = headerSize + 2*keySize

		// BCRYPT_ECDSA_PUBLIC_P384_MAGIC
		magicP384 = 0x33534345
	)

	if len(blob) != blobSize {
		return nil, fmt.Errorf(
			"invalid public key blob size: %d",
			len(blob),
		)
	}

	magic := binary.LittleEndian.Uint32(blob[0:4])
	size := binary.LittleEndian.Uint32(blob[4:8])

	if magic != magicP384 {
		return nil, errors.New("unexpected ECC public key magic")
	}

	if size != keySize {
		return nil, errors.New("unexpected ECC key size")
	}

	x := new(big.Int).SetBytes(blob[8:56])
	y := new(big.Int).SetBytes(blob[56:104])

	curve := elliptic.P384()

	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("public key is not on P-384 curve")
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}
