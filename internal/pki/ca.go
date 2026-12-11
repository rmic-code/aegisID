package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"time"
)

type RootCA struct {
	Name        string
	PrivateKey  crypto.PrivateKey
	Certificate *x509.Certificate
	SerialGen   *SerialGenerator
}

func NewRootCA(name string, nodeNumber uint16) *RootCA {
	serialGen := NewSerialNumberGenerator(nodeNumber)
	return &RootCA{Name: name, SerialGen: serialGen}
}

func (r *RootCA) CreateECDSA_P384() error {
	var err error
	r.PrivateKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return err
}

// TODO: Gegen Architekturpatterns prüfen und Tests schreiben
func (r *RootCA) CreateRootCACertificate() error {
	serial, err := r.SerialGen.GenerateSerialNumber()
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   r.Name,
			Organization: []string{"AegisID"},
			Country:      []string{"DE"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		MaxPathLenZero:        false,
	}

	if r.PrivateKey == nil {
		return ErrPrivateKeyNotInitialized
	}
	signer, ok := r.PrivateKey.(crypto.Signer)
	if !ok {
		return ErrInvalidPrivateKey
	}

	publickey := signer.Public()
	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, publickey, r.PrivateKey)
	if err != nil {
		return err
	}

	r.Certificate, err = x509.ParseCertificate(derBytes)
	return err
}
