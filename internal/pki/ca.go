package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"time"
)

type RootCA struct {
	Name   string
	Signer crypto.Signer
	Certificate *x509.Certificate
	SerialGen   *SerialGenerator
	KeyProvider KeyProvider
}

func NewRootCA(name string, nodeNumber uint16, provider KeyProvider) *RootCA {
	serialGen := NewSerialNumberGenerator(nodeNumber)
	return &RootCA{Name: name, SerialGen: serialGen, KeyProvider: provider}
}

func (r *RootCA) CreateECDSA_P384() error {
	var err error
	signer, err := r.KeyProvider.GenerateKey(r.Name, ECDSAP384)
	if err != nil {
		return err
	}
	r.Signer = signer
	return nil
}

func (r *RootCA) CreateRootCACertificate() error {
	if r.Signer == nil {
		return ErrSignerNotInitialized
	}

	if r.SerialGen == nil {
		return ErrSerialGeneratorNotInitialized
	}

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
		NotBefore:             time.Now().UTC(),
		NotAfter:              time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC),
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
	}

	derBytes, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		r.Signer.Public(),
		r.Signer,
	)
	if err != nil {
		return err
	}

	r.Certificate, err = x509.ParseCertificate(derBytes)
	return err
}
