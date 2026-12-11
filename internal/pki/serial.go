package pki

/** 
  * Cryptographical Serial Random Number Generator (CSPRNG) for generating serial numbers for certificates.
  * This implementation uses the crypto/rand package to generate cryptographically secure random numbers.
  * The generated serial numbers are of type big.Int and can be used in X.509 certificates.
  * Note: The generated serial numbers are not guaranteed to be unique. It is the responsibility of the caller to ensure uniqueness if required.
  */
import (
	"crypto/rand"
	"math/big"
)

const (
	SerialNumberBits128 = 128 // Number of bits for the serial number
	SerialNumberBits256 = 256 // Number of bits for the serial number
)

func NewSerialNumber() (*big.Int, error) {
	max := new(big.Int).Lsh(big.NewInt(1), uint(SerialNumberBits256)) // 2^bits
	return rand.Int(rand.Reader, max)
}

