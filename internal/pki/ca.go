package pki

import "crypto"

type RootCA struct {
	Name       string
	PrivateKey crypto.PrivateKey
}

func NewRootCA(name string) *RootCA {
	return &RootCA{Name: name}
}
