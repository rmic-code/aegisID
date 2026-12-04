package pki

import "testing"

func TestNewRootCA(t *testing.T) {
	name := "Aegis Root CA"
	ca := NewRootCA(name)
	if (ca == nil) {
		t.Fatal("expected a non-nil CA, got nil")
	}

	if ca.Name != name {
		t.Fatalf("expected name %q, got %q", name, ca.Name)
	}
}
