package pki

import (
	"encoding/binary"
	"testing"
)

func TestNewSerialNumberGenerator(t *testing.T) {
	generator := NewSerialNumberGenerator(1)

	if generator == nil {
		t.Fatal("expected generator, got nil")
	}
}

func TestGenerateSerialNumber(t *testing.T) {
	generator := NewSerialNumberGenerator(1)

	serial, err := generator.GenerateSerialNumber()

	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if serial == nil {
		t.Fatal("expected serial number, got nil")
	}

	if serial.Sign() <= 0 {
		t.Fatal("expected positive serial number")
	}
}

func TestGenerateSerialNumber_Unique(t *testing.T) {
	generator := NewSerialNumberGenerator(1)

	first, err := generator.GenerateSerialNumber()
	if err != nil {
		t.Fatal(err)
	}

	second, err := generator.GenerateSerialNumber()
	if err != nil {
		t.Fatal(err)
	}

	if first.Cmp(second) == 0 {
		t.Fatal("expected different serial numbers")
	}
}

func TestGenerateSerialNumber_ContainsNodeID(t *testing.T) {
	const nodeID uint16 = 42

	generator := NewSerialNumberGenerator(nodeID)

	serial, err := generator.GenerateSerialNumber()
	if err != nil {
		t.Fatal(err)
	}

	bytes := serial.FillBytes(make([]byte, 16))

	result := binary.BigEndian.Uint16(bytes[6:8])

	if result != nodeID {
		t.Fatalf(
			"expected node id %d got %d",
			nodeID,
			result,
		)
	}
}

func TestNextCounter_IncrementsWithinSameTimestamp(t *testing.T) {
	generator := NewSerialNumberGenerator(1)

	ts := uint64(123456)

	first, err := generator.nextCounter(ts)
	if err != nil {
		t.Fatal(err)
	}

	second, err := generator.nextCounter(ts)
	if err != nil {
		t.Fatal(err)
	}

	if first != 0 {
		t.Fatalf("expected first counter to be 0, got %d", first)
	}

	if second != 1 {
		t.Fatalf("expected second counter to be 1, got %d", second)
	}
}

func TestNextCounter_ResetsForNewTimestamp(t *testing.T) {
	generator := NewSerialNumberGenerator(1)

	_, err := generator.nextCounter(1000)
	if err != nil {
		t.Fatal(err)
	}

	_, err = generator.nextCounter(1000)
	if err != nil {
		t.Fatal(err)
	}

	counter, err := generator.nextCounter(1001)
	if err != nil {
		t.Fatal(err)
	}

	if counter != 0 {
		t.Fatalf(
			"expected counter reset to 0, got %d",
			counter,
		)
	}
}

func TestNextCounter_Overflow(t *testing.T) {
	generator := NewSerialNumberGenerator(1)

	generator.lastTimestamp = 1000
	generator.counter = 65535

	_, err := generator.nextCounter(1000)

	if err != ErrCounterExhausted {
		t.Fatalf(
			"expected %v got %v",
			ErrCounterExhausted,
			err,
		)
	}
}
