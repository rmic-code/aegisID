package pki

/*
 * Kryptographisch sicherer Generator für Zertifikatsseriennummern.
 *
 * Diese Implementierung verwendet das Paket crypto/rand zur Erzeugung
 * kryptographisch sicherer Zufallswerte.
 *
 * Die Seriennummer wird aus einem Zeitstempel, einer Node-ID,
 * einem monotonen Zähler und einem kryptographisch sicheren Zufallswert
 * zusammengesetzt.
 *
 * Die erzeugte Seriennummer besteht aus 16 Byte:
 *
 *   - 6 Byte Zeitstempel (48 Bit)
 *   - 2 Byte Node-ID (16 Bit)
 *   - 2 Byte Zähler (16 Bit)
 *   - 6 Byte Zufallswert (48 Bit)
 *
 * Durch diese Struktur werden zeitliche Sortierbarkeit,
 * verteilte Generierung, Eindeutigkeit innerhalb einer CA-Instanz
 * sowie eine hohe Unvorhersagbarkeit der Seriennummern erreicht.
 *
 * Weitere Details und die Begründung für die Wahl der Architekturentscheidungen sind in docs/adr/CA-002-Strategie-zur-Generierung-von-X.509-Seriennummern.md dokumentiert.
 */

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"sync"
	"time"
)

const SerialNumberLength = 16

type SerialGenerator struct {
	NodeID        uint16
	lastTimestamp uint64
	counter       uint16
	mutex         sync.Mutex
}

func NewSerialNumberGenerator(nodeID uint16) *SerialGenerator {
	return &SerialGenerator{
		NodeID: nodeID,
	}
}

func (g *SerialGenerator) GenerateSerialNumber() (*big.Int, error) {

	serial := make([]byte, SerialNumberLength)

	// Timestamp 64 bits ()
	ts := uint64(time.Now().UnixMilli())

	// Counter zum Timestamp ermitteln
	counter, err := g.nextCounter(ts)
	if err != nil {
		return nil, err
	}

	// Maskierung auf 48 Bits ausreichend bis ca. Jahr 10889
	serial[0] = byte(ts >> 40)
	serial[1] = byte(ts >> 32)
	serial[2] = byte(ts >> 24)
	serial[3] = byte(ts >> 16)
	serial[4] = byte(ts >> 8)
	serial[5] = byte(ts)

	// NodeID 16 bits
	binary.BigEndian.PutUint16(serial[6:8], g.NodeID)

	// Counter 16 bits
	binary.BigEndian.PutUint16(serial[8:10], counter)

	// 48 BIT CSPRNG
	_, err = rand.Read(serial[10:])
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(serial), nil
}

func (g *SerialGenerator) nextCounter(ts uint64) (uint16, error) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if ts != g.lastTimestamp {
		g.lastTimestamp = ts
		g.counter = 0
		return g.counter, nil
	}

	g.counter++
	if g.counter == 0 {
		return 0, ErrCounterExhausted
	}
	return g.counter, nil
}
