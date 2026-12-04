// Package shrimpslab qualifies bounded device provisioning for an experimental
// two-path SHRIMPS implementation. It uses the pinned hashsig crypto backend.
package shrimpslab

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/andrepatta/hashsig/go/shrimps"
)

const (
	MaxDevices             = 1 << 10
	FallbackPerDevice      = 1 << 30
	CompactSignatureBytes  = 2564
	FallbackSignatureBytes = 4052
	MaxMessageBytes        = 80 << 10
)

var ErrClosed = errors.New("SHRIMPS issuer or device is closed")

type Seed [32]byte

// Ticket identifies an issued installation. Its unsigned fields can be
// backed up. Opening its live counter requires both authenticated replicas.
type Ticket struct {
	Slot    uint16
	Compact bool
}

// Issuer holds the authoritative lifetime device counter for a seed. A
// device consumes one issuance even if provisioning is interrupted.
type Issuer struct {
	mu      sync.Mutex
	seed    Seed
	counter *journal
}

// CreateIssuer is the only registry initializer. It generates a new seed.
func CreateIssuer(paths Replicas) (*Issuer, Seed, error) {
	var seed Seed
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, Seed{}, err
	}
	counter, err := openJournal(paths, stateKey(seed, "issuer", Ticket{}), MaxDevices, true)
	if err != nil {
		return nil, Seed{}, err
	}
	return &Issuer{seed: seed, counter: counter}, seed, nil
}

func ResumeIssuer(seed Seed, paths Replicas) (*Issuer, error) {
	counter, err := openJournal(paths, stateKey(seed, "issuer", Ticket{}), MaxDevices, false)
	if err != nil {
		return nil, err
	}
	return &Issuer{seed: seed, counter: counter}, nil
}

func (i *Issuer) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.counter == nil {
		return nil
	}
	err := i.counter.close()
	i.counter = nil
	clear(i.seed[:])
	return err
}

// Enroll creates an installation with one compact operation if requested.
// For lost device state, enroll a new fallback-only installation. Neither the
// original device's counter nor the issuer's device budget is reset.
func (i *Issuer) Enroll(paths Replicas, compact bool) (Ticket, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.counter == nil {
		return Ticket{}, ErrClosed
	}
	slot, err := i.counter.reserve()
	if err != nil {
		return Ticket{}, err
	}
	ticket := Ticket{Slot: uint16(slot), Compact: compact}
	device, err := openJournal(paths, stateKey(i.seed, "device", ticket), deviceLimit(ticket), true)
	if err != nil {
		return Ticket{}, err
	}
	return ticket, device.close()
}

func stateKey(seed Seed, kind string, ticket Ticket) [32]byte {
	mac := hmac.New(sha256.New, seed[:])
	mac.Write([]byte("Lightninger SHRIMPS device reservations v1\x00"))
	mac.Write([]byte(kind))
	var binding [3]byte
	binary.BigEndian.PutUint16(binding[:2], ticket.Slot)
	if ticket.Compact {
		binding[2] = 1
	}
	mac.Write(binding[:])
	return [32]byte(mac.Sum(nil))
}

func deviceLimit(ticket Ticket) uint64 {
	if ticket.Compact {
		return FallbackPerDevice + 1
	}
	return FallbackPerDevice
}

// Device can sign without the issuer after opening its two local replicas.
type Device struct {
	mu      sync.Mutex
	counter *journal
	key     *shrimps.Key
	ticket  Ticket
	public  [32]byte
}

func OpenDevice(ctx context.Context, seed Seed, ticket Ticket, paths Replicas) (*Device, error) {
	if ticket.Slot >= MaxDevices {
		return nil, ErrBudget
	}
	counter, err := openJournal(paths, stateKey(seed, "device", ticket), deviceLimit(ticket), false)
	if err != nil {
		return nil, err
	}
	key, err := shrimps.NewKey(ctx, seed, shrimps.DeviceID(fmt.Sprintf("lightninger-%d", ticket.Slot)), nil, 1, 1)
	if err != nil {
		counter.close()
		return nil, err
	}
	return &Device{counter: counter, key: key, ticket: ticket, public: key.PublicKey}, nil
}

func (d *Device) PublicKey() [32]byte { return d.public }

func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.key == nil {
		return nil
	}
	err := errors.Join(d.key.Close(), d.counter.close())
	d.key = nil
	return err
}

func (d *Device) Sign(ctx context.Context, message []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.key == nil {
		return nil, ErrClosed
	}
	if len(message) > MaxMessageBytes {
		return nil, errors.New("SHRIMPS authorization message too large")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reservation, err := d.counter.reserve()
	if err != nil {
		return nil, err
	}
	// The independent backend treats NDev*NDsig as a per-Key budget, so
	// only use it to select a path for this one already-durable reservation.
	compact := d.ticket.Compact && reservation == 0
	d.key.DeviceCounter, d.key.FallbackCtr, d.key.NDsig = 0, 0, 0
	expected := FallbackSignatureBytes
	if compact {
		d.key.NDsig = 1
		expected = CompactSignatureBytes
	}
	signature, err := d.key.Sign(ctx, message)
	if err != nil {
		return nil, err
	}
	if len(signature.Body) != expected || signature.UsesFallback == compact {
		return nil, errors.New("SHRIMPS backend returned the wrong reserved path")
	}
	return signature.Body, nil
}

// Verify derives the path solely from the signature's fixed body lengths.
func Verify(public [32]byte, message, signature []byte) bool {
	return len(message) <= MaxMessageBytes &&
		(len(signature) == CompactSignatureBytes || len(signature) == FallbackSignatureBytes) &&
		shrimps.Verify(public, message, &shrimps.Sig{Body: signature})
}
