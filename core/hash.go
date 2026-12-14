// Package core holds the consensus-critical data types: hashes, addresses,
// transactions, blocks and Merkle trees. Everything here is deterministic.
package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// Hash is a SHA-256 digest.
type Hash [32]byte

// HashBytes returns SHA-256 over the concatenation of parts.
func HashBytes(parts ...[]byte) Hash {
	s := sha256.New()
	for _, p := range parts {
		s.Write(p)
	}
	var h Hash
	copy(h[:], s.Sum(nil))
	return h
}

func (h Hash) String() string               { return hex.EncodeToString(h[:]) }
func (h Hash) Short() string                { return hex.EncodeToString(h[:4]) }
func (h Hash) IsZero() bool                 { return h == Hash{} }
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }
func (h *Hash) UnmarshalText(b []byte) error { return decodeFixed(h[:], b) }

// ParseHash decodes a hex string into a Hash.
func ParseHash(s string) (Hash, error) {
	var h Hash
	err := h.UnmarshalText([]byte(s))
	return h, err
}

// Address identifies an account: the first 20 bytes of H("addr" || pubkey).
type Address [20]byte

// AddressFromPub derives the account address of an Ed25519 public key.
func AddressFromPub(pub ed25519.PublicKey) Address {
	h := HashBytes([]byte("addr"), pub)
	var a Address
	copy(a[:], h[:20])
	return a
}

func (a Address) String() string               { return hex.EncodeToString(a[:]) }
func (a Address) MarshalText() ([]byte, error) { return []byte(a.String()), nil }
func (a *Address) UnmarshalText(b []byte) error { return decodeFixed(a[:], b) }

// ParseAddress decodes a hex string into an Address.
func ParseAddress(s string) (Address, error) {
	var a Address
	err := a.UnmarshalText([]byte(s))
	return a, err
}

// HexBytes is a byte slice that JSON-encodes as hex.
type HexBytes []byte

func (b HexBytes) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(b)), nil }
func (b *HexBytes) UnmarshalText(t []byte) error {
	d, err := hex.DecodeString(string(t))
	*b = d
	return err
}

func decodeFixed(dst []byte, src []byte) error {
	d, err := hex.DecodeString(string(bytes.TrimPrefix(src, []byte("0x"))))
	if err != nil {
		return err
	}
	if len(d) != len(dst) {
		return fmt.Errorf("want %d bytes, got %d", len(dst), len(d))
	}
	copy(dst, d)
	return nil
}

// encoder builds the canonical byte encoding used for hashing and signing.
// JSON is used on the wire, but never for anything that gets hashed.
type encoder struct{ buf bytes.Buffer }

func (e *encoder) u64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.buf.Write(b[:])
}
func (e *encoder) bytes(b []byte) { e.u64(uint64(len(b))); e.buf.Write(b) }
func (e *encoder) fixed(b []byte) { e.buf.Write(b) }
func (e *encoder) str(s string)   { e.bytes([]byte(s)) }

// U64 returns the 8-byte big-endian encoding of v.
func U64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}
