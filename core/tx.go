package core

import (
	"crypto/ed25519"
	"errors"
	"math"
)

// Tx is an account-model transfer signed with Ed25519. The nonce must equal
// the sender's current nonce, which orders a sender's transactions and stops
// replays. ChainID stops replays across networks.
type Tx struct {
	ChainID string   `json:"chain_id"`
	From    HexBytes `json:"from"` // sender's Ed25519 public key
	To      Address  `json:"to"`
	Amount  uint64   `json:"amount"`
	Fee     uint64   `json:"fee"`
	Nonce   uint64   `json:"nonce"`
	Sig     HexBytes `json:"sig"`
}

// SigningBytes is the canonical encoding the sender signs.
func (tx *Tx) SigningBytes() []byte {
	var e encoder
	e.str("minichain/tx/v1")
	e.str(tx.ChainID)
	e.bytes(tx.From)
	e.fixed(tx.To[:])
	e.u64(tx.Amount)
	e.u64(tx.Fee)
	e.u64(tx.Nonce)
	return e.buf.Bytes()
}

// Hash commits to the signed body and the signature.
func (tx *Tx) Hash() Hash { return HashBytes(tx.SigningBytes(), tx.Sig) }

// Sender is the address of the signing key.
func (tx *Tx) Sender() Address { return AddressFromPub(ed25519.PublicKey(tx.From)) }

// Cost is amount+fee, or false on overflow.
func (tx *Tx) Cost() (uint64, bool) {
	if tx.Amount > math.MaxUint64-tx.Fee {
		return 0, false
	}
	return tx.Amount + tx.Fee, true
}

// Sign fills From and Sig using priv.
func (tx *Tx) Sign(priv ed25519.PrivateKey) {
	tx.From = HexBytes(priv.Public().(ed25519.PublicKey))
	tx.Sig = ed25519.Sign(priv, tx.SigningBytes())
}

// VerifySig checks the signature and basic well-formedness.
func (tx *Tx) VerifySig() error {
	if len(tx.From) != ed25519.PublicKeySize {
		return errors.New("tx: bad public key length")
	}
	if len(tx.Sig) != ed25519.SignatureSize {
		return errors.New("tx: bad signature length")
	}
	if _, ok := tx.Cost(); !ok {
		return errors.New("tx: amount+fee overflows")
	}
	if !ed25519.Verify(ed25519.PublicKey(tx.From), tx.SigningBytes(), tx.Sig) {
		return errors.New("tx: invalid signature")
	}
	return nil
}
