package consensus

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"

	"minichain/core"
	"minichain/genesis"
)

// PoS is slot-based proof-of-stake. Time is cut into fixed slots. The
// proposer of a slot is drawn from the validator set with probability
// proportional to stake, seeded by H(parent hash || slot), so every node
// computes the same answer. The proposer signs the block. Fork choice is the
// longest chain (each block weighs 1).
//
// What it leaves out, on purpose: slashing (so equivocating costs nothing,
// the "nothing at stake" problem), unbiasable randomness (the parent hash can
// be ground by its proposer; real chains use RANDAO or VRFs), a changing
// validator set, and BFT finality votes. FinalityDepth in genesis is the
// stand-in for finality.
type PoS struct {
	g     *genesis.Genesis
	total uint64
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

func NewPoS(g *genesis.Genesis, priv ed25519.PrivateKey) *PoS {
	p := &PoS{g: g, priv: priv}
	for _, v := range g.Validators {
		p.total += v.Stake
	}
	if priv != nil {
		p.pub = priv.Public().(ed25519.PublicKey)
	}
	return p
}

func (p *PoS) Name() string { return "pos" }

// Slot is the slot that contains unix-ms time t.
func (p *PoS) Slot(t int64) uint64 {
	if t <= p.g.Time {
		return 0
	}
	return uint64((t - p.g.Time) / p.g.SlotMs)
}

// SlotStart is the unix-ms start of slot s.
func (p *PoS) SlotStart(s uint64) int64 { return p.g.Time + int64(s)*p.g.SlotMs }

// Proposer picks the stake-weighted leader for slot s on top of parent.
func (p *PoS) Proposer(parent core.Hash, slot uint64) genesis.Validator {
	seed := core.HashBytes([]byte("minichain/leader"), parent[:], core.U64(slot))
	r := binary.BigEndian.Uint64(seed[:8]) % p.total
	for _, v := range p.g.Validators {
		if r < v.Stake {
			return v
		}
		r -= v.Stake
	}
	return p.g.Validators[len(p.g.Validators)-1]
}

func (p *PoS) isValidator(pub []byte) bool {
	for _, v := range p.g.Validators {
		if bytes.Equal(v.PubKey, pub) {
			return true
		}
	}
	return false
}

func (p *PoS) Prepare(parent, h *core.Header) {
	h.Difficulty = 0
	h.Nonce = 0
	h.Proposer = core.HexBytes(p.pub)
	h.Coinbase = core.AddressFromPub(p.pub)
}

// Schedule finds the next slot after parent's where we are the leader.
func (p *PoS) Schedule(parent *core.Header, now time.Time) (time.Time, bool) {
	if p.priv == nil || !p.isValidator(p.pub) {
		return time.Time{}, false
	}
	first := p.Slot(parent.Time) + 1
	if cur := p.Slot(ms(now)); cur > first {
		first = cur
	}
	ph := parent.Hash()
	for s := first; s < first+10000; s++ {
		if bytes.Equal(p.Proposer(ph, s).PubKey, p.pub) {
			return time.UnixMilli(p.SlotStart(s)), true
		}
	}
	return time.Time{}, false
}

func (p *PoS) Seal(ctx context.Context, b *core.Block) error {
	if p.priv == nil {
		return errors.New("pos: no key")
	}
	if !bytes.Equal(b.Header.Proposer, p.pub) {
		return errors.New("pos: header proposer is not us")
	}
	b.Header.Sig = ed25519.Sign(p.priv, b.Header.SealBytes())
	return nil
}

func (p *PoS) VerifySeal(h *core.Header) error {
	if h.Difficulty != 0 || h.Nonce != 0 {
		return errors.New("pos: unexpected pow fields")
	}
	if (h.Time-p.g.Time)%p.g.SlotMs != 0 || h.Time <= p.g.Time {
		return errors.New("pos: timestamp is not a slot start")
	}
	want := p.Proposer(h.Parent, p.Slot(h.Time))
	if !bytes.Equal(h.Proposer, want.PubKey) {
		return fmt.Errorf("pos: wrong proposer for slot %d", p.Slot(h.Time))
	}
	if h.Coinbase != core.AddressFromPub(ed25519.PublicKey(h.Proposer)) {
		return errors.New("pos: coinbase must be the proposer")
	}
	if len(h.Sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(h.Proposer), h.SealBytes(), h.Sig) {
		return errors.New("pos: bad proposer signature")
	}
	return nil
}

func (p *PoS) VerifyHeader(parent, h *core.Header) error {
	if err := p.VerifySeal(h); err != nil {
		return err
	}
	if p.Slot(h.Time) <= p.Slot(parent.Time) {
		return errors.New("pos: slot not after parent's")
	}
	if h.Time > ms(time.Now().Add(MaxClockDrift)) {
		return errors.New("pos: block from a future slot")
	}
	return nil
}

func (p *PoS) Work(h *core.Header) *big.Int { return big.NewInt(1) }
