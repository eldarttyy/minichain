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

// BFT is the verification half of Tendermint consensus: everything a node
// needs to check blocks and messages. The protocol that produces blocks
// (rounds of propose, prevote and precommit) is in package tendermint, and
// it needs the network, which the Engine interface doesn't cover.
//
// A block is valid only with a Commit: precommits from more than 2/3 of
// voting power. With fewer than 1/3 of voting power faulty, two conflicting
// blocks can never both get a Commit, so a committed block is final at
// once. There is no fork choice to run and no confirmations to wait for.
type BFT struct {
	g     *genesis.Genesis
	power map[string]uint64
	total uint64
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

// Finalizer is implemented by engines whose blocks are final once accepted.
type Finalizer interface{ InstantFinality() bool }

func NewBFT(g *genesis.Genesis, priv ed25519.PrivateKey) *BFT {
	b := &BFT{g: g, power: map[string]uint64{}, priv: priv}
	for _, v := range g.Validators {
		b.power[string(v.PubKey)] = v.Stake
		b.total += v.Stake
	}
	if priv != nil {
		b.pub = priv.Public().(ed25519.PublicKey)
	}
	return b
}

func (b *BFT) Name() string          { return "bft" }
func (b *BFT) InstantFinality() bool { return true }
func (b *BFT) Genesis() *genesis.Genesis {
	return b.g
}

// Power is a validator's voting power (0 if not a validator).
func (b *BFT) Power(pub []byte) uint64 { return b.power[string(pub)] }
func (b *BFT) TotalPower() uint64     { return b.total }
func (b *BFT) PubKey() []byte         { return b.pub }

// IsValidator reports whether our own key is in the validator set.
func (b *BFT) IsValidator() bool { return b.pub != nil && b.Power(b.pub) > 0 }

// TwoThirds reports whether p is more than 2/3 of total voting power.
func (b *BFT) TwoThirds(p uint64) bool { return p*3 > b.total*2 }

// OneThird reports whether p is more than 1/3: at least one honest member.
func (b *BFT) OneThird(p uint64) bool { return p*3 > b.total }

// Proposer is the stake-weighted proposer for (height, round). A new round
// gets a new proposer, which is how an offline or faulty proposer is
// skipped. (Tendermint itself uses priority round-robin; a hashed weighted
// draw is simpler and has the same long-run shares.)
func (b *BFT) Proposer(height, round uint64) []byte {
	seed := core.HashBytes([]byte("minichain/bft/proposer"), core.U64(height), core.U64(round))
	r := binary.BigEndian.Uint64(seed[:8]) % b.total
	for _, v := range b.g.Validators {
		if r < v.Stake {
			return v.PubKey
		}
		r -= v.Stake
	}
	return b.g.Validators[len(b.g.Validators)-1].PubKey
}

func (b *BFT) Prepare(parent, h *core.Header) {
	h.Difficulty, h.Nonce, h.Sig, h.Commit = 0, 0, nil, nil
	h.Proposer = core.HexBytes(b.pub)
	h.Coinbase = core.AddressFromPub(b.pub)
	if h.Time <= parent.Time {
		h.Time = parent.Time + 1
	}
}

// Schedule is never ready: BFT blocks come out of the voting protocol.
func (b *BFT) Schedule(*core.Header, time.Time) (time.Time, bool) { return time.Time{}, false }

func (b *BFT) Seal(context.Context, *core.Block) error {
	return errors.New("bft: blocks are sealed by a commit, not by Seal")
}

// VerifyProposalHeader checks a proposed header: like VerifyHeader, but it
// has no Commit yet.
func (b *BFT) VerifyProposalHeader(parent, h *core.Header) error {
	if h.Difficulty != 0 || h.Nonce != 0 || len(h.Sig) != 0 {
		return errors.New("bft: unexpected pow/pos fields")
	}
	if b.Power(h.Proposer) == 0 {
		return errors.New("bft: proposer is not a validator")
	}
	if h.Coinbase != core.AddressFromPub(ed25519.PublicKey(h.Proposer)) {
		return errors.New("bft: coinbase must be the proposer")
	}
	if h.Time <= parent.Time {
		return errors.New("bft: timestamp not after parent")
	}
	if h.Time > ms(time.Now().Add(MaxClockDrift)) {
		return errors.New("bft: timestamp too far in the future")
	}
	return nil
}

func (b *BFT) VerifySeal(h *core.Header) error {
	if h.Difficulty != 0 || h.Nonce != 0 || len(h.Sig) != 0 {
		return errors.New("bft: unexpected pow/pos fields")
	}
	if b.Power(h.Proposer) == 0 {
		return errors.New("bft: proposer is not a validator")
	}
	if h.Coinbase != core.AddressFromPub(ed25519.PublicKey(h.Proposer)) {
		return errors.New("bft: coinbase must be the proposer")
	}
	return b.VerifyCommit(h.Commit, h)
}

func (b *BFT) VerifyHeader(parent, h *core.Header) error {
	if err := b.VerifySeal(h); err != nil {
		return err
	}
	if h.Time <= parent.Time {
		return errors.New("bft: timestamp not after parent")
	}
	if h.Time > ms(time.Now().Add(MaxClockDrift)) {
		return errors.New("bft: timestamp too far in the future")
	}
	return nil
}

// VerifyCommit checks that c holds valid precommits for h from more than
// 2/3 of voting power. Each validator counts once.
func (b *BFT) VerifyCommit(c *core.Commit, h *core.Header) error {
	if c == nil {
		return errors.New("bft: missing commit")
	}
	if c.Height != h.Height || c.BlockHash != h.Hash() {
		return errors.New("bft: commit is for another block")
	}
	msg := core.VoteSignBytes(b.g.ChainID, core.VotePrecommit, c.Height, c.Round, c.BlockHash)
	seen := map[string]bool{}
	var power uint64
	for _, s := range c.Sigs {
		pw := b.Power(s.Validator)
		if pw == 0 || seen[string(s.Validator)] {
			continue
		}
		if len(s.Sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(s.Validator), msg, s.Sig) {
			return fmt.Errorf("bft: bad precommit signature from %x", s.Validator[:4])
		}
		seen[string(s.Validator)] = true
		power += pw
	}
	if !b.TwoThirds(power) {
		return fmt.Errorf("bft: commit has %d of %d voting power, need more than 2/3", power, b.total)
	}
	return nil
}

func (b *BFT) Work(*core.Header) *big.Int { return big.NewInt(1) }

// ---- consensus messages ----

// Vote is a prevote or precommit. A zero BlockHash is a vote for nil.
type Vote struct {
	Type      uint8         `json:"type"`
	Height    uint64        `json:"height"`
	Round     uint64        `json:"round"`
	BlockHash core.Hash     `json:"block_hash"`
	Validator core.HexBytes `json:"validator"`
	Sig       core.HexBytes `json:"sig"`
}

func (v *Vote) signBytes(chainID string) []byte {
	return core.VoteSignBytes(chainID, v.Type, v.Height, v.Round, v.BlockHash)
}

// Proposal offers a block for (height, round). POLRound is -1 for a new
// block, or the round in which the block got a polka (+2/3 prevotes) when a
// proposer re-proposes a block that some validators may be locked on.
type Proposal struct {
	Height    uint64        `json:"height"`
	Round     uint64        `json:"round"`
	POLRound  int64         `json:"pol_round"`
	Block     *core.Block   `json:"block"`
	Validator core.HexBytes `json:"validator"`
	Sig       core.HexBytes `json:"sig"`
}

func (p *Proposal) signBytes(chainID string) []byte {
	h := p.Block.Hash()
	return bytes.Join([][]byte{
		[]byte("minichain/proposal/v1"), []byte(chainID),
		core.U64(p.Height), core.U64(p.Round), core.U64(uint64(p.POLRound)), h[:],
	}, nil)
}

// Message is what travels on the consensus gossip topic.
type Message struct {
	Proposal *Proposal `json:"proposal,omitempty"`
	Vote     *Vote     `json:"vote,omitempty"`
}

func (b *BFT) SignVote(v *Vote) {
	v.Validator = core.HexBytes(b.pub)
	v.Sig = ed25519.Sign(b.priv, v.signBytes(b.g.ChainID))
}

func (b *BFT) SignProposal(p *Proposal) {
	p.Validator = core.HexBytes(b.pub)
	p.Sig = ed25519.Sign(b.priv, p.signBytes(b.g.ChainID))
}

// VerifyMessage checks signatures and membership; it doesn't judge whether
// the proposed block is valid (that needs the chain).
func (b *BFT) VerifyMessage(m *Message) error {
	switch {
	case m.Vote != nil && m.Proposal == nil:
		v := m.Vote
		if v.Type != core.VotePrevote && v.Type != core.VotePrecommit {
			return errors.New("bft: bad vote type")
		}
		if b.Power(v.Validator) == 0 {
			return errors.New("bft: vote from a non-validator")
		}
		if len(v.Sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(v.Validator), v.signBytes(b.g.ChainID), v.Sig) {
			return errors.New("bft: bad vote signature")
		}
		return nil
	case m.Proposal != nil && m.Vote == nil:
		p := m.Proposal
		if p.Block == nil || p.Block.Header.Height != p.Height || p.POLRound < -1 || p.POLRound >= int64(p.Round) {
			return errors.New("bft: malformed proposal")
		}
		if !bytes.Equal(p.Validator, b.Proposer(p.Height, p.Round)) {
			return errors.New("bft: proposal from the wrong proposer")
		}
		if len(p.Sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(p.Validator), p.signBytes(b.g.ChainID), p.Sig) {
			return errors.New("bft: bad proposal signature")
		}
		return nil
	}
	return errors.New("bft: message must hold exactly one of proposal or vote")
}
