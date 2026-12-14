package consensus

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"time"

	"minichain/core"
)

// PoW is Nakamoto proof-of-work with a fixed difficulty: a block is valid when
// its hash has at least Bits leading zero bits. Fork choice is most total
// work. Real chains retarget difficulty to hold block time steady; that is
// left out so that tests stay deterministic.
type PoW struct {
	Bits uint32
	priv ed25519.PrivateKey
}

func NewPoW(bits uint32, priv ed25519.PrivateKey) *PoW { return &PoW{Bits: bits, priv: priv} }

func (p *PoW) Name() string { return "pow" }

func (p *PoW) Prepare(parent, h *core.Header) {
	h.Difficulty = p.Bits
	h.Proposer = nil
	h.Sig = nil
	if p.priv != nil {
		h.Coinbase = core.AddressFromPub(p.priv.Public().(ed25519.PublicKey))
	}
	if h.Time <= parent.Time {
		h.Time = parent.Time + 1
	}
}

func (p *PoW) Schedule(parent *core.Header, now time.Time) (time.Time, bool) {
	return now, p.priv != nil
}

// Seal searches nonces until the hash meets the target or ctx is cancelled
// (for example because a competing block arrived).
func (p *PoW) Seal(ctx context.Context, b *core.Block) error {
	var start [8]byte
	rand.Read(start[:])
	b.Header.Nonce = binary.BigEndian.Uint64(start[:])
	enc := b.Header.SealBytes()
	prefix, nonceBuf := enc[:len(enc)-8], enc[len(enc)-8:]
	for n := b.Header.Nonce; ; n++ {
		if n&0xfff == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}
		binary.BigEndian.PutUint64(nonceBuf, n)
		s := sha256.New()
		s.Write(prefix)
		s.Write(nonceBuf)
		var h core.Hash
		copy(h[:], s.Sum(nil))
		if LeadingZeroBits(h) >= int(p.Bits) {
			b.Header.Nonce = n
			return nil
		}
	}
}

func (p *PoW) VerifySeal(h *core.Header) error {
	if h.Difficulty != p.Bits {
		return fmt.Errorf("pow: difficulty %d, want %d", h.Difficulty, p.Bits)
	}
	if len(h.Proposer) != 0 || len(h.Sig) != 0 {
		return errors.New("pow: unexpected proposer/signature")
	}
	if LeadingZeroBits(h.Hash()) < int(p.Bits) {
		return errors.New("pow: hash above target")
	}
	return nil
}

func (p *PoW) VerifyHeader(parent, h *core.Header) error {
	if err := p.VerifySeal(h); err != nil {
		return err
	}
	if h.Time <= parent.Time {
		return errors.New("pow: timestamp not after parent")
	}
	if h.Time > ms(time.Now().Add(MaxClockDrift)) {
		return errors.New("pow: timestamp too far in the future")
	}
	return nil
}

func (p *PoW) Work(h *core.Header) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), uint(h.Difficulty))
}

// LeadingZeroBits counts the zero bits at the front of h.
func LeadingZeroBits(h core.Hash) int {
	n := 0
	for _, b := range h {
		if b == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(b)
	}
	return n
}
