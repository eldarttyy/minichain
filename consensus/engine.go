// Package consensus decides who may produce the next block and how others
// check it. The chain package depends only on the Engine interface, which is
// what lets PoW be swapped for PoS without touching block validation,
// fork choice or networking.
package consensus

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"math/big"
	"time"

	"minichain/core"
	"minichain/genesis"
)

type Engine interface {
	Name() string
	// Prepare fills consensus fields of a header being built on parent.
	Prepare(parent, h *core.Header)
	// Schedule says when this node may next produce a block on parent.
	// ok=false means not at all (no key, or not a validator).
	Schedule(parent *core.Header, now time.Time) (at time.Time, ok bool)
	// Seal finishes a fully built block: mines it (PoW) or signs it (PoS).
	Seal(ctx context.Context, b *core.Block) error
	// VerifySeal checks what can be checked from the header alone. It is
	// cheap, so it is used to filter gossip and to verify fast-sync headers.
	VerifySeal(h *core.Header) error
	// VerifyHeader checks h against its parent.
	VerifyHeader(parent, h *core.Header) error
	// Work is this header's contribution to fork choice.
	Work(h *core.Header) *big.Int
}

// MaxClockDrift is how far into the future a header's timestamp may be.
const MaxClockDrift = 15 * time.Second

// New builds the engine named in genesis. priv may be nil for a node that
// only follows the chain.
func New(g *genesis.Genesis, priv ed25519.PrivateKey) (Engine, error) {
	switch g.Consensus {
	case "pow":
		return NewPoW(g.Difficulty, priv), nil
	case "pos":
		return NewPoS(g, priv), nil
	case "bft":
		return NewBFT(g, priv), nil
	}
	return nil, fmt.Errorf("consensus: unknown engine %q", g.Consensus)
}

func ms(t time.Time) int64 { return t.UnixMilli() }
