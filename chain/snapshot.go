package chain

import (
	"errors"
	"fmt"
	"math/big"

	"minichain/consensus"
	"minichain/core"
	"minichain/genesis"
	"minichain/state"
)

// Snapshot is what a fast-syncing node downloads instead of replaying every
// block: all headers up to a pivot height, the pivot block, and the full
// account state after it.
//
// The new node checks the header chain (links, seals and timestamps; cheap,
// no transaction execution), then checks that the state hashes to the
// pivot's StateRoot. It only has to trust that the most-work header chain it
// was shown is the real one, the same assumption a full node makes.
type Snapshot struct {
	Headers  []core.Header `json:"headers"`
	Block    *core.Block   `json:"block"`
	Accounts []state.Entry `json:"accounts"`
}

// Snapshot exports the canonical chain at height n.
func (c *Chain) Snapshot(n uint64) (*Snapshot, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if n >= uint64(len(c.canon)) || n < c.base {
		return nil, fmt.Errorf("chain: no state at height %d", n)
	}
	s := &Snapshot{Headers: make([]core.Header, n+1)}
	for i := uint64(0); i <= n; i++ {
		s.Headers[i] = c.blocks[c.canon[i]].Header
	}
	pivot := c.canon[n]
	s.Block = c.blocks[pivot]
	s.Accounts = c.states[pivot].Entries()
	return s, nil
}

// NewFromSnapshot builds a chain whose base is the snapshot's pivot.
func NewFromSnapshot(g *genesis.Genesis, eng consensus.Engine, s *Snapshot) (*Chain, error) {
	if len(s.Headers) == 0 || s.Block == nil {
		return nil, errors.New("snapshot: empty")
	}
	gb := g.Block()
	if s.Headers[0].Hash() != gb.Hash() {
		return nil, errors.New("snapshot: different genesis")
	}
	n := len(s.Headers) - 1
	for i := 1; i <= n; i++ {
		h, p := &s.Headers[i], &s.Headers[i-1]
		if h.Height != uint64(i) || h.Parent != p.Hash() || h.ChainID != g.ChainID {
			return nil, fmt.Errorf("snapshot: header %d does not link", i)
		}
		if err := eng.VerifyHeader(p, h); err != nil {
			return nil, fmt.Errorf("snapshot: header %d: %w", i, err)
		}
	}
	if s.Block.Hash() != s.Headers[n].Hash() {
		return nil, errors.New("snapshot: pivot block does not match last header")
	}
	if core.ComputeTxRoot(s.Block.Txs) != s.Block.Header.TxRoot {
		return nil, errors.New("snapshot: pivot tx root mismatch")
	}
	st, err := state.FromEntries(s.Accounts)
	if err != nil {
		return nil, err
	}
	if st.Root() != s.Block.Header.StateRoot {
		return nil, errors.New("snapshot: state root mismatch")
	}

	c := New(g, eng)
	c.states = map[core.Hash]*state.State{}
	total := new(big.Int)
	for i := 1; i <= n; i++ {
		h := s.Headers[i]
		total = new(big.Int).Add(total, eng.Work(&h))
		var b *core.Block
		if i == n {
			b = s.Block
		} else {
			b = &core.Block{Header: h}
		}
		hash := h.Hash()
		c.blocks[hash] = b
		c.work[hash] = total
		c.canon = append(c.canon, hash)
	}
	c.head = c.canon[n]
	c.base = uint64(n)
	c.states[c.head] = st
	return c, nil
}
