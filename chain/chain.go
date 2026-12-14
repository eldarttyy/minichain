// Package chain stores the block tree, executes blocks, and picks the head
// with the fork-choice rule (most total work; for PoS each block weighs 1).
// When the head moves to another branch it reports which blocks left and
// joined the canonical chain, so the mempool can put transactions back.
package chain

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"

	"minichain/consensus"
	"minichain/core"
	"minichain/genesis"
	"minichain/state"
)

var (
	ErrKnown  = errors.New("chain: block already known")
	ErrOrphan = errors.New("chain: parent unknown")
)

const maxOrphans = 512

// Event describes a head change. Removed and Added are ordered from the
// fork point upward; a simple extension has no Removed blocks.
type Event struct {
	Head    *core.Block
	Removed []*core.Block
	Added   []*core.Block
}

// Reorg reports whether the head switched branches.
func (e *Event) Reorg() bool { return len(e.Removed) > 0 }

type Chain struct {
	mu  sync.RWMutex
	g   *genesis.Genesis
	eng consensus.Engine

	blocks  map[core.Hash]*core.Block
	states  map[core.Hash]*state.State // post-state; only for blocks at or above base
	work    map[core.Hash]*big.Int     // total work from genesis
	canon   []core.Hash                // canonical chain, index = height
	head    core.Hash
	base    uint64                                // lowest height with a body and a state (0, or the snapshot height)
	orphans map[core.Hash]map[core.Hash]*core.Block // parent -> children waiting for it
	nOrphan int
}

// New starts a chain at genesis.
func New(g *genesis.Genesis, eng consensus.Engine) *Chain {
	gb := g.Block()
	h := gb.Hash()
	return &Chain{
		g: g, eng: eng,
		blocks:  map[core.Hash]*core.Block{h: gb},
		states:  map[core.Hash]*state.State{h: g.State()},
		work:    map[core.Hash]*big.Int{h: new(big.Int)},
		canon:   []core.Hash{h},
		head:    h,
		orphans: map[core.Hash]map[core.Hash]*core.Block{},
	}
}

func (c *Chain) Genesis() *genesis.Genesis { return c.g }
func (c *Chain) Engine() consensus.Engine  { return c.eng }

func (c *Chain) Head() *core.Block {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.blocks[c.head]
}

func (c *Chain) Height() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return uint64(len(c.canon) - 1)
}

func (c *Chain) Base() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.base
}

// TotalWork returns the head's cumulative work.
func (c *Chain) TotalWork() *big.Int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return new(big.Int).Set(c.work[c.head])
}

// HeadState is the post-state of the head. Do not modify it; Copy first.
func (c *Chain) HeadState() *state.State {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.states[c.head]
}

// StateAt is the post-state of block h, or nil.
func (c *Chain) StateAt(h core.Hash) *state.State {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.states[h]
}

func (c *Chain) Has(h core.Hash) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.blocks[h]
	return ok
}

// BlockByHash returns a block with its body, or nil if unknown or if only
// its header is held (below a snapshot base).
func (c *Chain) BlockByHash(h core.Hash) *core.Block {
	c.mu.RLock()
	defer c.mu.RUnlock()
	b := c.blocks[h]
	if b == nil || b.Header.Height < c.base {
		return nil
	}
	return b
}

// HeaderByHeight returns the canonical header at height n.
func (c *Chain) HeaderByHeight(n uint64) *core.Header {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if n >= uint64(len(c.canon)) {
		return nil
	}
	return &c.blocks[c.canon[n]].Header
}

// BlockByHeight returns the canonical block at height n with its body.
func (c *Chain) BlockByHeight(n uint64) *core.Block {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if n >= uint64(len(c.canon)) || n < c.base {
		return nil
	}
	return c.blocks[c.canon[n]]
}

// ApplyBlock executes b's transactions on top of parent and pays the
// producer the subsidy plus fees. It returns the new state; parent is not
// modified.
func ApplyBlock(parent *state.State, b *core.Block, g *genesis.Genesis) (*state.State, error) {
	st := parent.Copy()
	var fees uint64
	for i, tx := range b.Txs {
		if tx.ChainID != g.ChainID {
			return nil, fmt.Errorf("tx %d: wrong chain id", i)
		}
		if err := tx.VerifySig(); err != nil {
			return nil, fmt.Errorf("tx %d: %w", i, err)
		}
		fee, err := st.ApplyTx(tx)
		if err != nil {
			return nil, fmt.Errorf("tx %d: %w", i, err)
		}
		if fees > math.MaxUint64-fee {
			return nil, errors.New("fee overflow")
		}
		fees += fee
	}
	if fees > math.MaxUint64-g.Reward {
		return nil, errors.New("reward overflow")
	}
	if err := st.Credit(b.Header.Coinbase, g.Reward+fees); err != nil {
		return nil, err
	}
	return st, nil
}

// AddBlock validates and stores b, connects any orphans waiting on it, and
// runs fork choice. It returns an Event when the head changed.
func (c *Chain) AddBlock(b *core.Block) (*Event, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	hash := b.Hash()
	if _, ok := c.blocks[hash]; ok {
		return nil, ErrKnown
	}
	oldHead := c.head
	parent, ok := c.blocks[b.Header.Parent]
	if !ok {
		// Keep it for later, but only if the seal is valid: otherwise anyone
		// could fill our memory with junk blocks for free.
		if err := c.eng.VerifySeal(&b.Header); err != nil {
			return nil, err
		}
		c.addOrphan(b)
		return nil, ErrOrphan
	}
	if err := c.insert(b, parent); err != nil {
		return nil, err
	}
	// Connect descendants that were waiting for this block.
	queue := []core.Hash{hash}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		kids := c.orphans[p]
		delete(c.orphans, p)
		c.nOrphan -= len(kids)
		for kh, kb := range kids {
			if c.insert(kb, c.blocks[p]) == nil {
				queue = append(queue, kh)
			}
		}
	}
	if c.head == oldHead {
		return nil, nil
	}
	return c.diff(oldHead, c.head), nil
}

func (c *Chain) addOrphan(b *core.Block) {
	if c.nOrphan >= maxOrphans {
		for p := range c.orphans { // drop an arbitrary group
			c.nOrphan -= len(c.orphans[p])
			delete(c.orphans, p)
			break
		}
	}
	m := c.orphans[b.Header.Parent]
	if m == nil {
		m = map[core.Hash]*core.Block{}
		c.orphans[b.Header.Parent] = m
	}
	if _, dup := m[b.Hash()]; !dup {
		m[b.Hash()] = b
		c.nOrphan++
	}
}

// insert fully validates b on parent, stores it, and moves the head if b's
// branch now has more work. Caller holds the lock.
func (c *Chain) insert(b *core.Block, parent *core.Block) error {
	h := &b.Header
	ph := parent.Hash()
	pst := c.states[ph]
	if pst == nil {
		return errors.New("chain: parent is below the snapshot base")
	}
	if h.ChainID != c.g.ChainID {
		return errors.New("chain: wrong chain id")
	}
	if h.Height != parent.Header.Height+1 {
		return fmt.Errorf("chain: height %d on parent %d", h.Height, parent.Header.Height)
	}
	if err := c.eng.VerifyHeader(&parent.Header, h); err != nil {
		return err
	}
	st, err := c.checkBody(b, pst)
	if err != nil {
		return err
	}

	hash := b.Hash()
	c.blocks[hash] = b
	c.states[hash] = st
	c.work[hash] = new(big.Int).Add(c.work[ph], c.eng.Work(h))

	// Fork choice: strictly more work wins; ties keep the block seen first.
	if c.work[hash].Cmp(c.work[c.head]) > 0 && c.reorgAllowed(hash) {
		c.setHead(hash)
	}
	return nil
}

func (c *Chain) checkBody(b *core.Block, pst *state.State) (*state.State, error) {
	if len(b.Txs) > c.g.MaxTxs() {
		return nil, errors.New("chain: too many transactions")
	}
	if core.ComputeTxRoot(b.Txs) != b.Header.TxRoot {
		return nil, errors.New("chain: tx root mismatch")
	}
	st, err := ApplyBlock(pst, b, c.g)
	if err != nil {
		return nil, fmt.Errorf("chain: %w", err)
	}
	if st.Root() != b.Header.StateRoot {
		return nil, errors.New("chain: state root mismatch")
	}
	return st, nil
}

// ValidateBody checks everything about b except its seal: parent, height,
// transactions and state root. BFT validators use it to judge a proposal
// before voting, since a proposal has no Commit yet.
func (c *Chain) ValidateBody(b *core.Block) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	parent := c.blocks[b.Header.Parent]
	if parent == nil || c.states[parent.Hash()] == nil {
		return ErrOrphan
	}
	if b.Header.ChainID != c.g.ChainID || b.Header.Height != parent.Header.Height+1 {
		return errors.New("chain: wrong chain id or height")
	}
	_, err := c.checkBody(b, c.states[parent.Hash()])
	return err
}

// ancestor walks from h back to the first block on the canonical chain.
func (c *Chain) ancestor(h core.Hash) *core.Block {
	b := c.blocks[h]
	for b != nil {
		n := b.Header.Height
		if n < uint64(len(c.canon)) && c.canon[n] == b.Hash() {
			return b
		}
		b = c.blocks[b.Header.Parent]
	}
	return nil
}

// reorgAllowed enforces finality: never unwind more than FinalityDepth
// canonical blocks, and never below the snapshot base.
func (c *Chain) reorgAllowed(newHead core.Hash) bool {
	anc := c.ancestor(newHead)
	if anc == nil || anc.Header.Height < c.base {
		return false
	}
	if f, ok := c.eng.(consensus.Finalizer); ok && f.InstantFinality() {
		// Every accepted block is final: only extensions of the head are
		// allowed. A conflicting committed block means more than 1/3 of
		// validators signed two blocks; it is stored but never adopted.
		return anc.Hash() == c.head
	}
	depth := uint64(len(c.canon)-1) - anc.Header.Height
	return c.g.FinalityDepth == 0 || depth <= c.g.FinalityDepth
}

func (c *Chain) setHead(h core.Hash) {
	var path []core.Hash
	b := c.blocks[h]
	for {
		n := b.Header.Height
		if n < uint64(len(c.canon)) && c.canon[n] == b.Hash() {
			break
		}
		path = append(path, b.Hash())
		b = c.blocks[b.Header.Parent]
	}
	c.canon = c.canon[:b.Header.Height+1]
	for i := len(path) - 1; i >= 0; i-- {
		c.canon = append(c.canon, path[i])
	}
	c.head = h
}

// diff lists blocks that left and joined the canonical chain.
func (c *Chain) diff(oldH, newH core.Hash) *Event {
	ob, nb := c.blocks[oldH], c.blocks[newH]
	var removed, added []*core.Block
	for ob.Header.Height > nb.Header.Height {
		removed = append(removed, ob)
		ob = c.blocks[ob.Header.Parent]
	}
	for nb.Header.Height > ob.Header.Height {
		added = append(added, nb)
		nb = c.blocks[nb.Header.Parent]
	}
	for ob.Hash() != nb.Hash() {
		removed = append(removed, ob)
		added = append(added, nb)
		ob, nb = c.blocks[ob.Header.Parent], c.blocks[nb.Header.Parent]
	}
	reverse(removed)
	reverse(added)
	return &Event{Head: c.blocks[newH], Removed: removed, Added: added}
}

func reverse(bs []*core.Block) {
	for i, j := 0, len(bs)-1; i < j; i, j = i+1, j-1 {
		bs[i], bs[j] = bs[j], bs[i]
	}
}

// FindTx looks up a canonical transaction and returns its block and index.
func (c *Chain) FindTx(h core.Hash) (*core.Block, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for n := len(c.canon) - 1; n >= int(c.base); n-- {
		b := c.blocks[c.canon[n]]
		for i, tx := range b.Txs {
			if tx.Hash() == h {
				return b, i
			}
		}
	}
	return nil, -1
}
