// Package mempool holds valid, not-yet-included transactions and chooses
// which ones go into the next block.
package mempool

import (
	"container/heap"
	"errors"
	"sort"
	"sync"

	"minichain/core"
	"minichain/state"
)

var (
	ErrKnown       = errors.New("mempool: already known")
	ErrNonceLow    = errors.New("mempool: nonce too low")
	ErrNonceGap    = errors.New("mempool: nonce too far ahead")
	ErrFunds       = errors.New("mempool: insufficient balance")
	ErrUnderpriced = errors.New("mempool: replacement fee must be higher")
	ErrFull        = errors.New("mempool: full")
)

// MaxNonceGap limits how far ahead of the account nonce a tx may be queued.
const MaxNonceGap = 64

type Pool struct {
	mu       sync.Mutex
	chainID  string
	max      int
	byHash   map[core.Hash]*core.Tx
	bySender map[core.Address]map[uint64]*core.Tx
}

func New(chainID string, max int) *Pool {
	return &Pool{chainID: chainID, max: max, byHash: map[core.Hash]*core.Tx{}, bySender: map[core.Address]map[uint64]*core.Tx{}}
}

// Add validates tx against st (the head state) and stores it. A tx with the
// same sender and nonce as a pooled one replaces it only if it pays more
// (replace-by-fee).
func (p *Pool) Add(tx *core.Tx, st *state.State) error {
	if tx.ChainID != p.chainID {
		return errors.New("mempool: wrong chain id")
	}
	if err := tx.VerifySig(); err != nil {
		return err
	}
	h := tx.Hash()
	from := tx.Sender()
	acc := st.Get(from)
	cost, _ := tx.Cost()

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.byHash[h]; ok {
		return ErrKnown
	}
	if tx.Nonce < acc.Nonce {
		return ErrNonceLow
	}
	if tx.Nonce > acc.Nonce+MaxNonceGap {
		return ErrNonceGap
	}
	if cost > acc.Balance {
		return ErrFunds
	}
	if old := p.bySender[from][tx.Nonce]; old != nil {
		if tx.Fee <= old.Fee {
			return ErrUnderpriced
		}
		p.remove(old)
	}
	if len(p.byHash) >= p.max {
		low := p.lowestFee()
		if low == nil || low.Fee >= tx.Fee {
			return ErrFull
		}
		p.remove(low)
	}
	p.byHash[h] = tx
	m := p.bySender[from]
	if m == nil {
		m = map[uint64]*core.Tx{}
		p.bySender[from] = m
	}
	m[tx.Nonce] = tx
	return nil
}

func (p *Pool) lowestFee() *core.Tx {
	var low *core.Tx
	for _, tx := range p.byHash {
		if low == nil || tx.Fee < low.Fee {
			low = tx
		}
	}
	return low
}

func (p *Pool) remove(tx *core.Tx) {
	delete(p.byHash, tx.Hash())
	from := tx.Sender()
	if m := p.bySender[from]; m != nil {
		delete(m, tx.Nonce)
		if len(m) == 0 {
			delete(p.bySender, from)
		}
	}
}

// Pending picks up to limit transactions for a block on top of st: each
// sender's txs in nonce order with no gaps, and across senders the highest
// fee first. Every pick is executed on a scratch state, so the result is
// always a valid block body.
func (p *Pool) Pending(st *state.State, limit int) []*core.Tx {
	p.mu.Lock()
	defer p.mu.Unlock()
	scratch := st.Copy()
	h := &feeHeap{}
	for from, m := range p.bySender {
		if tx := m[scratch.Get(from).Nonce]; tx != nil {
			heap.Push(h, tx)
		}
	}
	var out []*core.Tx
	for h.Len() > 0 && len(out) < limit {
		tx := heap.Pop(h).(*core.Tx)
		if _, err := scratch.ApplyTx(tx); err != nil {
			continue // can't afford it now; its later nonces are blocked too
		}
		out = append(out, tx)
		if next := p.bySender[tx.Sender()][tx.Nonce+1]; next != nil {
			heap.Push(h, next)
		}
	}
	return out
}

// Reset drops txs that st makes stale (nonce already used).
func (p *Pool) Reset(st *state.State) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for from, m := range p.bySender {
		n := st.Get(from).Nonce
		for nonce, tx := range m {
			if nonce < n {
				p.remove(tx)
			}
		}
	}
}

// Reinject puts back txs from blocks a reorg removed. Ones the new branch
// already included fail the nonce check and are dropped.
func (p *Pool) Reinject(txs []*core.Tx, st *state.State) {
	for _, tx := range txs {
		p.Add(tx, st)
	}
}

// PendingNonce is the next nonce sender should use, counting pooled txs.
func (p *Pool) PendingNonce(from core.Address, st *state.State) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := st.Get(from).Nonce
	for p.bySender[from][n] != nil {
		n++
	}
	return n
}

// Has reports whether the pool holds tx h.
func (p *Pool) Has(h core.Hash) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.byHash[h]
	return ok
}

func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byHash)
}

// All lists pooled txs, highest fee first.
func (p *Pool) All() []*core.Tx {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*core.Tx, 0, len(p.byHash))
	for _, tx := range p.byHash {
		out = append(out, tx)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fee > out[j].Fee })
	return out
}

type feeHeap []*core.Tx

func (h feeHeap) Len() int            { return len(h) }
func (h feeHeap) Less(i, j int) bool  { return h[i].Fee > h[j].Fee }
func (h feeHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *feeHeap) Push(x interface{}) { *h = append(*h, x.(*core.Tx)) }
func (h *feeHeap) Pop() interface{} {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}
