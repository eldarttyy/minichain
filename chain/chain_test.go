package chain

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"minichain/consensus"
	"minichain/core"
	"minichain/genesis"
)

type env struct {
	t      *testing.T
	g      *genesis.Genesis
	eng    consensus.Engine
	alice  ed25519.PrivateKey
	miners []ed25519.PrivateKey
}

func newEnv(t *testing.T, finality uint64) *env {
	_, alice, _ := ed25519.GenerateKey(nil)
	g := &genesis.Genesis{
		ChainID: "test", Consensus: "pow", Difficulty: 4, Reward: 50,
		Time: time.Now().Add(-time.Hour).UnixMilli(), FinalityDepth: finality,
		Alloc: map[core.Address]uint64{core.AddressFromPub(alice.Public().(ed25519.PublicKey)): 1000},
	}
	e := &env{t: t, g: g, eng: consensus.NewPoW(4, nil), alice: alice}
	for i := 0; i < 2; i++ {
		_, k, _ := ed25519.GenerateKey(nil)
		e.miners = append(e.miners, k)
	}
	return e
}

// mine builds a valid block on parent using miner m.
func (e *env) mine(c *Chain, parent *core.Block, m int, txs ...*core.Tx) *core.Block {
	e.t.Helper()
	eng := consensus.NewPoW(4, e.miners[m])
	b := &core.Block{Header: core.Header{
		ChainID: e.g.ChainID, Height: parent.Header.Height + 1, Parent: parent.Hash(),
		Time: parent.Header.Time + 1000,
	}, Txs: txs}
	eng.Prepare(&parent.Header, &b.Header)
	b.Header.TxRoot = core.ComputeTxRoot(txs)
	st, err := ApplyBlock(c.StateAt(parent.Hash()), b, e.g)
	if err != nil {
		e.t.Fatalf("building block: %v", err)
	}
	b.Header.StateRoot = st.Root()
	if err := eng.Seal(context.Background(), b); err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) pay(nonce, amount uint64) *core.Tx {
	tx := &core.Tx{ChainID: e.g.ChainID, To: core.Address{9}, Amount: amount, Fee: 1, Nonce: nonce}
	tx.Sign(e.alice)
	return tx
}

func mustAdd(t *testing.T, c *Chain, b *core.Block) *Event {
	t.Helper()
	ev, err := c.AddBlock(b)
	if err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	return ev
}

func TestExtendAndReorg(t *testing.T) {
	e := newEnv(t, 0)
	c := New(e.g, e.eng)
	gen := c.Head()

	tx := e.pay(0, 100)
	a1 := e.mine(c, gen, 0, tx)
	mustAdd(t, c, a1)
	a2 := e.mine(c, a1, 0)
	mustAdd(t, c, a2)
	if c.Height() != 2 || c.HeadState().Get(core.Address{9}).Balance != 100 {
		t.Fatal("chain A not applied")
	}

	// A competing branch of equal length does not move the head (first seen wins).
	b1 := e.mine(c, gen, 1)
	if ev := mustAdd(t, c, b1); ev != nil {
		t.Fatal("shorter fork moved head")
	}
	b2 := e.mine(c, b1, 1)
	if ev := mustAdd(t, c, b2); ev != nil {
		t.Fatal("equal-work fork moved head")
	}
	// One more block makes B heavier: reorg.
	b3 := e.mine(c, b2, 1)
	ev := mustAdd(t, c, b3)
	if ev == nil || !ev.Reorg() {
		t.Fatal("expected a reorg")
	}
	if len(ev.Removed) != 2 || ev.Removed[0].Hash() != a1.Hash() || len(ev.Added) != 3 {
		t.Fatalf("bad reorg event: removed %d added %d", len(ev.Removed), len(ev.Added))
	}
	if c.Head().Hash() != b3.Hash() || c.BlockByHeight(1).Hash() != b1.Hash() {
		t.Fatal("canonical chain not switched")
	}
	// Alice's payment was only on branch A, so it is undone.
	if c.HeadState().Get(core.Address{9}).Balance != 0 {
		t.Fatal("state not rolled back by reorg")
	}
}

func TestRejectsInvalidBlocks(t *testing.T) {
	e := newEnv(t, 0)
	c := New(e.g, e.eng)
	gen := c.Head()

	bad := e.mine(c, gen, 0)
	bad.Header.StateRoot = core.Hash{1}
	consensus.NewPoW(4, e.miners[0]).Seal(context.Background(), bad)
	if _, err := c.AddBlock(bad); err == nil {
		t.Fatal("wrong state root accepted")
	}

	// A double spend: two txs with the same nonce in one block.
	double := &core.Block{Header: core.Header{ChainID: "test", Height: 1, Parent: gen.Hash(), Time: gen.Header.Time + 1}}
	double.Txs = []*core.Tx{e.pay(0, 600), e.pay(0, 600)}
	double.Header.TxRoot = core.ComputeTxRoot(double.Txs)
	consensus.NewPoW(4, e.miners[0]).Prepare(&gen.Header, &double.Header)
	consensus.NewPoW(4, e.miners[0]).Seal(context.Background(), double)
	if _, err := c.AddBlock(double); err == nil {
		t.Fatal("double spend accepted")
	}

	good := e.mine(c, gen, 0)
	good.Txs = []*core.Tx{e.pay(0, 1)} // body swapped after sealing
	if _, err := c.AddBlock(good); err == nil {
		t.Fatal("tx root mismatch accepted")
	}
}

func TestOrphansConnect(t *testing.T) {
	e := newEnv(t, 0)
	src := New(e.g, e.eng)
	var bs []*core.Block
	p := src.Head()
	for i := 0; i < 4; i++ {
		b := e.mine(src, p, 0)
		mustAdd(t, src, b)
		bs = append(bs, b)
		p = b
	}
	c := New(e.g, e.eng)
	for i := 3; i >= 1; i-- {
		if _, err := c.AddBlock(bs[i]); !errors.Is(err, ErrOrphan) {
			t.Fatalf("block %d: want ErrOrphan, got %v", i, err)
		}
	}
	ev := mustAdd(t, c, bs[0])
	if ev == nil || c.Height() != 4 || len(ev.Added) != 4 {
		t.Fatalf("orphans not connected: height %d", c.Height())
	}
}

func TestFinalityBlocksDeepReorg(t *testing.T) {
	e := newEnv(t, 2)
	c := New(e.g, e.eng)
	gen := c.Head()
	p := gen
	for i := 0; i < 3; i++ {
		b := e.mine(c, p, 0)
		mustAdd(t, c, b)
		p = b
	}
	// A longer private fork from genesis would unwind 3 blocks > depth 2.
	q := gen
	for i := 0; i < 5; i++ {
		b := e.mine(c, q, 1)
		mustAdd(t, c, b)
		q = b
	}
	if c.Head().Hash() != p.Hash() {
		t.Fatal("reorg past finality depth was accepted")
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	e := newEnv(t, 0)
	c := New(e.g, e.eng)
	p := c.Head()
	for i := uint64(0); i < 5; i++ {
		b := e.mine(c, p, 0, e.pay(i, 10))
		mustAdd(t, c, b)
		p = b
	}
	snap, err := c.Snapshot(4)
	if err != nil {
		t.Fatal(err)
	}
	fc, err := NewFromSnapshot(e.g, e.eng, snap)
	if err != nil {
		t.Fatal(err)
	}
	if fc.Height() != 4 || fc.HeadState().Root() != c.StateAt(c.BlockByHeight(4).Hash()).Root() {
		t.Fatal("snapshot state differs")
	}
	// The fast-synced node keeps following the chain from the pivot.
	mustAdd(t, fc, c.BlockByHeight(5))
	if fc.Head().Hash() != c.Head().Hash() {
		t.Fatal("did not catch up after snapshot")
	}

	snap.Accounts[0].Balance += 1
	if _, err := NewFromSnapshot(e.g, e.eng, snap); err == nil {
		t.Fatal("tampered snapshot state accepted")
	}
	snap.Accounts[0].Balance -= 1
	snap.Headers[2].Time++
	if _, err := NewFromSnapshot(e.g, e.eng, snap); err == nil {
		t.Fatal("tampered header chain accepted")
	}
}
