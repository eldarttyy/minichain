package consensus

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"minichain/core"
	"minichain/genesis"
)

func TestPoWSealAndVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	e := NewPoW(10, priv)
	parent := &core.Header{Time: 1}
	b := &core.Block{Header: core.Header{ChainID: "t", Height: 1, Time: time.Now().UnixMilli()}}
	e.Prepare(parent, &b.Header)
	if err := e.Seal(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if err := e.VerifyHeader(parent, &b.Header); err != nil {
		t.Fatal(err)
	}
	b.Header.Nonce++
	if LeadingZeroBits(b.Hash()) < 10 && e.VerifySeal(&b.Header) == nil {
		t.Fatal("bad nonce accepted")
	}
}

func posSetup(t *testing.T, stakes ...uint64) (*genesis.Genesis, []ed25519.PrivateKey) {
	g := &genesis.Genesis{ChainID: "t", Consensus: "pos", Time: 1_000_000, SlotMs: 100}
	var keys []ed25519.PrivateKey
	for _, s := range stakes {
		_, priv, _ := ed25519.GenerateKey(nil)
		keys = append(keys, priv)
		g.Validators = append(g.Validators, genesis.Validator{PubKey: core.HexBytes(priv.Public().(ed25519.PublicKey)), Stake: s})
	}
	return g, keys
}

func TestPoSLeaderDistributionFollowsStake(t *testing.T) {
	g, _ := posSetup(t, 10, 30, 60)
	e := NewPoS(g, nil)
	counts := map[string]int{}
	const n = 30000
	for s := uint64(0); s < n; s++ {
		counts[string(e.Proposer(core.Hash{}, s).PubKey)]++
	}
	for _, v := range g.Validators {
		got := float64(counts[string(v.PubKey)]) / n
		want := float64(v.Stake) / 100
		if got < want-0.02 || got > want+0.02 {
			t.Errorf("stake %d: leader share %.3f, want ~%.2f", v.Stake, got, want)
		}
	}
}

func TestPoSRejectsWrongProposer(t *testing.T) {
	g, keys := posSetup(t, 1, 1, 1)
	gen := g.Block()
	for i, k := range keys {
		e := NewPoS(g, k)
		at, ok := e.Schedule(&gen.Header, time.UnixMilli(g.Time))
		if !ok {
			t.Fatalf("validator %d never scheduled", i)
		}
		b := &core.Block{Header: core.Header{ChainID: "t", Height: 1, Parent: gen.Hash(), Time: at.UnixMilli()}}
		e.Prepare(&gen.Header, &b.Header)
		e.Seal(context.Background(), b)
		if err := e.VerifyHeader(&gen.Header, &b.Header); err != nil {
			t.Fatalf("leader's own block rejected: %v", err)
		}
		// Re-sign the same slot with another validator's key: must fail.
		other := NewPoS(g, keys[(i+1)%len(keys)])
		forged := &core.Block{Header: b.Header}
		other.Prepare(&gen.Header, &forged.Header)
		other.Seal(context.Background(), forged)
		if other.VerifyHeader(&gen.Header, &forged.Header) == nil {
			t.Fatal("block from a non-leader accepted")
		}
	}
}

func TestBFTCommitNeedsTwoThirds(t *testing.T) {
	g := &genesis.Genesis{ChainID: "t", Consensus: "bft", Time: 1}
	var keys []ed25519.PrivateKey
	for i := 0; i < 4; i++ {
		_, k, _ := ed25519.GenerateKey(nil)
		keys = append(keys, k)
		g.Validators = append(g.Validators, genesis.Validator{PubKey: core.HexBytes(k.Public().(ed25519.PublicKey)), Stake: 1})
	}
	e := NewBFT(g, keys[0])
	h := &core.Header{ChainID: "t", Height: 1, Time: 2}
	e.Prepare(&core.Header{}, h)
	hash := h.Hash()
	sig := func(i int, block core.Hash) core.CommitSig {
		pub := keys[i].Public().(ed25519.PublicKey)
		return core.CommitSig{Validator: core.HexBytes(pub), Sig: ed25519.Sign(keys[i], core.VoteSignBytes("t", core.VotePrecommit, 1, 0, block))}
	}
	h.Commit = &core.Commit{Height: 1, BlockHash: hash, Sigs: []core.CommitSig{sig(0, hash), sig(1, hash), sig(2, hash)}}
	if err := e.VerifySeal(h); err != nil {
		t.Fatalf("3 of 4 should commit: %v", err)
	}
	h.Commit.Sigs = []core.CommitSig{sig(0, hash), sig(1, hash), sig(1, hash)}
	if e.VerifySeal(h) == nil {
		t.Fatal("a repeated signature must count once")
	}
	h.Commit.Sigs = []core.CommitSig{sig(0, hash), sig(1, hash), sig(2, core.Hash{9})}
	if e.VerifySeal(h) == nil {
		t.Fatal("a precommit for another block must not count")
	}
}
