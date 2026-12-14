package node

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log"
	"os"
	"testing"
	"time"

	"minichain/core"
	"minichain/genesis"
)

func key() ed25519.PrivateKey {
	_, k, _ := ed25519.GenerateKey(nil)
	return k
}

func addr(k ed25519.PrivateKey) core.Address {
	return core.AddressFromPub(k.Public().(ed25519.PublicKey))
}

func start(t *testing.T, name string, cfg Config) *Node {
	t.Helper()
	cfg.Listen = []string{"/ip4/127.0.0.1/tcp/0"}
	if testing.Verbose() {
		cfg.Log = log.New(os.Stderr, fmt.Sprintf("[%s] ", name), log.Ltime|log.Lmicroseconds)
	}
	n, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// agreeAt reports whether all nodes have the same canonical block at height h.
func agreeAt(h uint64, ns ...*Node) bool {
	var want core.Hash
	for i, n := range ns {
		hd := n.Chain().HeaderByHeight(h)
		if hd == nil {
			return false
		}
		if i == 0 {
			want = hd.Hash()
		} else if hd.Hash() != want {
			return false
		}
	}
	return true
}

func TestPoWNetworkWithCompetingMiners(t *testing.T) {
	alice := key()
	g := &genesis.Genesis{
		ChainID: "pow-test", Consensus: "pow", Difficulty: 10, Reward: 50,
		Time: time.Now().Add(-time.Minute).UnixMilli(),
		Alloc: map[core.Address]uint64{addr(alice): 1_000},
	}
	minerA, minerB := key(), key()
	a := start(t, "A", Config{Genesis: g, Key: minerA, Produce: true, MinBlockGap: 150 * time.Millisecond})
	b := start(t, "B", Config{Genesis: g, Key: minerB, Produce: true, MinBlockGap: 150 * time.Millisecond, Bootstrap: a.Addrs()})
	c := start(t, "C", Config{Genesis: g, Bootstrap: a.Addrs()}) // follower only

	waitFor(t, 10*time.Second, "first blocks", func() bool { return c.Chain().Height() >= 2 })

	bob := core.Address{0xb0}
	tx := &core.Tx{ChainID: g.ChainID, To: bob, Amount: 250, Fee: 3, Nonce: 0}
	tx.Sign(alice)
	if err := c.SubmitTx(tx); err != nil { // submitted at a non-mining node: must travel by gossip
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "tx buried 3 deep on every node", func() bool {
		for _, n := range []*Node{a, b, c} {
			blk, _ := n.Chain().FindTx(tx.Hash())
			if blk == nil || n.Chain().Height() < blk.Header.Height+3 {
				return false
			}
		}
		blk, _ := c.Chain().FindTx(tx.Hash())
		return agreeAt(blk.Header.Height, a, b, c)
	})
	for _, n := range []*Node{a, b, c} {
		blk, _ := n.Chain().FindTx(tx.Hash())
		if bal := n.Chain().StateAt(blk.Hash()).Get(bob).Balance; bal != 250 {
			t.Fatalf("bob balance %d", bal)
		}
		if n.Pool().Len() != 0 {
			t.Fatal("included tx still in a mempool")
		}
	}
	// Both miners should have won some blocks.
	won := map[core.Address]int{}
	for h := uint64(1); h <= c.Chain().Height(); h++ {
		won[c.Chain().HeaderByHeight(h).Coinbase]++
	}
	t.Logf("height %d, blocks won: A=%d B=%d", c.Chain().Height(), won[addr(minerA)], won[addr(minerB)])

	// Fast sync: a new node joins from a snapshot instead of replaying blocks.
	// The snapshot is taken 6 blocks below the tip, so let the chain grow first.
	waitFor(t, 20*time.Second, "height 10", func() bool { return a.Chain().Height() >= 10 })
	d := start(t, "D", Config{Genesis: g, FastSync: true, Bootstrap: a.Addrs()})
	if d.Chain().Base() == 0 {
		t.Fatal("fast sync did not use a snapshot")
	}
	base := d.Chain().Base()
	waitFor(t, 10*time.Second, "fast-synced node follows new blocks", func() bool {
		return d.Chain().Height() >= base+3 && agreeAt(base+1, a, d)
	})
}

func TestPoSNetwork(t *testing.T) {
	keys := []ed25519.PrivateKey{key(), key(), key()}
	g := &genesis.Genesis{
		ChainID: "pos-test", Consensus: "pos", SlotMs: 250, Reward: 10,
		Time: time.Now().UnixMilli(), FinalityDepth: 4,
		Alloc: map[core.Address]uint64{},
	}
	for i, k := range keys {
		g.Validators = append(g.Validators, genesis.Validator{PubKey: core.HexBytes(k.Public().(ed25519.PublicKey)), Stake: uint64(10 * (i + 1))})
	}
	v0 := start(t, "V0", Config{Genesis: g, Key: keys[0], Produce: true})
	v1 := start(t, "V1", Config{Genesis: g, Key: keys[1], Produce: true, Bootstrap: v0.Addrs()})
	v2 := start(t, "V2", Config{Genesis: g, Key: keys[2], Produce: true, Bootstrap: v0.Addrs()})

	waitFor(t, 20*time.Second, "validators agree on 8 blocks", func() bool {
		return agreeAt(8, v0, v1, v2)
	})
	proposers := map[string]int{}
	for h := uint64(1); h <= 8; h++ {
		proposers[string(v0.Chain().HeaderByHeight(h).Proposer)]++
	}
	if len(proposers) < 2 {
		t.Fatalf("only %d distinct proposers in 8 blocks", len(proposers))
	}
	t.Logf("8 blocks from %d different proposers", len(proposers))
}

func TestBFTNetwork(t *testing.T) {
	alice := key()
	keys := []ed25519.PrivateKey{key(), key(), key(), key()}
	g := &genesis.Genesis{
		ChainID: "bft-net", Consensus: "bft", Reward: 5, TimeoutMs: 400, CommitWaitMs: 100,
		Time:  time.Now().Add(-time.Minute).UnixMilli(),
		Alloc: map[core.Address]uint64{addr(alice): 1000},
	}
	for _, k := range keys {
		g.Validators = append(g.Validators, genesis.Validator{PubKey: core.HexBytes(k.Public().(ed25519.PublicKey)), Stake: 25})
	}
	var vs []*Node
	vs = append(vs, start(t, "V0", Config{Genesis: g, Key: keys[0], Produce: true}))
	for i := 1; i < 4; i++ {
		vs = append(vs, start(t, fmt.Sprintf("V%d", i), Config{Genesis: g, Key: keys[i], Produce: true, Bootstrap: vs[0].Addrs()}))
	}
	follower := start(t, "F", Config{Genesis: g, Bootstrap: vs[0].Addrs()})

	waitFor(t, 20*time.Second, "4 committed blocks", func() bool { return agreeAt(4, append(vs, follower)...) })

	bob := core.Address{0xb0}
	tx := &core.Tx{ChainID: g.ChainID, To: bob, Amount: 100, Fee: 1, Nonce: 0}
	tx.Sign(alice)
	if err := follower.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "tx committed everywhere", func() bool {
		for _, n := range append(vs, follower) {
			if b, _ := n.Chain().FindTx(tx.Hash()); b == nil {
				return false
			}
		}
		return true
	})
	if follower.Chain().HeadState().Get(bob).Balance != 100 {
		t.Fatal("payment not applied")
	}

	// One validator (25% of power) goes away; the other 75% keep committing.
	vs[3].Close()
	h := vs[0].Chain().Height()
	waitFor(t, 30*time.Second, "progress with 3 of 4 validators", func() bool {
		return agreeAt(h+4, vs[0], vs[1], vs[2], follower)
	})

	// Every header carries a commit, so a fast-syncing node can check finality
	// signatures for the whole chain without executing a single block.
	late := start(t, "L", Config{Genesis: g, FastSync: true, Bootstrap: vs[0].Addrs()})
	if late.Chain().Base() == 0 {
		t.Fatal("fast sync did not use a snapshot")
	}
	base := late.Chain().Base()
	waitFor(t, 20*time.Second, "late node follows", func() bool { return agreeAt(base+2, vs[0], late) })
}
