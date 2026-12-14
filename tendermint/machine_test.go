package tendermint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"minichain/chain"
	"minichain/consensus"
	"minichain/core"
	"minichain/genesis"
)

// An in-memory network. Messages are JSON round-tripped so nodes never
// share pointers, and a filter can drop or rewrite them in flight.
type bus struct {
	mu     sync.Mutex
	nodes  []*tnode
	filter func(from, to int, m *consensus.Message) *consensus.Message
}

func (b *bus) send(from int, msg *consensus.Message) {
	data, _ := json.Marshal(msg)
	for _, n := range b.nodes {
		if n.i == from || !n.up.Load() {
			continue
		}
		var cp consensus.Message
		json.Unmarshal(data, &cp)
		out := &cp
		if b.filter != nil {
			if out = b.filter(from, n.i, out); out == nil {
				continue
			}
		}
		n.m.Deliver(out)
	}
}

// gossipBlock spreads a committed block, like the blocks topic does.
func (b *bus) gossipBlock(from int, blk *core.Block) {
	data, _ := json.Marshal(blk)
	for _, n := range b.nodes {
		if n.i == from || !n.up.Load() {
			continue
		}
		var cp core.Block
		json.Unmarshal(data, &cp)
		if _, err := n.c.AddBlock(&cp); err == nil {
			n.m.HeadChanged()
		}
	}
}

type tnode struct {
	i      int
	c      *chain.Chain
	eng    *consensus.BFT
	m      *Machine
	bus    *bus
	up     atomic.Bool
	cancel context.CancelFunc
}

func (n *tnode) Head() *core.Block { return n.c.Head() }

func (n *tnode) BuildProposal(parent *core.Block) (*core.Block, error) {
	b := &core.Block{Header: core.Header{
		ChainID: parent.Header.ChainID, Height: parent.Header.Height + 1,
		Parent: parent.Hash(), Time: time.Now().UnixMilli(),
	}}
	n.eng.Prepare(&parent.Header, &b.Header)
	b.Header.TxRoot = core.ComputeTxRoot(nil)
	st, err := chain.ApplyBlock(n.c.StateAt(parent.Hash()), b, n.eng.Genesis())
	if err != nil {
		return nil, err
	}
	b.Header.StateRoot = st.Root()
	return b, nil
}

func (n *tnode) ValidateProposal(b *core.Block) error {
	head := n.c.Head()
	if b.Header.Parent != head.Hash() {
		return errors.New("not built on our head")
	}
	if err := n.eng.VerifyProposalHeader(&head.Header, &b.Header); err != nil {
		return err
	}
	return n.c.ValidateBody(b)
}

func (n *tnode) Commit(b *core.Block) error {
	if _, err := n.c.AddBlock(b); err != nil && !errors.Is(err, chain.ErrKnown) {
		return err
	}
	n.bus.gossipBlock(n.i, b)
	return nil
}

func (n *tnode) Broadcast(m *consensus.Message) { n.bus.send(n.i, m) }

func (n *tnode) start() {
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	n.up.Store(true)
	go n.m.Run(ctx)
}

func setup(t *testing.T, count int) (*bus, []*tnode, []ed25519.PrivateKey) {
	g := &genesis.Genesis{
		ChainID: "bft-test", Consensus: "bft", Reward: 1, TimeoutMs: 150, CommitWaitMs: 20,
		Time: time.Now().Add(-time.Minute).UnixMilli(),
	}
	var keys []ed25519.PrivateKey
	for i := 0; i < count; i++ {
		_, k, _ := ed25519.GenerateKey(nil)
		keys = append(keys, k)
		g.Validators = append(g.Validators, genesis.Validator{PubKey: core.HexBytes(k.Public().(ed25519.PublicKey)), Stake: 10})
	}
	b := &bus{}
	var nodes []*tnode
	for i, k := range keys {
		eng := consensus.NewBFT(g, k)
		n := &tnode{i: i, eng: eng, c: chain.New(g, eng), bus: b}
		lg := log.New(os.Stderr, fmt.Sprintf("[v%d] ", i), log.Lmicroseconds)
		if !testing.Verbose() {
			lg.SetOutput(nopWriter{})
		}
		n.m = New(eng, n, lg)
		nodes = append(nodes, n)
		t.Cleanup(func() {
			if n.cancel != nil {
				n.cancel()
			}
		})
	}
	b.nodes = nodes
	return b, nodes, keys
}

type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }

func waitHeight(t *testing.T, h uint64, d time.Duration, ns ...*tnode) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		ok := true
		for _, n := range ns {
			if n.c.Height() < h {
				ok = false
			}
		}
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, n := range ns {
		t.Logf("v%d: height %d status %+v", n.i, n.c.Height(), n.m.Status())
	}
	t.Fatalf("timed out waiting for height %d", h)
}

func sameChains(t *testing.T, upTo uint64, ns ...*tnode) {
	t.Helper()
	for h := uint64(1); h <= upTo; h++ {
		want := ns[0].c.HeaderByHeight(h)
		for _, n := range ns[1:] {
			got := n.c.HeaderByHeight(h)
			if got.Hash() != want.Hash() {
				t.Fatalf("SAFETY VIOLATION at height %d: v%d has %s, v%d has %s",
					h, ns[0].i, want.Hash().Short(), n.i, got.Hash().Short())
			}
		}
		if err := ns[0].eng.VerifyCommit(want.Commit, want); err != nil {
			t.Fatalf("height %d: %v", h, err)
		}
	}
}

func TestAllHonestCommit(t *testing.T) {
	_, nodes, _ := setup(t, 4)
	for _, n := range nodes {
		n.start()
	}
	waitHeight(t, 8, 10*time.Second, nodes...)
	sameChains(t, 8, nodes...)
}

// One of four validators is offline (f = 1). Heights where it is the round-0
// proposer need a round change; the chain must keep going.
func TestLivenessWithOneValidatorDown(t *testing.T) {
	_, nodes, _ := setup(t, 4)
	for _, n := range nodes[:3] {
		n.start()
	}
	waitHeight(t, 8, 20*time.Second, nodes[:3]...)
	sameChains(t, 8, nodes[:3]...)
	roundChanges := 0
	for h := uint64(1); h <= 8; h++ {
		if nodes[0].c.HeaderByHeight(h).Commit.Round > 0 {
			roundChanges++
		}
	}
	t.Logf("%d of 8 heights needed a round change", roundChanges)
}

// With two of four offline nobody can reach 2/3, so nothing is committed
// (safety over liveness). When they return, the chain continues.
func TestHaltsWithoutQuorumThenRecovers(t *testing.T) {
	_, nodes, _ := setup(t, 4)
	nodes[0].start()
	nodes[1].start()
	time.Sleep(1500 * time.Millisecond)
	if nodes[0].c.Height() != 0 || nodes[1].c.Height() != 0 {
		t.Fatal("committed a block without a 2/3 quorum")
	}
	nodes[2].start()
	nodes[3].start()
	waitHeight(t, 3, 20*time.Second, nodes...)
	sameChains(t, 3, nodes...)
}

// Validator 3 is Byzantine: as proposer it sends block A to v0 and v1 but a
// different block B to v2, and it votes for whichever block each recipient
// saw (equivocation). Honest validators must never commit different blocks.
func TestByzantineEquivocatingProposer(t *testing.T) {
	b, nodes, keys := setup(t, 4)
	byz := consensus.NewBFT(nodes[3].eng.Genesis(), keys[3])
	var mu sync.Mutex
	twin := map[core.Hash]*core.Block{} // A's hash -> B
	equivocated := 0
	b.filter = func(from, to int, m *consensus.Message) *consensus.Message {
		if from != 3 || to != 2 {
			return m
		}
		mu.Lock()
		defer mu.Unlock()
		if p := m.Proposal; p != nil {
			alt := *p.Block
			alt.Header.Time++ // same contents, different hash
			twin[p.Block.Hash()] = &alt
			q := &consensus.Proposal{Height: p.Height, Round: p.Round, POLRound: p.POLRound, Block: &alt}
			byz.SignProposal(q)
			equivocated++
			return &consensus.Message{Proposal: q}
		}
		if v := m.Vote; v != nil && !v.BlockHash.IsZero() {
			if alt := twin[v.BlockHash]; alt != nil {
				w := &consensus.Vote{Type: v.Type, Height: v.Height, Round: v.Round, BlockHash: alt.Hash()}
				byz.SignVote(w)
				return &consensus.Message{Vote: w}
			}
		}
		return m
	}
	for _, n := range nodes {
		n.start()
	}
	waitHeight(t, 12, 30*time.Second, nodes[:3]...)
	sameChains(t, 12, nodes[:3]...)
	mu.Lock()
	defer mu.Unlock()
	if equivocated == 0 {
		t.Fatal("test never exercised an equivocating proposal")
	}
	byzPub := keys[3].Public().(ed25519.PublicKey)
	for h := uint64(1); h <= 12; h++ {
		hd := nodes[0].c.HeaderByHeight(h)
		if bytes.Equal(hd.Proposer, byzPub) {
			t.Logf("height %d: block from the Byzantine proposer committed in round %d", h, hd.Commit.Round)
		}
	}
	t.Logf("Byzantine proposer sent %d conflicting proposals; honest chains identical", equivocated)
}
