// Package node wires everything together: it imports blocks from gossip and
// sync, keeps the mempool consistent with the head (including after reorgs),
// produces blocks when the consensus engine says it may, and serves an HTTP
// API.
package node

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"minichain/chain"
	"minichain/consensus"
	"minichain/core"
	"minichain/genesis"
	"minichain/mempool"
	"minichain/p2p"
	"minichain/tendermint"
)

type Config struct {
	Genesis   *genesis.Genesis
	Key       ed25519.PrivateKey // needed to mine or validate; also the libp2p identity
	Listen    []string           // libp2p multiaddrs
	Bootstrap []string           // peers to dial at start
	MDNS      bool               // discover peers on the LAN
	HTTPAddr  string             // "" disables the API
	Produce   bool               // mine (PoW) or propose (PoS)
	FastSync  bool               // start from a peer's snapshot instead of genesis
	// MinBlockGap throttles PoW so that low-difficulty demo chains don't
	// produce hundreds of blocks per second. It is local policy, not consensus.
	MinBlockGap time.Duration
	Log         *log.Logger
}

type Node struct {
	cfg  Config
	g    *genesis.Genesis
	eng  consensus.Engine
	pool *mempool.Pool
	net  *p2p.Node
	log  *log.Logger
	bft  *consensus.BFT       // set for "bft" chains
	tm   *tendermint.Machine // set when this node is a BFT validator

	chMu sync.RWMutex
	ch   *chain.Chain

	localMu  sync.Mutex
	localTxs map[core.Hash]*core.Tx // submitted here; re-announced until included

	ready   atomic.Bool
	headCh  chan struct{}
	syncMu  sync.Mutex
	syncing map[peer.ID]bool

	httpSrv  *http.Server
	httpAddr string
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// Start creates and runs a node. With FastSync it first waits (up to 30s)
// for a peer to download a snapshot from.
func Start(ctx context.Context, cfg Config) (*Node, error) {
	g := cfg.Genesis
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if cfg.Log == nil {
		cfg.Log = log.New(io.Discard, "", 0)
	}
	if cfg.Produce && cfg.Key == nil {
		return nil, errors.New("node: producing blocks needs a key")
	}
	eng, err := consensus.New(g, cfg.Key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	n := &Node{
		cfg: cfg, g: g, eng: eng, log: cfg.Log,
		ch:      chain.New(g, eng),
		pool:    mempool.New(g.ChainID, 10000),
		headCh:  make(chan struct{}, 1),
		syncing:  map[peer.ID]bool{},
		localTxs: map[core.Hash]*core.Tx{},
		ctx:      ctx, cancel: cancel,
	}
	if b, ok := eng.(*consensus.BFT); ok {
		n.bft = b
		if cfg.Produce {
			if !b.IsValidator() {
				cancel()
				return nil, errors.New("node: -mine on a bft chain needs a key in the validator set")
			}
			n.tm = tendermint.New(b, bftBackend{n}, cfg.Log)
		}
	}
	n.net, err = p2p.New(ctx, p2p.Config{
		ChainID: g.ChainID, Listen: cfg.Listen, Bootstrap: cfg.Bootstrap, MDNS: cfg.MDNS, Key: cfg.Key,
	}, n)
	if err != nil {
		cancel()
		return nil, err
	}
	if cfg.FastSync {
		n.fastSync(30 * time.Second)
	}
	n.ready.Store(true)
	for _, p := range n.net.Peers() {
		go n.syncWith(p)
	}
	if cfg.HTTPAddr != "" {
		if err := n.serveHTTP(cfg.HTTPAddr); err != nil {
			n.Close()
			return nil, err
		}
	}
	n.wg.Add(1)
	go n.reannounce()
	switch {
	case n.tm != nil:
		n.wg.Add(1)
		go func() { defer n.wg.Done(); n.tm.Run(ctx) }()
	case cfg.Produce:
		n.wg.Add(1)
		go n.produce()
	}
	n.log.Printf("node %s up: %s, height %d, peers %d", n.net.ID().ShortString(), eng.Name(), n.Chain().Height(), len(n.net.Peers()))
	return n, nil
}

func (n *Node) Chain() *chain.Chain {
	n.chMu.RLock()
	defer n.chMu.RUnlock()
	return n.ch
}

func (n *Node) Pool() *mempool.Pool { return n.pool }
func (n *Node) Addrs() []string     { return n.net.Addrs() }
func (n *Node) PeerCount() int      { return len(n.net.Peers()) }
func (n *Node) HTTPAddr() string    { return n.httpAddr }

// SubmitTx adds a tx to the local pool and gossips it. It is re-announced
// every couple of seconds until it leaves the pool, because a single gossip
// publish is lost if no peer has joined our mesh yet.
func (n *Node) SubmitTx(tx *core.Tx) error {
	if err := n.pool.Add(tx, n.Chain().HeadState()); err != nil {
		return err
	}
	n.localMu.Lock()
	n.localTxs[tx.Hash()] = tx
	n.localMu.Unlock()
	return n.net.PublishTx(n.ctx, tx)
}

func (n *Node) reannounce() {
	defer n.wg.Done()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
		}
		n.localMu.Lock()
		var txs []*core.Tx
		for h, tx := range n.localTxs {
			if n.pool.Has(h) {
				txs = append(txs, tx)
			} else {
				delete(n.localTxs, h) // included (or dropped)
			}
		}
		n.localMu.Unlock()
		for _, tx := range txs {
			n.net.PublishTx(n.ctx, tx)
		}
	}
}

func (n *Node) Close() {
	n.cancel()
	if n.httpSrv != nil {
		n.httpSrv.Close()
	}
	n.net.Close()
	n.wg.Wait()
}

// ---- p2p.Handler ----

func (n *Node) ValidateBlock(b *core.Block) bool {
	return b.Header.ChainID == n.g.ChainID && n.eng.VerifySeal(&b.Header) == nil
}

func (n *Node) ValidateTx(tx *core.Tx) bool {
	return tx.ChainID == n.g.ChainID && tx.VerifySig() == nil
}

func (n *Node) ValidateConsensus(data []byte) bool {
	var m consensus.Message
	return n.bft != nil && json.Unmarshal(data, &m) == nil && n.bft.VerifyMessage(&m) == nil
}

func (n *Node) OnConsensus(_ peer.ID, data []byte) {
	if n.tm == nil || !n.ready.Load() {
		return
	}
	var m consensus.Message
	if json.Unmarshal(data, &m) == nil {
		n.tm.Deliver(&m)
	}
}

func (n *Node) OnBlock(from peer.ID, b *core.Block) {
	if !n.ready.Load() {
		return
	}
	ev, err := n.Chain().AddBlock(b)
	switch {
	case err == nil:
		n.onHead(ev)
	case errors.Is(err, chain.ErrOrphan):
		go n.syncWith(from) // we are missing ancestors: ask the sender
	case errors.Is(err, chain.ErrKnown):
	default:
		n.log.Printf("rejected block %d %s from %s: %v", b.Header.Height, b.Hash().Short(), from.ShortString(), err)
	}
}

func (n *Node) OnTx(_ peer.ID, tx *core.Tx) {
	if n.ready.Load() {
		n.pool.Add(tx, n.Chain().HeadState())
	}
}

func (n *Node) OnPeer(p peer.ID) {
	if n.ready.Load() {
		n.syncWith(p)
	}
}

func (n *Node) ServeSync(req *p2p.Request) *p2p.Response {
	if !n.ready.Load() {
		return &p2p.Response{Error: "syncing"}
	}
	c := n.Chain()
	switch req.Type {
	case "status":
		h := c.Head()
		return &p2p.Response{Height: h.Header.Height, Head: h.Hash(), Work: c.TotalWork().String(), Base: c.Base()}
	case "blocks":
		to := req.To
		if to < req.From || to-req.From > 127 {
			to = req.From + 127
		}
		resp := &p2p.Response{}
		for h := req.From; h <= to; h++ {
			b := c.BlockByHeight(h)
			if b == nil {
				break
			}
			resp.Blocks = append(resp.Blocks, b)
		}
		return resp
	case "block":
		if b := c.BlockByHash(req.Hash); b != nil {
			return &p2p.Response{Blocks: []*core.Block{b}}
		}
		return &p2p.Response{Error: "unknown block"}
	case "snapshot":
		// The receiver can never reorg below its snapshot, so the pivot must
		// be a block that won't be orphaned: final for BFT, otherwise a few
		// blocks below the tip.
		pivot, depth := c.Height(), n.snapshotDepth()
		if pivot > depth {
			pivot -= depth
		} else {
			pivot = 0
		}
		s, err := c.Snapshot(pivot)
		if err != nil {
			return &p2p.Response{Error: err.Error()}
		}
		return &p2p.Response{Snapshot: s}
	}
	return &p2p.Response{Error: "unknown request"}
}

func (n *Node) snapshotDepth() uint64 {
	switch {
	case n.bft != nil:
		return 0
	case n.g.FinalityDepth > 0:
		return n.g.FinalityDepth
	}
	return 6
}

// ---- chain maintenance ----

// onHead keeps the mempool in step with a new head. On a reorg, txs from
// the abandoned branch go back into the pool unless the new branch has them.
func (n *Node) onHead(ev *chain.Event) {
	if ev == nil {
		return
	}
	st := n.Chain().HeadState()
	for _, b := range ev.Removed {
		n.pool.Reinject(b.Txs, st)
	}
	n.pool.Reset(st)
	h := ev.Head
	if ev.Reorg() {
		n.log.Printf("REORG: -%d +%d blocks, head %d %s", len(ev.Removed), len(ev.Added), h.Header.Height, h.Hash().Short())
	} else {
		n.log.Printf("head %d %s (%d txs)", h.Header.Height, h.Hash().Short(), len(h.Txs))
	}
	select {
	case n.headCh <- struct{}{}:
	default:
	}
	if n.tm != nil {
		n.tm.HeadChanged()
	}
}

// syncWith downloads blocks from p if p claims more total work than us.
func (n *Node) syncWith(p peer.ID) {
	n.syncMu.Lock()
	if n.syncing[p] {
		n.syncMu.Unlock()
		return
	}
	n.syncing[p] = true
	n.syncMu.Unlock()
	defer func() {
		n.syncMu.Lock()
		delete(n.syncing, p)
		n.syncMu.Unlock()
	}()

	st, err := n.net.Request(n.ctx, p, &p2p.Request{Type: "status"})
	if err != nil {
		return
	}
	theirs, ok := new(big.Int).SetString(st.Work, 10)
	c := n.Chain()
	if !ok || theirs.Cmp(c.TotalWork()) <= 0 {
		return
	}
	from := c.Height() + 1
	if from > st.Height {
		from = st.Height // they have more work on a shorter chain: start at their tip
	}
	if from < st.Base {
		from = st.Base
	}
	for from <= st.Height {
		resp, err := n.net.Request(n.ctx, p, &p2p.Request{Type: "blocks", From: from, To: from + 63})
		if err != nil || len(resp.Blocks) == 0 {
			return
		}
		for _, b := range resp.Blocks {
			ev, err := c.AddBlock(b)
			switch {
			case err == nil:
				n.onHead(ev)
			case errors.Is(err, chain.ErrKnown):
			case errors.Is(err, chain.ErrOrphan):
				if err := n.backfill(p, b); err != nil {
					n.log.Printf("sync from %s: %v", p.ShortString(), err)
					return
				}
			default:
				n.log.Printf("sync from %s: bad block %d: %v", p.ShortString(), b.Header.Height, err)
				return
			}
		}
		from = resp.Blocks[len(resp.Blocks)-1].Header.Height + 1
	}
}

// backfill fetches ancestors of orphan b by hash until one is known, then
// adds them oldest first. This is how a node on a different fork finds the
// fork point.
func (n *Node) backfill(p peer.ID, b *core.Block) error {
	c := n.Chain()
	var stack []*core.Block
	want := b.Header.Parent
	for i := 0; !c.Has(want); i++ {
		if i > 10000 {
			return errors.New("backfill: fork too deep")
		}
		resp, err := n.net.Request(n.ctx, p, &p2p.Request{Type: "block", Hash: want})
		if err != nil {
			return err
		}
		if len(resp.Blocks) != 1 || resp.Blocks[0].Hash() != want {
			return errors.New("backfill: peer sent the wrong block")
		}
		stack = append(stack, resp.Blocks[0])
		want = resp.Blocks[0].Header.Parent
	}
	for i := len(stack) - 1; i >= 0; i-- {
		ev, err := c.AddBlock(stack[i])
		if err != nil && !errors.Is(err, chain.ErrKnown) {
			return err
		}
		n.onHead(ev) // the orphan b connects automatically with its parent
	}
	return nil
}

// fastSync replaces the genesis chain with a verified snapshot from the
// first peer that has one.
func (n *Node) fastSync(wait time.Duration) {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && n.ctx.Err() == nil {
		for _, p := range n.net.Peers() {
			st, err := n.net.Request(n.ctx, p, &p2p.Request{Type: "status"})
			if err != nil || st.Height == 0 {
				continue
			}
			resp, err := n.net.Request(n.ctx, p, &p2p.Request{Type: "snapshot"})
			if err != nil {
				continue
			}
			c, err := chain.NewFromSnapshot(n.g, n.eng, resp.Snapshot)
			if err != nil {
				n.log.Printf("fast sync: snapshot from %s rejected: %v", p.ShortString(), err)
				continue
			}
			n.chMu.Lock()
			n.ch = c
			n.chMu.Unlock()
			n.log.Printf("fast sync: verified %d headers and %d accounts, state root %s", c.Height()+1, c.HeadState().Len(), c.HeadState().Root().Short())
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	n.log.Printf("fast sync: no snapshot found; syncing from genesis")
}

// ---- block production ----

func (n *Node) produce() {
	defer n.wg.Done()
	for {
		select {
		case <-n.headCh: // drain the signal our own last block caused
		default:
		}
		c := n.Chain()
		head := c.Head()
		at, ok := n.eng.Schedule(&head.Header, time.Now())
		if !ok {
			select {
			case <-n.ctx.Done():
				return
			case <-n.headCh:
			case <-time.After(time.Second):
			}
			continue
		}
		if gap := time.UnixMilli(head.Header.Time).Add(n.cfg.MinBlockGap); n.eng.Name() == "pow" && at.Before(gap) {
			at = gap
		}
		if d := time.Until(at); d > 0 {
			select {
			case <-n.ctx.Done():
				return
			case <-n.headCh:
				continue // the head moved while we waited
			case <-time.After(d):
			}
		}
		if n.eng.Name() == "pow" {
			at = time.Now()
		}
		b, err := n.buildBlock(c, head, at)
		if err != nil {
			n.log.Printf("build: %v", err)
			continue
		}
		sealCtx, cancel := context.WithCancel(n.ctx)
		done := make(chan struct{})
		go func() { // abandon mining as soon as someone else extends the head
			select {
			case <-n.headCh:
				cancel()
			case <-done:
			}
		}()
		err = n.eng.Seal(sealCtx, b)
		close(done)
		cancel()
		if n.ctx.Err() != nil {
			return
		}
		if err != nil {
			continue
		}
		ev, err := c.AddBlock(b)
		if err != nil {
			n.log.Printf("own block rejected: %v", err)
			continue
		}
		n.onHead(ev)
		n.net.PublishBlock(n.ctx, b)
	}
}

func (n *Node) buildBlock(c *chain.Chain, parent *core.Block, at time.Time) (*core.Block, error) {
	st := c.StateAt(parent.Hash())
	if st == nil {
		return nil, fmt.Errorf("no state for parent %s", parent.Hash().Short())
	}
	b := &core.Block{Header: core.Header{
		ChainID: n.g.ChainID, Height: parent.Header.Height + 1, Parent: parent.Hash(), Time: at.UnixMilli(),
	}}
	b.Txs = n.pool.Pending(st, n.g.MaxTxs())
	n.eng.Prepare(&parent.Header, &b.Header)
	b.Header.TxRoot = core.ComputeTxRoot(b.Txs)
	post, err := chain.ApplyBlock(st, b, n.g)
	if err != nil {
		return nil, err
	}
	b.Header.StateRoot = post.Root()
	return b, nil
}

func (n *Node) serveHTTP(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	n.httpAddr = ln.Addr().String()
	n.httpSrv = &http.Server{Handler: n.api(), ReadHeaderTimeout: 5 * time.Second}
	go n.httpSrv.Serve(ln)
	return nil
}

// bftBackend connects the Tendermint state machine to the node.
type bftBackend struct{ n *Node }

func (b bftBackend) Head() *core.Block { return b.n.Chain().Head() }

func (b bftBackend) BuildProposal(parent *core.Block) (*core.Block, error) {
	return b.n.buildBlock(b.n.Chain(), parent, time.Now())
}

func (b bftBackend) ValidateProposal(blk *core.Block) error {
	c := b.n.Chain()
	head := c.Head()
	if blk.Header.Parent != head.Hash() {
		return errors.New("proposal is not built on our head")
	}
	if err := b.n.bft.VerifyProposalHeader(&head.Header, &blk.Header); err != nil {
		return err
	}
	return c.ValidateBody(blk)
}

func (b bftBackend) Commit(blk *core.Block) error {
	ev, err := b.n.Chain().AddBlock(blk)
	if errors.Is(err, chain.ErrKnown) {
		return nil
	}
	if err != nil {
		return err
	}
	b.n.onHead(ev)
	// Publish the block with its commit so followers (and validators that
	// missed the votes) can import it without replaying consensus.
	b.n.net.PublishBlock(b.n.ctx, blk)
	return nil
}

func (b bftBackend) Broadcast(m *consensus.Message) {
	data, _ := json.Marshal(m)
	b.n.net.PublishConsensus(b.n.ctx, data)
}
