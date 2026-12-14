// Package p2p connects nodes with libp2p. Blocks and transactions spread by
// gossipsub (publish once, peers forward to their mesh). Catching up uses a
// separate request/response stream protocol, because gossip only carries
// what is new and says nothing about history.
package p2p

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	lcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"

	"minichain/chain"
	"minichain/core"
)

const (
	syncProtocol = protocol.ID("/minichain/sync/1.0.0")
	maxResponse  = 256 << 20
	reqTimeout   = 30 * time.Second
)

// Request is a sync query.
type Request struct {
	Type string    `json:"type"` // status | blocks | block | snapshot
	From uint64    `json:"from,omitempty"`
	To   uint64    `json:"to,omitempty"`
	Hash core.Hash `json:"hash,omitempty"`
}

type Response struct {
	Error    string          `json:"error,omitempty"`
	Height   uint64          `json:"height,omitempty"`
	Head     core.Hash       `json:"head,omitempty"`
	Work     string          `json:"work,omitempty"` // decimal big.Int
	Base     uint64          `json:"base,omitempty"`
	Blocks   []*core.Block   `json:"blocks,omitempty"`
	Snapshot *chain.Snapshot `json:"snapshot,omitempty"`
}

// Handler is implemented by the node.
type Handler interface {
	ValidateBlock(b *core.Block) bool // cheap check before re-gossiping
	ValidateTx(tx *core.Tx) bool
	ValidateConsensus(data []byte) bool // BFT proposals and votes
	OnConsensus(from peer.ID, data []byte)
	OnBlock(from peer.ID, b *core.Block)
	OnTx(from peer.ID, tx *core.Tx)
	OnPeer(p peer.ID)
	ServeSync(req *Request) *Response
}

type Config struct {
	ChainID   string
	Listen    []string
	Bootstrap []string
	MDNS      bool
	Key       ed25519.PrivateKey // nil: random identity
}

type Node struct {
	host    host.Host
	ps      *pubsub.PubSub
	blocks  *pubsub.Topic
	txs     *pubsub.Topic
	cons    *pubsub.Topic
	handler Handler
	mdns    mdns.Service
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func New(ctx context.Context, cfg Config, handler Handler) (*Node, error) {
	var id lcrypto.PrivKey
	var err error
	if cfg.Key != nil {
		id, err = lcrypto.UnmarshalEd25519PrivateKey(cfg.Key)
	} else {
		id, _, err = lcrypto.GenerateEd25519Key(nil)
	}
	if err != nil {
		return nil, err
	}
	if len(cfg.Listen) == 0 {
		cfg.Listen = []string{"/ip4/0.0.0.0/tcp/0"}
	}
	h, err := libp2p.New(libp2p.Identity(id), libp2p.ListenAddrStrings(cfg.Listen...))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	n := &Node{host: h, handler: handler, cancel: cancel}

	n.ps, err = pubsub.NewGossipSub(ctx, h)
	if err != nil {
		n.Close()
		return nil, err
	}
	blockTopic := "/minichain/" + cfg.ChainID + "/blocks"
	txTopic := "/minichain/" + cfg.ChainID + "/txs"
	consTopic := "/minichain/" + cfg.ChainID + "/consensus"
	// Validators run before a message is forwarded, so invalid data stops
	// at the first honest hop instead of flooding the network.
	n.ps.RegisterTopicValidator(blockTopic, func(_ context.Context, _ peer.ID, m *pubsub.Message) bool {
		var b core.Block
		return json.Unmarshal(m.Data, &b) == nil && handler.ValidateBlock(&b)
	})
	n.ps.RegisterTopicValidator(txTopic, func(_ context.Context, _ peer.ID, m *pubsub.Message) bool {
		var tx core.Tx
		return json.Unmarshal(m.Data, &tx) == nil && handler.ValidateTx(&tx)
	})
	n.ps.RegisterTopicValidator(consTopic, func(_ context.Context, _ peer.ID, m *pubsub.Message) bool {
		return handler.ValidateConsensus(m.Data)
	})
	if n.cons, err = n.ps.Join(consTopic); err != nil {
		n.Close()
		return nil, err
	}
	if err := n.subscribe(ctx, n.cons, handler.OnConsensus); err != nil {
		n.Close()
		return nil, err
	}
	if n.blocks, err = n.ps.Join(blockTopic); err != nil {
		n.Close()
		return nil, err
	}
	if n.txs, err = n.ps.Join(txTopic); err != nil {
		n.Close()
		return nil, err
	}
	if err := n.subscribe(ctx, n.blocks, func(from peer.ID, data []byte) {
		var b core.Block
		if json.Unmarshal(data, &b) == nil {
			handler.OnBlock(from, &b)
		}
	}); err != nil {
		n.Close()
		return nil, err
	}
	if err := n.subscribe(ctx, n.txs, func(from peer.ID, data []byte) {
		var tx core.Tx
		if json.Unmarshal(data, &tx) == nil {
			handler.OnTx(from, &tx)
		}
	}); err != nil {
		n.Close()
		return nil, err
	}

	h.SetStreamHandler(syncProtocol, n.serve)
	h.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) { go handler.OnPeer(c.RemotePeer()) },
	})

	for _, addr := range cfg.Bootstrap {
		if err := n.Connect(ctx, addr); err != nil {
			fmt.Printf("p2p: bootstrap %s: %v\n", addr, err)
		}
	}
	if cfg.MDNS {
		n.mdns = mdns.NewMdnsService(h, "minichain-"+cfg.ChainID, n)
		if err := n.mdns.Start(); err != nil {
			fmt.Printf("p2p: mdns: %v\n", err)
		}
	}
	return n, nil
}

func (n *Node) subscribe(ctx context.Context, t *pubsub.Topic, fn func(peer.ID, []byte)) error {
	sub, err := t.Subscribe()
	if err != nil {
		return err
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			m, err := sub.Next(ctx)
			if err != nil {
				return
			}
			if m.ReceivedFrom == n.host.ID() {
				continue // our own publish
			}
			fn(m.ReceivedFrom, m.Data)
		}
	}()
	return nil
}

// HandlePeerFound is the mDNS callback.
func (n *Node) HandlePeerFound(pi peer.AddrInfo) {
	if pi.ID == n.host.ID() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n.host.Connect(ctx, pi)
}

// Connect dials a full multiaddr such as /ip4/1.2.3.4/tcp/4001/p2p/12D3...
func (n *Node) Connect(ctx context.Context, addr string) error {
	pi, err := peer.AddrInfoFromString(addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return n.host.Connect(ctx, *pi)
}

func (n *Node) PublishBlock(ctx context.Context, b *core.Block) error {
	data, _ := json.Marshal(b)
	return n.blocks.Publish(ctx, data)
}

func (n *Node) PublishTx(ctx context.Context, tx *core.Tx) error {
	data, _ := json.Marshal(tx)
	return n.txs.Publish(ctx, data)
}

func (n *Node) PublishConsensus(ctx context.Context, data []byte) error {
	return n.cons.Publish(ctx, data)
}

// Request sends a sync query to p and waits for the answer.
func (n *Node) Request(ctx context.Context, p peer.ID, req *Request) (*Response, error) {
	ctx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()
	s, err := n.host.NewStream(ctx, p, syncProtocol)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	s.SetDeadline(time.Now().Add(reqTimeout))
	if err := json.NewEncoder(s).Encode(req); err != nil {
		s.Reset()
		return nil, err
	}
	s.CloseWrite()
	var resp Response
	if err := json.NewDecoder(io.LimitReader(s, maxResponse)).Decode(&resp); err != nil {
		s.Reset()
		return nil, err
	}
	if resp.Error != "" {
		return &resp, fmt.Errorf("peer: %s", resp.Error)
	}
	return &resp, nil
}

func (n *Node) serve(s network.Stream) {
	defer s.Close()
	s.SetDeadline(time.Now().Add(reqTimeout))
	var req Request
	if err := json.NewDecoder(io.LimitReader(s, 1<<16)).Decode(&req); err != nil {
		s.Reset()
		return
	}
	json.NewEncoder(s).Encode(n.handler.ServeSync(&req))
}

func (n *Node) ID() peer.ID { return n.host.ID() }

func (n *Node) Peers() []peer.ID { return n.host.Network().Peers() }

// Addrs lists dialable addresses including the /p2p/<id> suffix.
func (n *Node) Addrs() []string {
	var out []string
	for _, a := range n.host.Addrs() {
		out = append(out, a.String()+"/p2p/"+n.host.ID().String())
	}
	return out
}

func (n *Node) Close() error {
	if n.mdns != nil {
		n.mdns.Close()
	}
	n.cancel()
	err := n.host.Close()
	n.wg.Wait()
	return err
}
