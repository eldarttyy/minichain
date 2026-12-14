// Command minichain runs a node and offers small wallet helpers.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"minichain/core"
	"minichain/genesis"
	"minichain/node"
	"minichain/wallet"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

const usage = `minichain: a small blockchain node

  minichain keygen  -out key.json
  minichain genesis -consensus pow|pos|bft -alloc key.json=1000 [-validator key.json=10] -out genesis.json
  minichain run     -genesis genesis.json [-key key.json -mine] [-listen ADDR] [-peer MULTIADDR] [-http :8080] [-fast-sync]
  minichain send    -key key.json -to ADDRESS -amount N [-fee N] [-node http://127.0.0.1:8080]
  minichain balance -addr ADDRESS [-node http://127.0.0.1:8080]
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "keygen":
		err = keygen(args)
	case "genesis":
		err = mkGenesis(args)
	case "run":
		err = run(args)
	case "send":
		err = send(args)
	case "balance":
		err = balance(args)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "key.json", "key file to write")
	fs.Parse(args)
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists; not overwriting", *out)
	}
	k := wallet.Generate()
	if err := wallet.Save(*out, k); err != nil {
		return err
	}
	fmt.Println(core.AddressFromPub(k.Public().(ed25519.PublicKey)))
	return nil
}

// splitSpec parses "key.json=100" or "ADDRESS=100".
func splitSpec(s string) (ed25519.PublicKey, core.Address, uint64, error) {
	i := strings.LastIndex(s, "=")
	if i < 0 {
		return nil, core.Address{}, 0, fmt.Errorf("want WHO=AMOUNT, got %q", s)
	}
	amt, err := strconv.ParseUint(s[i+1:], 10, 64)
	if err != nil {
		return nil, core.Address{}, 0, err
	}
	who := s[:i]
	if a, err := core.ParseAddress(who); err == nil {
		return nil, a, amt, nil
	}
	k, err := wallet.Load(who)
	if err != nil {
		return nil, core.Address{}, 0, err
	}
	pub := k.Public().(ed25519.PublicKey)
	return pub, core.AddressFromPub(pub), amt, nil
}

func mkGenesis(args []string) error {
	fs := flag.NewFlagSet("genesis", flag.ExitOnError)
	g := &genesis.Genesis{Alloc: map[core.Address]uint64{}}
	fs.StringVar(&g.ChainID, "chain-id", "minichain-dev", "chain id")
	fs.StringVar(&g.Consensus, "consensus", "pow", "pow, pos or bft (Tendermint)")
	diff := fs.Uint("difficulty", 20, "PoW leading zero bits")
	fs.Int64Var(&g.SlotMs, "slot-ms", 2000, "PoS slot length in ms")
	fs.Int64Var(&g.TimeoutMs, "timeout-ms", 1000, "BFT base step timeout in ms")
	fs.Int64Var(&g.CommitWaitMs, "commit-wait-ms", 1000, "BFT pause between heights in ms")
	fs.Uint64Var(&g.Reward, "reward", 50, "block reward")
	fs.Uint64Var(&g.FinalityDepth, "finality", 0, "refuse reorgs deeper than this (0 = off)")
	out := fs.String("out", "genesis.json", "output file")
	var allocs, vals multi
	fs.Var(&allocs, "alloc", "initial balance, key.json=N or ADDRESS=N (repeatable)")
	fs.Var(&vals, "validator", "PoS/BFT validator, key.json=STAKE (repeatable)")
	fs.Parse(args)
	g.Difficulty = uint32(*diff)
	g.Time = time.Now().UnixMilli()
	for _, s := range allocs {
		_, a, amt, err := splitSpec(s)
		if err != nil {
			return err
		}
		g.Alloc[a] += amt
	}
	for _, s := range vals {
		pub, _, stake, err := splitSpec(s)
		if err != nil {
			return err
		}
		if pub == nil {
			return fmt.Errorf("validator needs a key file: %s", s)
		}
		g.Validators = append(g.Validators, genesis.Validator{PubKey: core.HexBytes(pub), Stake: stake})
	}
	if g.Consensus != "pos" {
		g.SlotMs = 0
	}
	if g.Consensus != "bft" {
		g.TimeoutMs, g.CommitWaitMs = 0, 0
	}
	if err := g.Validate(); err != nil {
		return err
	}
	return g.Save(*out)
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	gpath := fs.String("genesis", "genesis.json", "genesis file")
	kpath := fs.String("key", "", "key file (needed to mine/validate)")
	listen := fs.String("listen", "/ip4/0.0.0.0/tcp/0", "libp2p listen multiaddr")
	httpAddr := fs.String("http", "127.0.0.1:8080", "HTTP API address (empty to disable)")
	mine := fs.Bool("mine", false, "produce blocks (mine for PoW, propose for PoS, vote for BFT)")
	fast := fs.Bool("fast-sync", false, "start from a peer's snapshot")
	mdns := fs.Bool("mdns", true, "discover peers on the local network")
	gap := fs.Duration("min-block-gap", 0, "PoW: minimum time between own blocks")
	var peers multi
	fs.Var(&peers, "peer", "bootstrap peer multiaddr (repeatable)")
	fs.Parse(args)

	g, err := genesis.Load(*gpath)
	if err != nil {
		return err
	}
	cfg := node.Config{
		Genesis: g, Listen: []string{*listen}, Bootstrap: peers, MDNS: *mdns,
		HTTPAddr: *httpAddr, Produce: *mine, FastSync: *fast, MinBlockGap: *gap,
		Log: log.New(os.Stderr, "", log.Ltime),
	}
	if *kpath != "" {
		if cfg.Key, err = wallet.Load(*kpath); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	n, err := node.Start(ctx, cfg)
	if err != nil {
		return err
	}
	for _, a := range n.Addrs() {
		log.Printf("listening on %s", a)
	}
	if n.HTTPAddr() != "" {
		log.Printf("HTTP API on http://%s", n.HTTPAddr())
	}
	<-ctx.Done()
	n.Close()
	return nil
}

func getJSON(url string, v interface{}) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, v)
}

func send(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	kpath := fs.String("key", "key.json", "sender key file")
	to := fs.String("to", "", "recipient address")
	amount := fs.Uint64("amount", 0, "amount")
	fee := fs.Uint64("fee", 1, "fee")
	nodeURL := fs.String("node", "http://127.0.0.1:8080", "node HTTP API")
	fs.Parse(args)
	k, err := wallet.Load(*kpath)
	if err != nil {
		return err
	}
	dst, err := core.ParseAddress(*to)
	if err != nil {
		return fmt.Errorf("bad -to: %w", err)
	}
	var status struct {
		ChainID string `json:"chain_id"`
	}
	if err := getJSON(*nodeURL+"/status", &status); err != nil {
		return err
	}
	from := core.AddressFromPub(k.Public().(ed25519.PublicKey))
	var acct struct {
		PendingNonce uint64 `json:"pending_nonce"`
	}
	if err := getJSON(*nodeURL+"/accounts/"+from.String(), &acct); err != nil {
		return err
	}
	tx := &core.Tx{ChainID: status.ChainID, To: dst, Amount: *amount, Fee: *fee, Nonce: acct.PendingNonce}
	tx.Sign(k)
	body, _ := json.Marshal(tx)
	resp, err := http.Post(*nodeURL+"/txs", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(out)))
	}
	fmt.Print(string(out))
	return nil
}

func balance(args []string) error {
	fs := flag.NewFlagSet("balance", flag.ExitOnError)
	a := fs.String("addr", "", "address")
	nodeURL := fs.String("node", "http://127.0.0.1:8080", "node HTTP API")
	fs.Parse(args)
	var out json.RawMessage
	if err := getJSON(*nodeURL+"/accounts/"+*a, &out); err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}
