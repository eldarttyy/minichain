// Package genesis defines the network parameters every node must agree on.
package genesis

import (
	"encoding/json"
	"fmt"
	"os"

	"minichain/core"
	"minichain/state"
)

type Validator struct {
	PubKey core.HexBytes `json:"pubkey"`
	Stake  uint64        `json:"stake"`
}

type Genesis struct {
	ChainID   string `json:"chain_id"`
	Time      int64  `json:"time"`      // unix ms; PoS slot 0 starts here
	Consensus string `json:"consensus"` // "pow", "pos" or "bft"

	Difficulty uint32 `json:"difficulty,omitempty"` // PoW: leading zero bits
	SlotMs     int64  `json:"slot_ms,omitempty"`    // PoS: slot length

	TimeoutMs    int64 `json:"timeout_ms,omitempty"`     // BFT: round 0 step timeout (grows each round)
	CommitWaitMs int64 `json:"commit_wait_ms,omitempty"` // BFT: pause after a commit before the next height

	Reward        uint64 `json:"reward"`         // block subsidy to the producer
	MaxBlockTxs   int    `json:"max_block_txs"`  // 0 means 500
	FinalityDepth uint64 `json:"finality_depth"` // refuse reorgs deeper than this; 0 = never final

	Alloc      map[core.Address]uint64 `json:"alloc"`
	Validators []Validator             `json:"validators,omitempty"`
}

func (g *Genesis) MaxTxs() int {
	if g.MaxBlockTxs <= 0 {
		return 500
	}
	return g.MaxBlockTxs
}

// Timeout is the BFT base step timeout.
func (g *Genesis) Timeout() int64 {
	if g.TimeoutMs <= 0 {
		return 1000
	}
	return g.TimeoutMs
}

// CommitWait is the BFT pause between heights.
func (g *Genesis) CommitWait() int64 {
	if g.CommitWaitMs <= 0 {
		return 300
	}
	return g.CommitWaitMs
}

func (g *Genesis) Validate() error {
	if g.ChainID == "" {
		return fmt.Errorf("genesis: chain_id required")
	}
	switch g.Consensus {
	case "pow":
		if g.Difficulty > 60 {
			return fmt.Errorf("genesis: difficulty too high")
		}
	case "pos", "bft":
		if g.Consensus == "pos" && g.SlotMs <= 0 {
			return fmt.Errorf("genesis: pos needs slot_ms > 0")
		}
		if len(g.Validators) == 0 {
			return fmt.Errorf("genesis: %s needs validators", g.Consensus)
		}
		seen := map[string]bool{}
		for _, v := range g.Validators {
			if len(v.PubKey) != 32 || v.Stake == 0 || seen[string(v.PubKey)] {
				return fmt.Errorf("genesis: bad or duplicate validator %x", v.PubKey)
			}
			seen[string(v.PubKey)] = true
		}
	default:
		return fmt.Errorf("genesis: unknown consensus %q", g.Consensus)
	}
	return nil
}

// State is the initial world state.
func (g *Genesis) State() *state.State {
	s := state.New()
	for a, bal := range g.Alloc {
		s.Set(a, state.Account{Balance: bal})
	}
	return s
}

// Block is the deterministic genesis block (height 0, no seal).
func (g *Genesis) Block() *core.Block {
	return &core.Block{Header: core.Header{
		ChainID:   g.ChainID,
		Time:      g.Time,
		StateRoot: g.State().Root(),
	}}
}

func Load(path string) (*Genesis, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var g Genesis
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, err
	}
	return &g, g.Validate()
}

func (g *Genesis) Save(path string) error {
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
