// Package state is the account-based world state: balance and nonce per
// address. A State is treated as immutable once a block's post-state is
// stored; anything that wants to change it works on a Copy.
package state

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"sort"

	"minichain/core"
)

type Account struct {
	Balance uint64 `json:"balance"`
	Nonce   uint64 `json:"nonce"`
}

type State struct {
	accts map[core.Address]Account
}

func New() *State { return &State{accts: map[core.Address]Account{}} }

func (s *State) Get(a core.Address) Account { return s.accts[a] }

func (s *State) Set(a core.Address, acc Account) {
	if acc == (Account{}) {
		delete(s.accts, a)
		return
	}
	s.accts[a] = acc
}

func (s *State) Len() int { return len(s.accts) }

func (s *State) Copy() *State {
	c := &State{accts: make(map[core.Address]Account, len(s.accts))}
	for k, v := range s.accts {
		c.accts[k] = v
	}
	return c
}

// Credit adds amount to a, failing on overflow.
func (s *State) Credit(a core.Address, amount uint64) error {
	acc := s.Get(a)
	if acc.Balance > math.MaxUint64-amount {
		return errors.New("state: balance overflow")
	}
	acc.Balance += amount
	s.Set(a, acc)
	return nil
}

// ApplyTx executes a signature-checked tx and returns its fee. The caller
// credits the fee to the block producer.
func (s *State) ApplyTx(tx *core.Tx) (uint64, error) {
	from := tx.Sender()
	acc := s.Get(from)
	if tx.Nonce != acc.Nonce {
		return 0, fmt.Errorf("state: bad nonce: have %d, want %d", tx.Nonce, acc.Nonce)
	}
	cost, ok := tx.Cost()
	if !ok || acc.Balance < cost {
		return 0, fmt.Errorf("state: insufficient balance: have %d, need %d", acc.Balance, cost)
	}
	acc.Balance -= cost
	acc.Nonce++
	s.Set(from, acc)
	if err := s.Credit(tx.To, tx.Amount); err != nil {
		return 0, err
	}
	return tx.Fee, nil
}

// Entry is one account, used for roots and snapshots.
type Entry struct {
	Address core.Address `json:"address"`
	Account
}

// Entries lists all accounts sorted by address.
func (s *State) Entries() []Entry {
	out := make([]Entry, 0, len(s.accts))
	for a, acc := range s.accts {
		out = append(out, Entry{a, acc})
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].Address[:], out[j].Address[:]) < 0 })
	return out
}

// FromEntries rebuilds a state from a snapshot.
func FromEntries(es []Entry) (*State, error) {
	s := New()
	for _, e := range es {
		if _, dup := s.accts[e.Address]; dup {
			return nil, fmt.Errorf("state: duplicate account %s", e.Address)
		}
		s.Set(e.Address, e.Account)
	}
	return s, nil
}

// Root is the Merkle root over sorted accounts. Recomputing it from scratch
// is O(n) per block; real chains use a Merkle-Patricia trie or similar so
// that only changed paths are rehashed.
func (s *State) Root() core.Hash {
	es := s.Entries()
	leaves := make([]core.Hash, len(es))
	for i, e := range es {
		leaves[i] = core.HashBytes(e.Address[:], core.U64(e.Balance), core.U64(e.Nonce))
	}
	return core.MerkleRoot(leaves)
}
