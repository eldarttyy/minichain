package mempool

import (
	"crypto/ed25519"
	"testing"

	"minichain/core"
	"minichain/state"
)

func key() (ed25519.PrivateKey, core.Address) {
	_, k, _ := ed25519.GenerateKey(nil)
	return k, core.AddressFromPub(k.Public().(ed25519.PublicKey))
}

func tx(k ed25519.PrivateKey, nonce, fee uint64) *core.Tx {
	t := &core.Tx{ChainID: "t", To: core.Address{7}, Amount: 10, Fee: fee, Nonce: nonce}
	t.Sign(k)
	return t
}

func TestOrderingAndSelection(t *testing.T) {
	a, aa := key()
	b, ba := key()
	st := state.New()
	st.Set(aa, state.Account{Balance: 1000})
	st.Set(ba, state.Account{Balance: 1000})
	p := New("t", 100)

	// Alice: nonce 1 arrives before nonce 0. Bob pays more.
	for _, x := range []*core.Tx{tx(a, 1, 1), tx(a, 0, 1), tx(b, 0, 5), tx(a, 3, 9)} {
		if err := p.Add(x, st); err != nil {
			t.Fatal(err)
		}
	}
	got := p.Pending(st, 10)
	if len(got) != 3 {
		t.Fatalf("want 3 executable txs (alice nonce 3 is gapped), got %d", len(got))
	}
	if got[0].Sender() != ba {
		t.Fatal("highest fee should go first")
	}
	if got[1].Nonce != 0 || got[2].Nonce != 1 {
		t.Fatal("a sender's txs must stay in nonce order")
	}
	if p.PendingNonce(aa, st) != 2 {
		t.Fatal("pending nonce wrong")
	}
}

func TestReplaceByFeeAndReset(t *testing.T) {
	a, aa := key()
	st := state.New()
	st.Set(aa, state.Account{Balance: 1000})
	p := New("t", 100)
	p.Add(tx(a, 0, 2), st)
	if err := p.Add(tx(a, 0, 2), st); err == nil {
		t.Fatal("duplicate or same-fee replacement accepted")
	}
	if err := p.Add(tx(a, 0, 3), st); err != nil || p.Len() != 1 {
		t.Fatal("higher-fee replacement should replace")
	}
	st.Set(aa, state.Account{Balance: 900, Nonce: 1})
	p.Reset(st)
	if p.Len() != 0 {
		t.Fatal("included tx not dropped on reset")
	}
	if err := p.Add(tx(a, 0, 9), st); err != ErrNonceLow {
		t.Fatalf("stale nonce: got %v", err)
	}
}

func TestFullPoolEvictsCheapest(t *testing.T) {
	st := state.New()
	p := New("t", 2)
	var keys []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		k, ad := key()
		st.Set(ad, state.Account{Balance: 100})
		keys = append(keys, k)
	}
	p.Add(tx(keys[0], 0, 1), st)
	p.Add(tx(keys[1], 0, 2), st)
	if err := p.Add(tx(keys[2], 0, 1), st); err != ErrFull {
		t.Fatal("equal-fee tx should not evict")
	}
	if err := p.Add(tx(keys[2], 0, 3), st); err != nil || p.Len() != 2 {
		t.Fatal("higher-fee tx should evict the cheapest")
	}
}
