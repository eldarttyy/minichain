package core

import (
	"crypto/ed25519"
	"testing"
)

func items(n int) []Hash {
	out := make([]Hash, n)
	for i := range out {
		out[i] = HashBytes(U64(uint64(i)))
	}
	return out
}

func TestMerkleProofs(t *testing.T) {
	for n := 1; n <= 17; n++ {
		it := items(n)
		root := MerkleRoot(it)
		for i := 0; i < n; i++ {
			p := MerkleProof(it, i)
			if !VerifyMerkleProof(root, it[i], p) {
				t.Fatalf("n=%d i=%d: valid proof rejected", n, i)
			}
			if VerifyMerkleProof(root, HashBytes([]byte("x")), p) {
				t.Fatalf("n=%d i=%d: wrong item accepted", n, i)
			}
		}
	}
}

func TestMerkleNoDuplicateAmbiguity(t *testing.T) {
	it := items(3)
	dup := append(append([]Hash{}, it...), it[2])
	if MerkleRoot(it) == MerkleRoot(dup) {
		t.Fatal("[a b c] and [a b c c] must have different roots")
	}
}

func TestTxSignature(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	tx := &Tx{ChainID: "t", To: Address{1}, Amount: 5, Fee: 1, Nonce: 0}
	tx.Sign(priv)
	if err := tx.VerifySig(); err != nil {
		t.Fatal(err)
	}
	tx.Amount = 500
	if tx.VerifySig() == nil {
		t.Fatal("tampered amount accepted")
	}
	tx.Amount = 5
	tx.ChainID = "other"
	if tx.VerifySig() == nil {
		t.Fatal("cross-chain replay accepted")
	}
}
