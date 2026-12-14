package core

// Merkle tree with domain separation: leaves are H(0x00||x), inner nodes are
// H(0x01||l||r). An odd node at the end of a level is promoted unchanged
// instead of being paired with itself, which avoids Bitcoin's duplicate-leaf
// ambiguity (CVE-2012-2459) where two different lists share a root.

func leafHash(h Hash) Hash    { return HashBytes([]byte{0}, h[:]) }
func nodeHash(l, r Hash) Hash { return HashBytes([]byte{1}, l[:], r[:]) }

// MerkleRoot returns the root over items, or the zero hash for no items.
func MerkleRoot(items []Hash) Hash {
	if len(items) == 0 {
		return Hash{}
	}
	level := make([]Hash, len(items))
	for i, it := range items {
		level[i] = leafHash(it)
	}
	for len(level) > 1 {
		next := make([]Hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, nodeHash(level[i], level[i+1]))
			} else {
				next = append(next, level[i])
			}
		}
		level = next
	}
	return level[0]
}

// ProofStep is one sibling on the path from a leaf to the root.
type ProofStep struct {
	Hash Hash `json:"hash"`
	Left bool `json:"left"` // sibling sits on the left
}

// MerkleProof returns the inclusion proof for items[idx].
func MerkleProof(items []Hash, idx int) []ProofStep {
	if idx < 0 || idx >= len(items) {
		return nil
	}
	level := make([]Hash, len(items))
	for i, it := range items {
		level[i] = leafHash(it)
	}
	var proof []ProofStep
	for len(level) > 1 {
		if idx%2 == 1 {
			proof = append(proof, ProofStep{Hash: level[idx-1], Left: true})
		} else if idx+1 < len(level) {
			proof = append(proof, ProofStep{Hash: level[idx+1], Left: false})
		}
		next := make([]Hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, nodeHash(level[i], level[i+1]))
			} else {
				next = append(next, level[i])
			}
		}
		level = next
		idx /= 2
	}
	return proof
}

// VerifyMerkleProof checks that item is committed to by root.
func VerifyMerkleProof(root, item Hash, proof []ProofStep) bool {
	h := leafHash(item)
	for _, s := range proof {
		if s.Left {
			h = nodeHash(s.Hash, h)
		} else {
			h = nodeHash(h, s.Hash)
		}
	}
	return h == root
}
