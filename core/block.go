package core

// Header carries everything consensus needs. Sig and Commit are outside the
// block hash: in proof-of-stake the proposer signs the hash, and in BFT the
// validators' precommit signatures over the hash form the Commit.
type Header struct {
	ChainID    string   `json:"chain_id"`
	Height     uint64   `json:"height"`
	Parent     Hash     `json:"parent"`
	TxRoot     Hash     `json:"tx_root"`
	StateRoot  Hash     `json:"state_root"`
	Time       int64    `json:"time"` // unix milliseconds
	Coinbase   Address  `json:"coinbase"`
	Difficulty uint32   `json:"difficulty"` // PoW: required leading zero bits
	Proposer   HexBytes `json:"proposer,omitempty"`
	Nonce      uint64   `json:"nonce"` // PoW nonce; last so miners can reuse the prefix
	Sig        HexBytes `json:"sig,omitempty"`
	Commit     *Commit  `json:"commit,omitempty"` // BFT finality certificate
}

// SealBytes is the canonical encoding that gets hashed (everything but Sig).
// Nonce is the final 8 bytes.
func (h *Header) SealBytes() []byte {
	var e encoder
	e.str("minichain/header/v1")
	e.str(h.ChainID)
	e.u64(h.Height)
	e.fixed(h.Parent[:])
	e.fixed(h.TxRoot[:])
	e.fixed(h.StateRoot[:])
	e.u64(uint64(h.Time))
	e.fixed(h.Coinbase[:])
	e.u64(uint64(h.Difficulty))
	e.bytes(h.Proposer)
	e.u64(h.Nonce)
	return e.buf.Bytes()
}

// Hash is the block identifier.
func (h *Header) Hash() Hash { return HashBytes(h.SealBytes()) }

// Block is a header plus its ordered transactions.
type Block struct {
	Header Header `json:"header"`
	Txs    []*Tx  `json:"txs"`
}

func (b *Block) Hash() Hash { return b.Header.Hash() }

// TxHashes lists the hashes of the block's transactions in order.
func TxHashes(txs []*Tx) []Hash {
	hs := make([]Hash, len(txs))
	for i, tx := range txs {
		hs[i] = tx.Hash()
	}
	return hs
}

// ComputeTxRoot returns the Merkle root of txs.
func ComputeTxRoot(txs []*Tx) Hash { return MerkleRoot(TxHashes(txs)) }

// Vote types for BFT consensus.
const (
	VotePrevote   uint8 = 1
	VotePrecommit uint8 = 2
)

// VoteSignBytes is what a validator signs when voting. A zero hash is a
// vote for nil (no block).
func VoteSignBytes(chainID string, typ uint8, height, round uint64, block Hash) []byte {
	var e encoder
	e.str("minichain/vote/v1")
	e.str(chainID)
	e.u64(uint64(typ))
	e.u64(height)
	e.u64(round)
	e.fixed(block[:])
	return e.buf.Bytes()
}

// CommitSig is one validator's precommit signature.
type CommitSig struct {
	Validator HexBytes `json:"validator"`
	Sig       HexBytes `json:"sig"`
}

// Commit proves a block is final: precommits for it from validators holding
// more than 2/3 of the voting power, all in the same round. Anyone with the
// validator set can check it without replaying consensus, which is also what
// makes BFT headers verifiable for light clients and fast sync.
type Commit struct {
	Height    uint64      `json:"height"`
	Round     uint64      `json:"round"`
	BlockHash Hash        `json:"block_hash"`
	Sigs      []CommitSig `json:"sigs"`
}
