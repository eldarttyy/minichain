package node

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"minichain/core"
)

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (n *Node) api() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		c := n.Chain()
		h := c.Head()
		out := map[string]interface{}{
			"chain_id": n.g.ChainID, "consensus": n.eng.Name(),
			"height": h.Header.Height, "head": h.Hash(), "base": c.Base(),
			"total_work": c.TotalWork().String(), "peer_id": n.net.ID().String(),
			"peers": n.PeerCount(), "addrs": n.Addrs(), "mempool": n.pool.Len(),
			"producing": n.cfg.Produce,
		}
		if n.tm != nil {
			out["bft"] = n.tm.Status()
		}
		if n.cfg.Key != nil {
			out["address"] = core.AddressFromPub(n.cfg.Key.Public().(ed25519.PublicKey))
		}
		writeJSON(w, 200, out)
	})

	mux.HandleFunc("GET /blocks/{id}", func(w http.ResponseWriter, r *http.Request) {
		c := n.Chain()
		id := r.PathValue("id")
		var b *core.Block
		if id == "head" {
			b = c.Head()
		} else if num, err := strconv.ParseUint(id, 10, 64); err == nil {
			b = c.BlockByHeight(num)
		} else if h, err := core.ParseHash(id); err == nil {
			b = c.BlockByHash(h)
		}
		if b == nil {
			writeJSON(w, 404, map[string]string{"error": "block not found"})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"hash": b.Hash(), "block": b})
	})

	mux.HandleFunc("GET /accounts/{addr}", func(w http.ResponseWriter, r *http.Request) {
		a, err := core.ParseAddress(r.PathValue("addr"))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		st := n.Chain().HeadState()
		acc := st.Get(a)
		writeJSON(w, 200, map[string]interface{}{
			"address": a, "balance": acc.Balance, "nonce": acc.Nonce,
			"pending_nonce": n.pool.PendingNonce(a, st),
		})
	})

	mux.HandleFunc("POST /txs", func(w http.ResponseWriter, r *http.Request) {
		var tx core.Tx
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&tx); err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := n.SubmitTx(&tx); err != nil {
			writeErr(w, 400, err)
			return
		}
		writeJSON(w, 202, map[string]interface{}{"hash": tx.Hash()})
	})

	// Inclusion proof: anyone holding only the block header can check that
	// the tx is in the block with the Merkle path, without the other txs.
	mux.HandleFunc("GET /txs/{hash}", func(w http.ResponseWriter, r *http.Request) {
		h, err := core.ParseHash(r.PathValue("hash"))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		b, i := n.Chain().FindTx(h)
		if b == nil {
			for _, tx := range n.pool.All() {
				if tx.Hash() == h {
					writeJSON(w, 200, map[string]interface{}{"status": "pending", "tx": tx})
					return
				}
			}
			writeJSON(w, 404, map[string]string{"error": "tx not found"})
			return
		}
		proof := core.MerkleProof(core.TxHashes(b.Txs), i)
		writeJSON(w, 200, map[string]interface{}{
			"status": "included", "tx": b.Txs[i], "block": b.Hash(), "height": b.Header.Height,
			"confirmations": n.Chain().Height() - b.Header.Height + 1,
			"final":         n.bft != nil, // BFT: final once committed
			"tx_root": b.Header.TxRoot, "index": i, "proof": proof,
			"proof_valid": core.VerifyMerkleProof(b.Header.TxRoot, h, proof),
		})
	})

	mux.HandleFunc("GET /mempool", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, n.pool.All())
	})
	return mux
}
