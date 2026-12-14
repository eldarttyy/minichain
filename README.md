# minichain

A small blockchain node in Go, written from scratch for learning: blocks with Merkle roots, an
account-based state, Ed25519-signed transactions, a fee-ordered mempool, libp2p gossip, and
pluggable consensus: proof-of-work, slot-based proof-of-stake, or Tendermint BFT. It handles
forks, reorgs and a finality depth (or instant finality under BFT), and new nodes can fast-sync
from a verified snapshot.

```
go test ./...            # unit tests + multi-node libp2p tests (about 5 s)
scripts/demo.sh          # 3-node PoW network, a payment, a Merkle proof, a fast-synced 4th node
scripts/demo.sh pos      # the same on proof-of-stake with 3 weighted validators
scripts/demo.sh bft      # Tendermint with 4 validators; one is stopped and the chain keeps going
```

## Running a node by hand

```
go build -o bin/minichain ./cmd/minichain
bin/minichain keygen -out alice.json
bin/minichain keygen -out miner.json
bin/minichain genesis -consensus pow -difficulty 20 -alloc alice.json=1000 -out genesis.json
bin/minichain run -genesis genesis.json -key miner.json -mine -http 127.0.0.1:8080
# second terminal; the first node printed its /p2p/ address (mDNS also finds it on a LAN)
bin/minichain run -genesis genesis.json -peer /ip4/127.0.0.1/tcp/PORT/p2p/12D3... -http 127.0.0.1:8081
bin/minichain send -key alice.json -to <address> -amount 10 -node http://127.0.0.1:8081
```

PoS genesis: `-consensus pos -slot-ms 2000 -validator v1.json=50 -validator v2.json=30 -finality 6`,
then run each validator with `-key vN.json -mine`. Tendermint is the same with `-consensus bft`
(optionally `-timeout-ms` and `-commit-wait-ms`). Use at least 4 validators: it needs more than
2/3 of voting power online, so 4 tolerates 1 down, and 3 tolerates none.

HTTP API: `GET /status`, `GET /blocks/{height|hash|head}`, `GET /accounts/{addr}`, `POST /txs`,
`GET /txs/{hash}` (with Merkle inclusion proof), `GET /mempool`.

## Layout

| Package | What it does |
|---|---|
| `core` | Hashes, addresses, `Tx`, `Header`, `Block`, canonical encoding, Merkle tree and proofs |
| `state` | Accounts (balance, nonce), tx execution, state root |
| `genesis` | Network parameters every node must share |
| `consensus` | `Engine` interface; `PoW` (leading zero bits, most work wins), `PoS` (stake-weighted slot leader signs, longest chain) and `BFT` (checks commits: precommit signatures from more than 2/3 of voting power), plus the signed proposal and vote messages |
| `tendermint` | The Tendermint protocol: rounds of propose, prevote and precommit, locking, round changes and timeouts |
| `chain` | Block tree, validation and execution, fork choice, reorg events, orphans, finality depth, snapshots |
| `mempool` | Nonce-ordered per sender, highest fee first, replace-by-fee, eviction, reorg reinjection |
| `p2p` | libp2p host, gossipsub topics (blocks, txs, consensus) with validators, mDNS, `/minichain/sync/1.0.0` request/response |
| `node` | Wires it together: import, sync, backfill, fast sync, block production, HTTP API |

## What it teaches

The "chain" part is small: `core` plus `state` is about 400 lines, and hashing linked blocks is
easy. The hard parts are elsewhere:

- **Ordering.** Two honest miners find blocks at almost the same moment all the time. Every node
  must pick the same branch from different arrival orders (fork choice), undo state on the losing
  branch, and put its transactions back in the mempool. Run `go test -v ./node -run PoW` and
  watch the `REORG` lines.
- **Networking.** Gossip only carries new data. A node that missed blocks, or sits on a different
  fork, needs a separate sync protocol: ask for status, download ranges, and walk back by hash to
  find the fork point (`node.backfill`). Junk has to be filtered before it is forwarded (gossipsub
  validators), and an orphan is kept only if its seal is valid, so memory can't be filled for free.
- **Finality.** PoW finality is only probabilistic: any depth can be reorged by enough work.
  `finality_depth` refuses deep reorgs, which is safe only if nodes agree on it. Tendermint makes
  finality a fact: a block is accepted only with precommits from more than 2/3 of voting power.
  Two such quorums always share an honest validator, and locking stops that validator from voting
  for a second block, so two conflicting blocks can't both be committed while fewer than 1/3 are
  faulty. There's no fork choice and no waiting for confirmations. The price is liveness: with
  1/3 or more offline the chain halts rather than risk a fork (`TestHaltsWithoutQuorumThenRecovers`).
- **BFT needed a different shape.** PoW and PoS fit "wait for your turn, seal, broadcast". Tendermint
  is a conversation: a state machine fed by votes and timeouts, its own gossip topic, and
  rebroadcasts because gossip drops messages. Checking a finished block stays cheap, though:
  `VerifyCommit` is a signature count. Because every header carries its commit, fast sync checks
  finality for the whole chain without executing a block.
- **Swapping consensus touched almost nothing else.** Validation, the mempool and sync only see the
  `Engine` interface. BFT added the `tendermint` package, one gossip topic, and a rule in `chain`
  that refuses all reorgs when the engine has instant finality.

The tests include adversarial cases: an offline validator forcing round changes, a halt without a
quorum followed by recovery, and a Byzantine proposer that sends different blocks to different
validators and equivocates its votes (`go test -v ./tendermint`). The honest chains stay identical.

## Deliberate simplifications

- Everything lives in memory: a restart re-syncs (fast sync makes that cheap). No database.
- The state root is recomputed over all accounts every block; real chains use a Merkle-Patricia
  trie (or similar) so that only changed paths are rehashed.
- PoW difficulty is fixed, with no retargeting.
- Tendermint has no evidence handling or slashing: equivocation is detected and logged but not
  punished. The validator set is fixed, the proposer is a hashed stake-weighted draw rather than
  Tendermint's priority round-robin, block time is the proposer's clock (no median "BFT time"),
  and votes travel by plain gossip with periodic rebroadcast, not a vote-aware reactor.
- PoS has no slashing ("nothing at stake"), its leader seed can be ground by the previous
  proposer (real chains use RANDAO or VRFs), the validator set is fixed at genesis, and there
  are no BFT finality votes.
- Fast sync (PoW/PoS) trusts the most-work header chain it is shown, and the serving peer sends every
  header in one response. Real clients use checkpoints and chunked state downloads.
- There's no peer scoring or banning beyond what gossipsub does.
