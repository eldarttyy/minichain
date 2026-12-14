#!/usr/bin/env bash
# Three local nodes: two PoW miners and a follower. Sends a payment through
# the follower and prints the Merkle inclusion proof. Usage:
#   scripts/demo.sh          # proof-of-work
#   scripts/demo.sh pos      # proof-of-stake with 3 validators
#   scripts/demo.sh bft      # Tendermint BFT with 4 validators; one is stopped mid-run
set -euo pipefail
cd "$(dirname "$0")/.."
MODE=${1:-pow}
D=demo-data
rm -rf "$D" && mkdir -p "$D"
go build -o bin/minichain ./cmd/minichain
M=bin/minichain

for k in alice bob n1 n2 n3 n4; do $M keygen -out $D/$k.json >/dev/null; done
addr() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['address'])" "$1"; }
BOB=$(addr $D/bob.json)

if [ "$MODE" = bft ]; then
  $M genesis -consensus bft -timeout-ms 1000 -commit-wait-ms 500 -alloc $D/alice.json=1000 \
     -validator $D/n1.json=25 -validator $D/n2.json=25 -validator $D/n3.json=25 -validator $D/n4.json=25 -out $D/genesis.json
  MINE3=(-key $D/n3.json -mine)
elif [ "$MODE" = pos ]; then
  $M genesis -consensus pos -slot-ms 1000 -finality 6 -alloc $D/alice.json=1000 \
     -validator $D/n1.json=50 -validator $D/n2.json=30 -validator $D/n3.json=20 -out $D/genesis.json
  MINE3=(-key $D/n3.json -mine)
else
  $M genesis -consensus pow -difficulty 20 -alloc $D/alice.json=1000 -out $D/genesis.json
  MINE3=()
fi

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

$M run -genesis $D/genesis.json -key $D/n1.json -mine -min-block-gap 700ms -mdns=false \
  -listen /ip4/127.0.0.1/tcp/4101 -http 127.0.0.1:8101 2>$D/n1.log & pids+=($!)
sleep 1
P1=$(curl -s 127.0.0.1:8101/status | python3 -c "import json,sys;print(json.load(sys.stdin)['addrs'][0])")
$M run -genesis $D/genesis.json -key $D/n2.json -mine -min-block-gap 700ms -mdns=false -peer "$P1" \
  -listen /ip4/127.0.0.1/tcp/4102 -http 127.0.0.1:8102 2>$D/n2.log & pids+=($!)
$M run -genesis $D/genesis.json "${MINE3[@]}" -mdns=false -peer "$P1" \
  -listen /ip4/127.0.0.1/tcp/4103 -http 127.0.0.1:8103 2>$D/n3.log & pids+=($!)

if [ "$MODE" = bft ]; then
  $M run -genesis $D/genesis.json -key $D/n4.json -mine -mdns=false -peer "$P1" \
    -listen /ip4/127.0.0.1/tcp/4104 -http 127.0.0.1:8104 2>$D/n4.log & pids+=($!)
  N4=$!
fi
echo "waiting for blocks..."; sleep 6
echo "== sending 250 from alice to bob through node 3"
TX=$($M send -key $D/alice.json -to "$BOB" -amount 250 -fee 2 -node http://127.0.0.1:8103 \
     | python3 -c "import json,sys;print(json.load(sys.stdin)['hash'])")
echo "tx $TX"; sleep 8
for p in 8101 8102 8103; do
  printf "node %s: " $p
  curl -s 127.0.0.1:$p/status | python3 -c "import json,sys;s=json.load(sys.stdin);print('height',s['height'],'head',s['head'][:8],'peers',s['peers'])"
done
echo "== bob's balance on node 2"; $M balance -addr "$BOB" -node http://127.0.0.1:8102
echo "== inclusion proof from node 1"; curl -s 127.0.0.1:8101/txs/$TX | python3 -c "
import json,sys;r=json.load(sys.stdin)
print({k:r[k] for k in ('status','height','confirmations','index','proof_valid')})"
echo "== reorgs seen:"; grep -h REORG $D/n*.log || echo "(none this run)"

if [ "$MODE" = bft ]; then
  H=$(curl -s 127.0.0.1:8101/status | python3 -c "import json,sys;print(json.load(sys.stdin)['height'])")
  echo "== stopping validator 4 at height $H (25% of voting power)"
  kill $N4; sleep 10
  curl -s 127.0.0.1:8101/status | python3 -c "import json,sys;s=json.load(sys.stdin);print('height now',s['height'],'| bft state',s['bft'])"
  echo "== round changes (validator 4 was the proposer):"; grep -h "round [1-9]" $D/n1.log | tail -3 || true
  echo "== last commits on node 1:"; grep -h COMMIT $D/n1.log | tail -3
fi

if [ "$MODE" = pow ]; then
  echo "== node 4 joins with fast sync"
  $M run -genesis $D/genesis.json -mdns=false -fast-sync -peer "$P1" \
    -listen /ip4/127.0.0.1/tcp/4104 -http 127.0.0.1:8104 2>$D/n4.log & pids+=($!)
  sleep 4; grep -h "fast sync" $D/n4.log
  curl -s 127.0.0.1:8104/status | python3 -c "import json,sys;s=json.load(sys.stdin);print('node 4 height',s['height'],'base',s['base'])"
fi
