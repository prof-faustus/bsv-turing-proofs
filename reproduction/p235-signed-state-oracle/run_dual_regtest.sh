#!/usr/bin/env bash
# Run only inside a freshly authorised, loopback-only disposable Linux network namespace.
# No remote nodes, downloads, production keys, or existing node datadirs.
set -euo pipefail
if [ "$#" -ne 8 ]; then
  echo "usage: $0 BSV_BITCOIND BSV_CLI BTC_BITCOIND BTC_CLI BTC_BITCOIND_SHA256 BTC_CLI_SHA256 PROGRAM_DIR OUTPUT_DIR" >&2; exit 2
fi
bsv=$1; bsvc=$2; btc=$3; btcc=$4; btchash=$5; btcclihash=$6; program=$7; out=$8
for f in "$bsv" "$bsvc" "$btc" "$btcc";do test -x "$f";done
check(){ test "$(sha256sum "$1" | awk '{print $1}')" = "$2";}
check "$bsv" 70b36ab04b1bdd5712e58cf43957e21f6d02dd890f0cce6d0acae16e97783610
check "$bsvc" dda20cfd24d8d7bbe1384d1be1d4fb3e5f679c9b418f6a61f9033168f1f53c82
check "$btc" "$btchash";check "$btcc" "$btcclihash"
# Namespace must already be created by the authorised operator.
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip route show)"
ip link set lo up
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip route show)"
test ! -e "$out"
bsvdir=$(mktemp -d /tmp/oracle-regtest-bsv-XXXXXXXX)
btcdir=$(mktemp -d /tmp/oracle-regtest-btc-XXXXXXXX)
export ORACLE_ISOLATED_REGTEST=1
export ORACLE_BSV_RPC_USER=localtest ORACLE_BTC_RPC_USER=localtest
export ORACLE_BSV_RPC_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ORACLE_BTC_RPC_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
bsvport=29867;btcport=29868
umask 077
cat > "$bsvdir/bitcoin.conf" <<EOF
regtest=1
server=1
rest=0
txindex=1
listen=0
dnsseed=0
listenonion=0
discover=0
connect=0
rpcbind=127.0.0.1
rpcport=$bsvport
rpcuser=localtest
rpcpassword=$ORACLE_BSV_RPC_PASSWORD
rpcallowip=127.0.0.1
genesisactivationheight=1
chronicleactivationheight=1
acceptnonstdtxn=0
excessiveblocksize=1000000000
maxscriptsizepolicy=0
maxscriptnumlengthpolicy=0
maxtxsizepolicy=0
maxstackmemoryusageconsensus=100000000
maxstackmemoryusagepolicy=100000000
minminingtxfee=0.00000001
usecashaddr=0
EOF
cat > "$btcdir/bitcoin.conf" <<EOF
regtest=1
server=1
txindex=1
listen=0
dnsseed=0
listenonion=0
discover=0
acceptnonstdtxn=0
fallbackfee=0.0001
rpcuser=localtest
rpcpassword=$ORACLE_BTC_RPC_PASSWORD
[regtest]
connect=0
networkactive=0
rpcbind=127.0.0.1
rpcport=$btcport
rpcallowip=127.0.0.1
EOF
"$bsv" -datadir="$bsvdir" -conf="$bsvdir/bitcoin.conf" >"$bsvdir/stdout.log" 2>&1 & pid1=$!
"$btc" -datadir="$btcdir" -conf="$btcdir/bitcoin.conf" >"$btcdir/stdout.log" 2>&1 & pid2=$!
cleanup(){
  "$bsvc" -datadir="$bsvdir" -conf="$bsvdir/bitcoin.conf" stop >/dev/null 2>&1 || true
  "$btcc" -datadir="$btcdir" -conf="$btcdir/bitcoin.conf" stop >/dev/null 2>&1 || true
  for i in $(seq 1 30);do
    if ! kill -0 "$pid1" 2>/dev/null && ! kill -0 "$pid2" 2>/dev/null;then break;fi;sleep 1
  done
  # Only the two PIDs initiated by this script. No unrelated daemon termination.
  if kill -0 "$pid1" 2>/dev/null;then kill "$pid1" 2>/dev/null || true;fi
  if kill -0 "$pid2" 2>/dev/null;then kill "$pid2" 2>/dev/null || true;fi
  wait "$pid1" 2>/dev/null || true; wait "$pid2" 2>/dev/null || true
  echo "OWN_REGTEST_NODES_STOPPED"
  # Do not publish RPC credentials or logs containing configuration.
  if [ -d "$out" ];then
    sha256sum "$bsv" "$bsvc" "$btc" "$btcc" > "$out/exact_binary_sha256.txt"
    "$bsv" -version > "$out/bsv_binary_version.txt" 2>&1 || true
    "$btc" -version > "$out/btc_binary_version.txt" 2>&1 || true
    grep -E 'mandatory-script|non-mandatory-script|nonstandard|bad-txns|AcceptToMemoryPool|UpdateTip|ERROR:|rejected' "$bsvdir/regtest/debug.log" > "$out/bsv_node_validation.log" || true
    grep -E 'mandatory-script|non-mandatory-script|nonstandard|bad-txns|AcceptToMemoryPool|UpdateTip|ERROR:|rejected' "$btcdir/regtest/debug.log" > "$out/btc_node_validation.log" || true
  fi
}
trap cleanup EXIT
ready=0
for i in $(seq 1 90);do
  kill -0 "$pid1" && kill -0 "$pid2" || { echo "owned node startup failed" >&2;exit 1; }
  if "$bsvc" -datadir="$bsvdir" -conf="$bsvdir/bitcoin.conf" getblockchaininfo >/dev/null 2>&1 && "$btcc" -datadir="$btcdir" -conf="$btcdir/bitcoin.conf" getblockchaininfo >/dev/null 2>&1;then ready=1;break;fi
  sleep 1
done
test "$ready" -eq 1
python3 -B "$program/oracle_manager.py" dual --bsv-port "$bsvport" --btc-port "$btcport" --outdir "$out"

