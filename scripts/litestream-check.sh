#!/usr/bin/env bash
# Verifies the cipherloop server under real Litestream replication (file replica):
#   - writes keep working while Litestream checkpoints (busy_timeout), no 5xx
#   - only server.db is replicated; no kfrags and no nonces reach the replica
#   - a restored database recovers every blob (root); a server on it has no kfrags until the
#     root reissues them, after which current members read and removed/left members stay out
#
# Usage: scripts/litestream-check.sh            (uses $LITESTREAM or `litestream` on PATH)
# Skips (exit 0) when Litestream is not installed.
set -euo pipefail

LITESTREAM="${LITESTREAM:-$(command -v litestream || true)}"
if [ -z "$LITESTREAM" ] || [ ! -x "$LITESTREAM" ]; then
  echo "litestream not found: skipping (set LITESTREAM=/path/to/litestream)"
  exit 0
fi
LITESTREAM="$(cd "$(dirname "$LITESTREAM")" && pwd)/$(basename "$LITESTREAM")"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "${BIN_DIR:-}" ]; then
  cargo build --quiet --workspace --manifest-path "$ROOT_DIR/Cargo.toml"
  BIN_DIR="$ROOT_DIR/target/debug"
fi
BIN_DIR="$(cd "$BIN_DIR" && pwd)"
PORT="${PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')}"
URL="http://127.0.0.1:$PORT"

WORK="$(mktemp -d)"
SERVER_PID=""
LS_PID=""
stop() {
  local pid="$1"
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}
cleanup() {
  stop "$LS_PID"
  stop "$SERVER_PID"
  rm -rf "$WORK"
}
trap cleanup EXIT
cd "$WORK"

AGENT="$BIN_DIR/cipherloop-agent"
SERVER="$BIN_DIR/cipherloop-server"
echo "litestream check passphrase" > pass
ROOT=("$BIN_DIR/cipherloop-root" --state root.clr --passphrase-file pass --insecure-fast-kdf)

step() { printf '\n== %s\n' "$*"; }
fail() {
  echo "FAIL: $*" >&2
  for f in server.log litestream.log; do [ -f "$f" ] && sed "s/^/  $f: /" "$f" >&2; done
  exit 1
}
expect_eq() { [ "$1" = "$2" ] || fail "expected '$2', got '$1'"; }
expect_fail_with() {
  local pattern="$1"; shift
  local out
  if out="$("$@" 2>&1)"; then fail "expected failure: $*"; fi
  case "$out" in *"$pattern"*) ;; *) fail "expected '$pattern' from: $* (got: $out)" ;; esac
}
start_server() {
  "$SERVER" serve --bind "127.0.0.1:$PORT" --db "$1" --root-pub root.pub --allow-plain-http "${@:2}" >>server.log 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do curl -fs "$URL/v1/health" >/dev/null 2>&1 && return; sleep 0.1; done
  fail "server did not start"
}

mkdir -p data replica restored
cat > litestream.yml <<YML
dbs:
  - path: $WORK/data/server.db
    # Checkpoint aggressively so writes race Litestream's write lock.
    checkpoint-interval: 1s
    min-checkpoint-page-count: 1
    replica:
      url: file://$WORK/replica
      sync-interval: 200ms
YML

step "root, server (--litestream) and litestream"
"${ROOT[@]}" init >/dev/null
"${ROOT[@]}" export --out v1.clu >/dev/null
start_server data/server.db --litestream
"$LITESTREAM" replicate -config litestream.yml >litestream.log 2>&1 &
LS_PID=$!
"$AGENT" upload v1.clu --server "$URL" >/dev/null

step "ceremony"
for m in m1 m2 m3 m4; do
  "$AGENT" --home "$m" init --id "$m" --server "$URL" --root-pub root.pub --out "enroll-$m.req" >/dev/null
  "${ROOT[@]}" machine enroll "enroll-$m.req" --yes >/dev/null
done
"${ROOT[@]}" group create ops --share-history >/dev/null
"${ROOT[@]}" group add ops m1 m2 m3 >/dev/null
"${ROOT[@]}" export --out v2.clu >/dev/null
"$AGENT" upload v2.clu --server "$URL" >/dev/null

step "concurrent writes while litestream checkpoints"
rm -f failures
LOAD_PIDS=()
for m in m1 m2 m3; do
  (
    for i in $(seq 1 15); do
      echo "$m blob $i" > "data-$m-$i.txt"
      "$AGENT" --home "$m" put --group ops --id "load/$m/$i" "data-$m-$i.txt" >/dev/null 2>>failures \
        || echo "put load/$m/$i failed" >>failures
    done
  ) &
  LOAD_PIDS+=($!)
done
for p in "${LOAD_PIDS[@]}"; do wait "$p"; done
[ ! -s failures ] || fail "writes failed under litestream: $(cat failures)"
BLOBS=$("$SERVER" info --db data/server.db | awk '$1=="blobs"{print $2}')
expect_eq "$BLOBS" "45"

step "remove m3 (root) and m2 leaves (server-only state)"
"${ROOT[@]}" group remove ops m3 >/dev/null
"${ROOT[@]}" export --out v3.clu >/dev/null
"$AGENT" upload v3.clu --server "$URL" >/dev/null
"$AGENT" --home m2 leave ops >/dev/null
expect_fail_with "404" "$AGENT" --home m3 get --group ops load/m1/1
expect_fail_with "404" "$AGENT" --home m2 get --group ops load/m1/1

step "final sync, then stop"
stop "$LS_PID"; LS_PID=""
"$LITESTREAM" replicate -once -config litestream.yml >>litestream.log 2>&1
stop "$SERVER_PID"; SERVER_PID=""
[ -z "$(find replica -name '*nonce*' -o -name '*kfrag*')" ] || fail "a local-only database was replicated"

! grep -q "level=ERROR" litestream.log || fail "litestream logged errors"

step "restore"
"$LITESTREAM" restore -o restored/server.db "file://$WORK/replica" >>litestream.log 2>&1
INFO="$("$SERVER" info --db restored/server.db)"
echo "$INFO"
expect_eq "$(echo "$INFO" | awk '$1=="manifest_version"{print $2}')" "3"
expect_eq "$(echo "$INFO" | awk '$1=="blobs"{print $2}')" "45"
TABLES=$(sqlite3 restored/server.db "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('nonces','kfrags')")
expect_eq "$TABLES" ""

step "root recovers every blob from the restored database"
"${ROOT[@]}" recover --db restored/server.db --out recovered >/dev/null
expect_eq "$(find recovered -name '*.bin' | wc -l | tr -d ' ')" "45"
cmp data-m3-7.txt recovered/ops/load/m3/7.bin || fail "recovered content differs"

step "server on the restored database: no kfrags until the root reissues them"
start_server restored/server.db
expect_eq "$("$SERVER" info --db restored/server.db | awk '$1=="missing_kfrags"{print $2}')" "1"
expect_fail_with "404" "$AGENT" --home m1 get --group ops load/m3/15
"${ROOT[@]}" reissue-kfrags --out reissue.clk >/dev/null
IMPORT=("$SERVER" import-kfrags reissue.clk --db restored/server.db --root-pub root.pub)
expect_fail_with "stop the server first" "${IMPORT[@]}"
stop "$SERVER_PID"; SERVER_PID=""
OUT="$("${IMPORT[@]}")"
start_server restored/server.db
case "$OUT" in *"stored 1 kfrag(s), skipped 1"*) ;; *) fail "unexpected reissue result: $OUT" ;; esac
expect_eq "$("$AGENT" --home m1 get --group ops load/m3/15)" "m3 blob 15"
expect_fail_with "404" "$AGENT" --home m3 get --group ops load/m1/1
expect_fail_with "404" "$AGENT" --home m2 get --group ops load/m1/1
"${ROOT[@]}" group add ops m4 >/dev/null
"${ROOT[@]}" export --out v4.clu >/dev/null
"$AGENT" upload v4.clu --server "$URL" >/dev/null
expect_eq "$("$AGENT" --home m4 get --group ops load/m2/3)" "m2 blob 3"

printf '\nLitestream check passed\n'
