#!/usr/bin/env bash
# CLI smoke test: drives the real binaries (root, server, agent) through a full ceremony.
# Complements the in-process suite (crates/cipherloop-agent/tests/e2e) by covering argument
# parsing, file formats and process boundaries.
#
# Usage: scripts/e2e-cli.sh            (builds debug binaries first)
#        BIN_DIR=target/release scripts/e2e-cli.sh   (use prebuilt binaries)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "${BIN_DIR:-}" ]; then
  cargo build --quiet --workspace --manifest-path "$ROOT_DIR/Cargo.toml"
  BIN_DIR="$ROOT_DIR/target/debug"
fi
BIN_DIR="$(cd "$BIN_DIR" && pwd)"
PORT="${PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')}"
URL="http://127.0.0.1:$PORT"
HTTPS_URL="https://127.0.0.1:$PORT"

WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
cd "$WORK"

AGENT="$BIN_DIR/cipherloop-agent"
SERVER="$BIN_DIR/cipherloop-server"
echo "smoke test passphrase" > pass
ROOT=("$BIN_DIR/cipherloop-root" --state root.clr --passphrase-file pass --insecure-fast-kdf)

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; [ -f server.log ] && sed 's/^/  server: /' server.log >&2; exit 1; }
expect_fail() { if "$@" >out.txt 2>&1; then fail "expected failure: $*"; fi; cat out.txt; }
# expect_fail_with PATTERN CMD...: the command must fail and its output must contain PATTERN.
expect_fail_with() {
  local pattern="$1"; shift
  local out; out="$(expect_fail "$@")"
  case "$out" in *"$pattern"*) echo "$out" ;; *) fail "expected '$pattern' from: $* (got: $out)" ;; esac
}
expect_out() {
  local pattern="$1"; shift
  local out; out="$("$@")"
  case "$out" in *"$pattern"*) echo "$out" ;; *) fail "expected '$pattern' from: $* (got: $out)" ;; esac
}
expect_eq() { [ "$1" = "$2" ] || fail "expected '$2', got '$1'"; }
start_server() {
  "$SERVER" serve --bind "127.0.0.1:$PORT" --db server.db --root-pub root.pub --allow-plain-http \
    >>server.log 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do curl -fs "$URL/v1/health" >/dev/null 2>&1 && return; sleep 0.1; done
  fail "server did not start"
}
start_tls_server() {
  "$SERVER" serve --bind "127.0.0.1:$PORT" --db server.db --root-pub root.pub \
    --tls-cert tls.pem --tls-key tls.key >>server.log 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do curl -kfs "$HTTPS_URL/v1/health" >/dev/null 2>&1 && return; sleep 0.1; done
  fail "TLS server did not start"
}
# Self-signed certificate and key in tls.pem / tls.key.
make_cert() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" \
    -keyout tls.key -out tls.pem 2>/dev/null
}
served_fingerprint() {
  openssl s_client -connect "127.0.0.1:$PORT" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
}
file_fingerprint() { openssl x509 -in tls.pem -noout -fingerprint -sha256; }
stop_server() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
}

step "root: generate the master root seed (with dice), check it, init and genesis"
DICE="$(for _ in $(seq 1 100); do printf '%s ' $((RANDOM % 6 + 1)); done)"
expect_fail_with "at least 100 dice rolls" \
  "${ROOT[@]}" master-seed generate --extra-entropy dice --root-pub-out short.pub <<<"1 2 3"
[ ! -e short.pub ] || fail "a failed generate must not write files"
printf '%s\n\n' "$DICE" | "${ROOT[@]}" master-seed generate --extra-entropy dice --out seed.txt >/dev/null
expect_fail_with "already exists" "${ROOT[@]}" master-seed generate --out seed.txt --root-pub-out other.pub
expect_out "copy produces root public key" \
  "${ROOT[@]}" master-seed check --master-seed-file seed.txt --root-pub root.pub
echo "$(printf 'ab%.0s' $(seq 1 32))" > wrong-seed.txt
expect_fail_with "does NOT produce the root public key" \
  "${ROOT[@]}" master-seed check --master-seed-file wrong-seed.txt --root-pub root.pub
expect_fail_with "cannot be used with" \
  "${ROOT[@]}" init --master-seed-file seed.txt --extra-entropy dice
cp root.pub generated.pub
"${ROOT[@]}" init --master-seed-file seed.txt >/dev/null
cmp root.pub generated.pub || fail "init must produce the root public key that generate printed"
expect_out "copy matches" "${ROOT[@]}" master-seed check --master-seed-file seed.txt
expect_fail_with "NOT the master root seed" "${ROOT[@]}" master-seed check --master-seed-file wrong-seed.txt
"${ROOT[@]}" export --out v1.clu

step "server: start on $URL"
start_server
"$AGENT" upload v1.clu --server "$URL"

step "machines: init and enroll"
for m in m1 m2 m3; do
  "$AGENT" --home "$m" init --id "$m" --server "$URL" --root-pub root.pub --out "enroll-$m.req" >/dev/null
  "${ROOT[@]}" machine enroll "enroll-$m.req" --yes >/dev/null
done
"${ROOT[@]}" group create ops --share-history
"${ROOT[@]}" group add ops m1 m2
"${ROOT[@]}" export --out v2.clu
"$AGENT" upload v2.clu --server "$URL"
expect_eq "$("$AGENT" --home m1 groups | cut -f1)" "ops"
expect_eq "$("$AGENT" --home m3 groups)" ""

step "put / get"
printf 'quarterly numbers\n' > q4.txt
expect_eq "$("$AGENT" --home m1 put --group ops --id reports/q4.txt q4.txt)" "reports/q4.txt"
"$AGENT" --home m2 get --group ops reports/q4.txt -o got.txt
cmp q4.txt got.txt || fail "decrypted content differs"
expect_eq "$("$AGENT" --home m2 ls --group ops | cut -f2)" "reports/q4.txt"
expect_fail_with "404" "$AGENT" --home m3 get --group ops reports/q4.txt
expect_fail_with "409" "$AGENT" --home m2 put --group ops --id reports/q4.txt q4.txt
expect_fail_with "invalid blob id" "$AGENT" --home m1 put --group ops --id 'bad//id' q4.txt

step "leave"
"$AGENT" --home m2 leave ops
expect_fail_with "404" "$AGENT" --home m2 get --group ops reports/q4.txt
"$SERVER" leaves --db server.db --out leaves.json
expect_out "ops m2 removed" "${ROOT[@]}" group apply-leaves leaves.json
"${ROOT[@]}" export --out v3.clu
"$AGENT" upload v3.clu --server "$URL"
expect_fail_with "409" "$AGENT" upload v2.clu --server "$URL"

step "local key database and kfrag reissue"
expect_eq "$(sqlite3 server.db "SELECT count(*) FROM sqlite_master WHERE name IN ('kfrags','nonces')")" "0"
expect_eq "$("$SERVER" info --db server.db | awk '$1=="kfrags"{print $2}')" "1"
sqlite3 server-kfrags.db "DELETE FROM kfrags"
expect_fail_with "404" "$AGENT" --home m1 get --group ops reports/q4.txt
"${ROOT[@]}" reissue-kfrags --out reissue.clk >/dev/null
expect_fail_with "stop the server first" "$SERVER" import-kfrags reissue.clk --db server.db --root-pub root.pub
stop_server
expect_out "stored 1 kfrag(s)" "$SERVER" import-kfrags reissue.clk --db server.db --root-pub root.pub
start_server
"$AGENT" --home m1 get --group ops reports/q4.txt -o got2.txt
cmp q4.txt got2.txt || fail "content differs after reissue"

step "disaster recovery"
"$SERVER" export --db server.db --out blobs.clx
"${ROOT[@]}" recover --in blobs.clx --out recovered
cmp q4.txt recovered/ops/reports/q4.txt.bin || fail "recovered content differs"
"${ROOT[@]}" recover --db server.db --group ops --out recovered-db
cmp q4.txt recovered-db/ops/reports/q4.txt.bin || fail "recovered (db) content differs"

step "lost root state: restore from the master root seed"
sqlite3 server.db ".backup server-copy.db"
mv root.clr root.clr.lost
expect_fail_with "does not verify with this master root seed" \
  "${ROOT[@]}" restore --db server-copy.db --master-seed-file wrong-seed.txt
expect_out "from manifest v3" \
  "${ROOT[@]}" restore --db server-copy.db --master-seed-file seed.txt --root-pub root.pub
expect_fail_with "already exists" "${ROOT[@]}" restore --package v3.clu --master-seed-file seed.txt
"${ROOT[@]}" recover --db server-copy.db --out recovered-restored
cmp q4.txt recovered-restored/ops/reports/q4.txt.bin || fail "content differs after restore"
"${ROOT[@]}" group add ops m3
"${ROOT[@]}" export --out v4.clu
"$AGENT" upload v4.clu --server "$URL"
"$AGENT" --home m3 get --group ops reports/q4.txt -o got3.txt
cmp q4.txt got3.txt || fail "new member after restore cannot read"

step "https: built-in TLS with a self-signed certificate"
stop_server
expect_fail_with "no TLS certificate" "$SERVER" serve --bind "127.0.0.1:$PORT" --db server.db --root-pub root.pub
make_cert
start_tls_server
"$AGENT" --home t1 init --id t1 --server "$HTTPS_URL" --root-pub root.pub --out enroll-t1.req \
  --insecure-skip-tls-verify >/dev/null
"${ROOT[@]}" machine enroll enroll-t1.req --yes >/dev/null
"${ROOT[@]}" group add ops t1
"${ROOT[@]}" export --out v5.clu
expect_fail_with "certificate" "$AGENT" upload v5.clu --server "$HTTPS_URL"
"$AGENT" upload v5.clu --server "$HTTPS_URL" --insecure-skip-tls-verify
"$AGENT" --home t1 get --group ops reports/q4.txt -o got4.txt
cmp q4.txt got4.txt || fail "content differs over https"
"$AGENT" --home t2 init --id t2 --server "$HTTPS_URL" --root-pub root.pub --out enroll-t2.req >/dev/null
expect_fail_with "certificate" "$AGENT" --home t2 groups

step "https: certificate reload on SIGHUP"
expect_eq "$(served_fingerprint)" "$(file_fingerprint)"
make_cert
kill -HUP "$SERVER_PID"
for _ in $(seq 1 50); do [ "$(served_fingerprint)" = "$(file_fingerprint)" ] && break; sleep 0.1; done
expect_eq "$(served_fingerprint)" "$(file_fingerprint)"
RENEWED="$(file_fingerprint)"
echo garbage > tls.pem
kill -HUP "$SERVER_PID"
for _ in $(seq 1 50); do grep -q "reload failed" server.log && break; sleep 0.1; done
grep -q "reload failed" server.log || fail "a broken certificate must be reported"
expect_eq "$(served_fingerprint)" "$RENEWED"
"$AGENT" --home t1 get --group ops reports/q4.txt -o got5.txt
cmp q4.txt got5.txt || fail "content differs after the reload"

printf '\nCLI smoke test passed\n'
