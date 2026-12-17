# Testing

cipherloop has three test layers. Each one is fast enough to run on every change.

| Layer | Where | What it covers | Run |
|---|---|---|---|
| Unit | `#[cfg(test)]` modules in each crate | encodings, crypto wrappers, certificates, manifest rules, blob sealing, root state | `cargo test --workspace --lib --bins` |
| End-to-end (in-process) | `crates/cipherloop-agent/tests/e2e/` | agents ↔ HTTP ↔ server ↔ SQLite, with the root library as the authority | `cargo e2e` |
| CLI smoke | `scripts/e2e-cli.sh` | the real binaries, argument parsing, file formats, process boundaries | `scripts/e2e-cli.sh` |
| Backup (Litestream) | `scripts/litestream-check.sh` | replication under load, restore, recovery and serving from a restored database | `LITESTREAM=… scripts/litestream-check.sh` (skips without Litestream) |

`cargo test --workspace` runs the first two. CI (`.github/workflows/ci.yml`) runs all four
(installing a pinned Litestream for the last), plus `cargo fmt --check` and `cargo clippy -D warnings`.

## End-to-end suite

### Layout

One test binary (`tests/e2e/main.rs`), so linking happens once. There's one module per area:

| Module | Covers |
|---|---|
| `harness.rs` | the `World` fixture and helpers (no tests) |
| `sharing.rs` | member reads, non-member denial, empty and binary payloads, payload limit, history on, off and toggled, list paging |
| `revocation.rs` | removal (old and new blobs), kfrag erased from disk, stolen database + removed key, leave (immediate and sticky), revoke, re-add |
| `blob_ids.rs` | per-group uniqueness, 409 without overwrite, path-like ids, invalid ids, non-member probing, concurrent uploads of one id |
| `integrity.rs` | server-side tampering (payload, capsule, rename, certificate swap), stale or tampered update packages, per-group rollback |
| `disclosure.rs` | `/v1/me` shows only the caller's groups; no manifest or leaves endpoint |
| `auth.rs` | request signatures: skew window, nonce replay, path and body binding, unknown machines |
| `recovery.rs` | offline recovery from an export or a database copy, tamper reporting, output path safety, rebuilding a lost root state from the master root seed |
| `storage.rs` | kfrags and nonces kept out of `server.db` (no kfrag bytes ever in the backed-up file), replay protection via the nonce database, WAL checkpointing in default versus Litestream mode, kfrag reissue via `import-kfrags` (current members only; older, forged or unsigned reissue refused; refused while the server runs), re-uploading the current package after a failed kfrag step, `info` |
| `keys.rs` | a machine whose `keys.json` is encrypted with age (a native key stands in for a YubiKey) reads and writes as usual, and can't load without its identity |
| `tls.rs` | built-in HTTPS (`World::tls`): agents with `--insecure-skip-tls-verify` work with a self-signed certificate and others refuse it, the setting is stored by `init`, certificate reload (and a failed reload keeping the current certificate), bad certificate or key files |

Key-file details (no seeds on disk after an age `init`, layer combinations, `keys protect`, the
lockout guard, legacy formats) are unit tests in `crates/cipherloop-agent/src/keyfile.rs`. The
YubiKey plugin path itself needs hardware; see the manual checklist in
[`agent-architecture.md`](agent-architecture.md#12-tests).

### The `World` fixture

Each test builds its own world. It has an in-process server on a random port, a temporary SQLite
database, a fresh root, and agents with their own home directories. Nothing is shared between
tests, so they run in parallel and in any order.

```rust
#[tokio::test(flavor = "multi_thread")]
async fn removed_member_loses_access() {
    // Enrolls m1..m3, creates `ops` (history off) and publishes one update.
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2", "m3"])]).await;
    let id = w.agent("m1").put("ops", "doc", b"x").await.unwrap();

    w.remove("ops", &["m3"]).await;            // root exports, admin uploads
    assert_http!(w.agent("m3").get("ops", &id).await, StatusCode::NOT_FOUND);
}
```

| Helper | Purpose |
|---|---|
| `World::new()`, `with_groups(..)`, `with_max_payload(n)` | build a world |
| `w.add / remove / revoke / publish` | root changes, exported and uploaded in one step |
| `w.agent(id)` | an agent with a persistent home (rollback anchors survive reloads) |
| `w.seal_as(id, group, blob_id, data)`, `w.resign(id, &mut blob)` | build forged or modified blobs that bypass the agent |
| `w.raw(id, method, path, body)`, `raw_get`, `raw_put_blob` | signed requests that bypass the agent |
| `w.db()`, `w.db_bytes()`, `w.snapshot_db(path)` | inspect or tamper with the server database like a compromised server or a thief |
| `w.set_agent_server(id, url)` | point an agent at another (for example stale) server |
| `assert_http!(result, StatusCode::X)` | the call failed with this HTTP status |
| `client_rejected(result)` | the server answered, but the agent refused the data (verification failure, not HTTP) |

### Conventions

- **One behaviour per test,** named as a sentence: `duplicate_id_in_a_group_conflicts_and_never_overwrites`.
- **Positive controls for negative claims.** For example, the stolen-database attack must
  succeed with a member's key before we trust that it fails with a removed member's key, and a
  kfrag must be on disk before we check that it's gone.
- **Assert the reason, not just failure.** Use `assert_http!` for server decisions and
  `client_rejected` for client-side detection, so a test can't pass because of an unrelated
  error.
- **No sleeps or wall-clock waits.** Everything is awaited, and ports are chosen by the OS.
- **Fast primitives.** The root needs no passphrase KDF in tests, and the server uses a small
  payload limit only where a test needs it.

### Reliability and speed

- The whole suite (52 tests) runs in about a second on a laptop and is stable across repeated
  runs (`for i in $(seq 10); do cargo e2e -q; done`).
- The suite was checked against deliberate regressions: keeping removed members' kfrags,
  ignoring the history rule, and skipping sender-certificate checks each made the targeted
  tests fail.

### Adding a test

1. Pick the module for the area, or add one to `main.rs`.
2. Build the smallest world that shows the behaviour with `World::with_groups`.
3. Assert the specific outcome with `assert_http!`, `client_rejected` or exact plaintext.
4. For security properties, add a positive control.
5. Run `cargo e2e <test_name>`.

## CLI smoke test

`scripts/e2e-cli.sh` builds the binaries and drives a full ceremony in a temporary directory:
master root seed generation with dice (too few rolls, no overwrite, checking a copy against
`root.pub`, conflicting options), root init from that seed, server start on a free port, enroll three machines, group setup, put/get, a duplicate
id (409), an invalid id, leave, server leave export, root apply-leaves, a stale package (409),
the local kfrag database (lost, then reissued by the root), recovery from an export and from
the database, and a lost root state (master root seed check, restore from the seed and a database
copy, recovery and a new member afterwards), and built-in HTTPS with an openssl self-signed
certificate (refused without a certificate or `--allow-plain-http`, refused by verifying
agents, `--insecure-skip-tls-verify` for `init` and `upload`, reload on SIGHUP including a
broken file). It fails on the first unexpected result and
prints the server log.

`BIN_DIR=target/release scripts/e2e-cli.sh` tests prebuilt release binaries instead.

## Litestream check

`scripts/litestream-check.sh` exercises the backup path with the real Litestream binary and a
local file replica. See [`backup.md`](backup.md#verification) for what it checks.

The script's write load is modest, so it doesn't by itself prove the busy timeout is needed.
That was measured separately: under Litestream with a tight insert loop, 36% of writes failed
with no busy timeout and none failed with 5 s.
