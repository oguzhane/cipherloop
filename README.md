# cipherloop

**End-to-end encrypted data sharing for groups of machines, with membership controlled by an
air-gapped root and a server that never holds a secret key.**

A machine encrypts data for a group, and any current member of that group can decrypt it. When a
member leaves or is removed, it immediately loses access to everything in the group, including
data stored before it left, and nothing has to be re-encrypted. If everything else is lost, the
offline root can still recover every blob.

## How it works

```mermaid
flowchart LR
  Root["Air-gapped root<br/>master root seed → all root keys"] -->|"signed manifest + per-member kfrags (USB)"| Server
  M1["Machine m1"] -->|"encrypt with the group public key"| Server["Server<br/>ciphertext + kfrags only"]
  Server -->|"re-encrypt for m2 (cfrag)"| M2["Machine m2<br/>decrypts with its own key"]
```

1. **Root.** Defines groups and members in a signed, hash-chained **manifest**, which only the
   server receives. Each group has a key pair; the secret half never leaves the root. For every
   member, the root issues a **kfrag**, a re-encryption key that lets the server convert that
   group's data for that one machine, plus a **membership certificate**.
2. **Sender.** Fetches root-signed certificates for **its own** groups only. It encrypts each blob
   with a fresh random key, locks that key to the **group public key** using
   [Umbral proxy re-encryption](https://github.com/nucypher/umbral-doc), attaches its membership
   certificate, signs the blob and uploads it.
3. **Server.** When a member asks for a blob, converts the blob's capsule with that member's
   kfrag into a **cfrag**. The server can't decrypt anything itself.
4. **Reader.** Verifies its group certificate, the sender's membership certificate and
   signature, and the cfrag, then decrypts with its own key. It needs no directory of other
   machines.
5. **Removal.** The server deletes the member's kfrag. Stored blobs stay untouched, and the
   removed machine can no longer decrypt any of them.

## Guarantees

| | |
|---|---|
| Server never sees a secret key | It stores public keys, kfrags, capsules and ciphertext only |
| Any member can decrypt any group blob | The sender only needs the group public key |
| One key per blob | A leaked data key exposes a single blob |
| No group secret on members | Members hold only their own keys |
| Minimal disclosure | A machine sees only its own groups; never other groups, member lists or the full manifest |
| Clean removal and leave | The kfrag is deleted; old blobs become unreadable for that machine; nothing is re-encrypted |
| Sender-chosen ids | Any path-like id such as `reports/2026/q4.pdf`, unique within its group; a duplicate gets 409 and nothing is ever overwritten |
| Per-group history control | Newcomers can read older blobs only if the group allows it |
| Tamper and rollback detection | Signed blobs with root-signed sender certificates, root-signed group certificates with per-group rollback checks, verified cfrags |
| Disaster recovery | The root decrypts any blob offline, with no server or member needed. One master root seed, backed up once, covers every group |

**What you trust the server for:** deleting kfrags, enforcing membership, and staying available.
See the [security model](docs/spec.md#7-security-model) for the full list.

## Components

| Crate | Binary | Runs on | Role |
|---|---|---|---|
| `cipherloop-core` | – | – | shared types, canonical encoding, crypto, verification |
| `cipherloop-root` | `cipherloop-root` | air-gapped host | enroll machines, manage groups, sign updates, recover blobs |
| `cipherloop-server` | `cipherloop-server` | server host | HTTP API (axum + SQLite), proxy re-encryption, blob export |
| `cipherloop-agent` | `cipherloop-agent` | each machine | keys, put / get / ls / leave, manifest verification |

## Build

```sh
cargo build --release
cargo test --workspace        # unit + in-process end-to-end tests
cargo e2e                     # end-to-end suite only (~1 s)
scripts/e2e-cli.sh            # smoke test of the real binaries
```

Prebuilt binaries (Linux x86_64 and arm64, macOS arm64): run the **Build** workflow from the
GitHub Actions tab (*Run workflow*), then download the `.tar.gz` artifacts from the run page.

## Quickstart

```sh
# air-gapped root
cipherloop-root master-seed generate --extra-entropy dice --out seed.txt   # seed + root.pub; type 100 dice rolls
cipherloop-root master-seed check --root-pub root.pub                      # verify your written copy
cipherloop-root init --master-seed-file seed.txt   # creates root.clr (encrypted) from the seed
# (or just `cipherloop-root init`, which generates and prints a seed in one step)
cipherloop-root export --out v1.clu                # genesis manifest

# server host (HTTPS; or --allow-plain-http behind a TLS-terminating proxy)
cipherloop-server serve --root-pub root.pub --db cipherloop.db --bind 0.0.0.0:8443 \
  --tls-cert cert.pem --tls-key key.pem
cipherloop-agent upload v1.clu --server https://server.example:8443

# each machine: generate keys, carry enroll-<id>.req to the root (USB)
cipherloop-agent init --id m1 --server https://server.example --root-pub root.pub
#   optional: --age-identity yubikey.txt  (keys encrypted to a YubiKey; see Operating notes)

# root: enroll (compare fingerprints), create a group, publish
cipherloop-root machine enroll enroll-m1.req
cipherloop-root group create ops --share-history
cipherloop-root group add ops m1 m2
cipherloop-root export --out v2.clu                # then: cipherloop-agent upload v2.clu --server …

# machines
cipherloop-agent put --group ops --id reports/2026/q4.pdf report.pdf   # id chosen by the sender
cipherloop-agent get --group ops reports/2026/q4.pdf -o report.pdf     # on any member of ops
```

## Lifecycle

| Task | Commands |
|---|---|
| Remove a member | `cipherloop-root group remove ops m2`, then `export` and upload |
| Revoke a machine everywhere | `cipherloop-root machine revoke m2`, then `export` and upload |
| Leave a group (by the member) | `cipherloop-agent leave ops` (immediate). Later, on the server host: `cipherloop-server leaves --out leaves.json`, then `cipherloop-root group apply-leaves leaves.json`, then `export` |
| Change history sharing | `cipherloop-root group set-history ops on\|off`, then `export` and upload |
| Lost kfrag database (for example after a restore) | `cipherloop-root reissue-kfrags --out reissue.clk`; on the server host, with the server stopped, `cipherloop-server import-kfrags reissue.clk --db … --root-pub root.pub` |
| Lost root state (`root.clr` or its passphrase) | `cipherloop-root restore --db <copy of server db> --root-pub root.pub` (or `--package <newest update package>`); enter the master root seed and a new passphrase |
| Disaster recovery | `cipherloop-server export --out blobs.clx`, then `cipherloop-root recover --in blobs.clx --out recovered/` (or `recover --db <copy of server db>`), which writes `recovered/<group>/<id>.bin` |

## Operating notes

- **TLS:** `cipherloop-server serve --tls-cert cert.pem --tls-key key.pem` serves HTTPS
  (PEM files; the certificate must be X.509 v3). `kill -HUP` reloads both files, for example
  after a renewal; if the new files are broken the server logs an error and keeps the current
  certificate. Behind a TLS-terminating proxy, pass `--allow-plain-http` instead: the server
  refuses to start with neither.
- **Self-signed server certificate:** agents verify the server certificate against the
  platform trust store. `cipherloop-agent init --insecure-skip-tls-verify` (stored in the
  agent's state) and `upload --insecure-skip-tls-verify` accept any certificate instead.
  Traffic stays encrypted, but anyone on the network path can impersonate the server. They
  still can't read blobs or forge requests (both are end-to-end protected), but they can see
  metadata and drop or delay traffic.
- **Root secrets:** every root key (root signing key, kfrag signing key, one group key per
  group) is derived from the **master root seed**, made by `master-seed generate` or `init`
  (optionally mixing in your own dice rolls with `--extra-entropy dice`). Write it down and
  keep at least two offline copies; this single backup also covers groups created later.
  `cipherloop-root master-seed check` verifies a copy, and `master-seed show` prints it again.
  `root.clr` is an encrypted working copy that `cipherloop-root restore` can rebuild. Anyone with
  the seed can read every blob, and losing both the seed and `root.clr` makes recovery
  impossible.
- **Machine keys:** encrypt them at rest with a YubiKey: create an age identity with
  `age-plugin-yubikey --generate` and pass it to `init --age-identity FILE` (or run
  `cipherloop-agent keys protect --age-identity FILE` on an existing machine). The keys are
  encrypted in memory and only ciphertext is written. Add a backup YubiKey with
  `--age-recipient`, and/or set `CIPHERLOOP_AGENT_PASSPHRASE` at `init` for a second layer.
  Unattended machines can give the PIN in `CIPHERLOOP_AGENT_PIN`. See
  [protecting keys with a YubiKey](docs/agent-architecture.md#41-protecting-keys-with-a-yubikey-age).
- **Server backups:** back up only `server.db` (blobs and non-secret state) with Litestream, and
  run the server with `--litestream`. Kfrags (`server-kfrags.db`) and nonces
  (`server-nonces.db`) are local-only and never backed up, so a backup can't decrypt anything.
  After a restore, the root reissues kfrags (`cipherloop-root reissue-kfrags`). See
  [`docs/backup.md`](docs/backup.md).
- **Blob ids are metadata:** the server sees them in plaintext, so don't put secrets in ids.
- **Clocks:** machines must be within ±5 minutes of the server (request signatures).
- **Status:** this is a reference implementation. Get an independent cryptographic review before
  production use.

## Documentation

| Document | Contents |
|---|---|
| [`docs/spec.md`](docs/spec.md) | protocol, data formats, flows, security model |
| [`docs/core-architecture.md`](docs/core-architecture.md) | core crate design, every cryptographic term, glossary |
| [`docs/server-architecture.md`](docs/server-architecture.md) | server internals, storage, wire format |
| [`docs/agent-architecture.md`](docs/agent-architecture.md) | machine agent: keys, verification, operations, CLI |
| [`docs/backup.md`](docs/backup.md) | Litestream backups: the three databases, what is replicated, settings, restore runbook with kfrag reissue |
| [`docs/testing.md`](docs/testing.md) | test layers, the end-to-end harness, conventions, CLI smoke test |
