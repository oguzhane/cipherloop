# cipherloop-agent architecture

`cipherloop-agent` runs on every machine. It owns the machine's **static secret keys**, verifies
everything the server returns against the pinned root key, and performs encryption and
decryption locally.

**What the agent does:**
- Encrypts data for a group before anything leaves the machine.
- Decrypts blobs using the server's re-encryption output (cfrag) and its own key.
- Never trusts the server for authenticity: manifests, senders and cfrags are all verified
  locally.
- Detects manifest rollback and forks by remembering the last manifest it verified.
- Sends Ed25519-signed requests, so the server knows which machine is calling.

It's both a **library** (`Agent`, used by the end-to-end tests and embeddable in other Rust
programs) and a **CLI** (`cipherloop-agent`).

See [`spec.md`](spec.md) for the protocol, [`core-architecture.md`](core-architecture.md) for the
shared types and crypto, and [`server-architecture.md`](server-architecture.md) for the other side
of every request.

## Contents

1. [Overview](#1-overview)
2. [Code layout](#2-code-layout)
3. [Identity and keys](#3-identity-and-keys)
4. [Local state and files](#4-local-state-and-files)
5. [The `Agent` type](#5-the-agent-type)
6. [Transport: signed requests and errors](#6-transport-signed-requests-and-errors)
7. [Manifest verification and rollback protection](#7-manifest-verification-and-rollback-protection)
8. [Operations](#8-operations)
9. [CLI](#9-cli)
10. [Security properties](#10-security-properties)
11. [Limits and trade-offs](#11-limits-and-trade-offs)
12. [Tests](#12-tests)

---

## 1. Overview

```mermaid
flowchart TB
  subgraph Machine["Machine"]
    CLI["cipherloop-agent CLI<br/>(main.rs)"]
    Lib["Agent library<br/>(lib.rs)"]
    Keys[("keys.json<br/>Identity seeds<br/>0600, optional passphrase")]
    State[("state.json<br/>server URL, pinned root key,<br/>last verified manifest")]
    CLI --> Lib
    Lib --> Keys
    Lib --> State
  end
  Core["cipherloop-core<br/>Blob, Manifest, request signing,<br/>Umbral, AES-GCM, Ed25519"]
  Lib --> Core
  Lib -->|"signed HTTP (reqwest)"| Server["cipherloop-server"]
  Root["Air-gapped root"] -.->|"root.pub (pinned at init)"| CLI
  CLI -.->|"enroll-&lt;id&gt;.req (USB)"| Root
```

| Responsibility | How |
|---|---|
| Hold the machine's identity | `Identity`: Ed25519 seed + Umbral seed, generated locally and never exported |
| Join the system | write a self-signed `EnrollRequest` and show its fingerprint |
| Know the current membership | `Agent::manifest()`: fetch, verify the chain from the last trusted version, persist |
| Encrypt | `Agent::put()`: `Blob::seal` with the group's public key, then upload |
| Decrypt | `Agent::get()`: download blob + cfrag, verify the sender and cfrag, `open_reencrypted` |
| Leave a group | `Agent::leave()`: send a signed `LeaveRequest` |
| Ship root packages | `upload_update()`: deliver a root `UpdatePackage` to the server |

---

## 2. Code layout

| File | Contents |
|---|---|
| `src/lib.rs` | `Identity`, `LocalState`, `HttpError`, `http_status`, `Opened`, `Agent`, `upload_update`, `write_private`, `parse_root_pub` |
| `src/main.rs` | the `cipherloop-agent` CLI (clap) built on the library |
| `tests/e2e.rs` | end-to-end tests: in-process server, root library, several agents |

**Dependencies:**
- **Protocol and crypto:** `cipherloop-core`.
- **HTTP and runtime:** `reqwest` (rustls, JSON), `tokio`.
- **Utilities:** `serde`/`serde_json`, `zeroize`, `clap`, `anyhow`, `hex`.
- **Tests only:** `cipherloop-root`, `cipherloop-server`, `axum`, `rusqlite`, `umbral-pre`, `tempfile`.

---

## 3. Identity and keys

```text
Identity {
  id: String,                       // machine id, e.g. "m1" ([a-z0-9][a-z0-9._-]{0,63})
  ed_seed: [u8; 32],                // → Ed25519 signing key (identity)
  umbral_seed: [u8; 32],            // → Umbral secret key, label "cipherloop/v1/machine"
}
```

| Key | Derived by | Used for |
|---|---|---|
| Ed25519 identity key | `Identity::ed_sk()` = `SigningKey::from_bytes(ed_seed)` | signing requests, blobs, enrollment and leave requests |
| Umbral receiving key | `Identity::umbral_sk()` = `umbral_sk_from_seed(umbral_seed, "cipherloop/v1/machine")` | target of this machine's kfrags; opening cfrags with `decrypt_reencrypted` |

- **Generation:** `Identity::generate(id)` validates the id and draws both seeds from the OS RNG.
- **Static keys:** they are created once and never rotated by the protocol. Group membership
  changes never require new machine keys.
- **Never exported:** the agent only ever shares public keys, through the enrollment request.
- **Zeroized:** `Identity` derives `Zeroize` and `ZeroizeOnDrop`, so seeds are wiped from memory
  when it's dropped.

**Enrollment request**
- `Identity::enroll_request()` builds an `EnrollRequest`: id, Ed25519 public key and Umbral
  public key, **self-signed** with the Ed25519 key.
- Its `fingerprint()` (for example `fe22-e610-07c6-8d7a-eaae`) is printed on the machine and on
  the root, so the operator can confirm the USB-carried file wasn't swapped.

---

## 4. Local state and files

The agent's home directory defaults to `~/.cipherloop`; override it with `--home` or
`CIPHERLOOP_HOME`. `init` creates it with mode `0700`.

| File | Contents | Protection |
|---|---|---|
| `keys.json` | the `Identity` (id + two seeds) as JSON, or a `SealedFile` containing it | mode `0600`; if `CIPHERLOOP_AGENT_PASSPHRASE` is set at `init`, sealed with Argon2id (64 MiB, t=3) + AES-256-GCM |
| `state.json` | `LocalState { server, root_pk, last_manifest }` | mode `0600`; no secrets, but its integrity matters (it holds the rollback anchor) |
| `enroll-<id>.req` | the enrollment request (public keys + self-signature) | public; written to the current directory or `--out` |

- **Atomic writes:** every write goes through `write_private`, which writes a `.tmp` file with
  mode `0600`, `fsync`s it, then renames it over the target. A crash never leaves a half-written
  key or state file.
- **Load:** `Agent::load(home, pass)` tries to parse `keys.json` as a `SealedFile` first. If that
  works, a passphrase is required; otherwise the file is read as a plaintext `Identity`.

---

## 5. The `Agent` type

```text
Agent {
  identity: Identity,
  server: String,                 // base URL, trailing '/' removed
  root_pk: [u8; 32],              // pinned Ed25519 root public key
  home: Option<PathBuf>,          // None = in-memory agent (nothing persisted)
  last: Mutex<Option<Manifest>>,  // last verified manifest (rollback anchor)
  http: reqwest::Client,
}
```

| Constructor | Use |
|---|---|
| `Agent::init(home, id, server, root_pk, pass)` | first run: refuses if `keys.json` already exists; generates the identity, writes `keys.json` and `state.json` |
| `Agent::load(home, pass)` | every later run: reads keys and state |
| `Agent::new(identity, server, root_pk)` | in-memory agent for tests or embedding; state isn't persisted |

**Public methods:**
- `identity()`, `id()`
- `manifest()`, `put(group, data)`, `get(blob_id)`, `list(group, after, limit)`
- `leave(group)`, `leaves()`

All network methods are `async`.

---

## 6. Transport: signed requests and errors

```mermaid
sequenceDiagram
  participant A as Agent::send
  participant C as cipherloop-core::request
  participant S as Server
  A->>C: sign(id, ed_sk, METHOD, path+query, body, now)
  C-->>A: x-cl-machine, x-cl-ts, x-cl-nonce (random), x-cl-sig
  A->>S: HTTP request + headers (+ JSON body)
  S-->>A: response
  A->>A: check(): 2xx → Ok, otherwise HttpError{status, message}
```

- **Every authenticated call goes through `send`.** The signature covers the method, exact path
  and query string, body hash, timestamp and a fresh random nonce. The server rejects requests
  more than ±300 s from its clock, or with a reused nonce.
- **Errors:** `check()` turns any non-2xx response into `HttpError { status, message }`, where
  the message is the server's `{"error": …}` body. Callers can branch on status with
  `http_status(&err)`; for example, the tests expect 404 for a removed member.
- **Admin upload:** `upload_update(server, pkg)` posts a root `UpdatePackage` **without** request
  signing. The package authenticates itself with the root signature. Any machine, or an admin
  workstation with no identity at all, can deliver it.
- **TLS:** the client supports HTTPS (rustls) and should point at the TLS proxy in front of the
  server.

---

## 7. Manifest verification and rollback protection

The manifest tells the agent each group's public key, the members, every machine's public keys
and the root signer key used to verify cfrags. The agent never uses a manifest it hasn't
verified.

```mermaid
flowchart TD
  F["GET /v1/manifest → latest"] --> Q{"last verified (L) exists?"}
  Q -->|no| G["start = 1 (verify from genesis)"]
  Q -->|yes| V{"latest.version vs L.version"}
  V -->|"&lt; L"| RB["Error::Rollback"]
  V -->|"= L"| EQ{"same hash?"}
  EQ -->|no| FK["error: fork detected"]
  EQ -->|yes| OK1["use it"]
  V -->|"&gt; L"| N["start = L.version + 1"]
  G --> FETCH
  N --> FETCH["GET /v1/manifest?version=v for v in start..latest"]
  FETCH --> VC["verify_chain(root_pk, L, chain)"]
  VC -->|fail| E["error: manifest verification failed"]
  VC -->|ok| SAVE["last = latest; write state.json"]
```

| Check | Prevents |
|---|---|
| Root signature on each link (pinned `root_pk`) | the server inventing members or keys |
| `prev_hash` chain and `version + 1` | inserting, reordering or dropping versions |
| Structural rules (`validate`) and succession rules (machine keys never change, revoked stays revoked, `gpk` never changes) | key substitution and resurrecting revoked machines |
| Version older than the anchor → `Rollback` | hiding a recent removal or key change by serving an older manifest |
| Same version, different hash → fork error | the server showing different histories to different machines |

**First run:** with no anchor, the agent verifies the full chain from genesis (v1). That's safe
because `root_pk` was pinned at `init` from the root's `root.pub`.

**Persistence:** the new head is written to `state.json` only after successful verification.
`put` and `get` call `manifest()` first, so every operation runs against a freshly verified
membership view.

---

## 8. Operations

### 8.1 Put (encrypt and upload)

```mermaid
sequenceDiagram
  participant App as caller
  participant A as Agent
  participant S as Server
  App->>A: put(group, data)
  A->>S: manifest() (verified)
  A->>A: group exists? self is member?
  A->>A: gpk = umbral_pk_from(group.gpk)
  A->>A: Blob::seal(id, ed_sk, group, gpk, data)
  Note over A: random blob_id, random DEK,<br/>capsule + enc_dek = umbral.encrypt(gpk, DEK),<br/>payload = AES-GCM(DEK, data, AAD), sign
  A->>S: POST /v1/blobs (signed)
  S-->>A: 201 {blob_id, seq}
  A-->>App: blob_id
```

- **The agent refuses** to encrypt for an unknown group or one it doesn't belong to. The server
  enforces the same rule independently and returns 403.
- **Fresh keys per blob:** each call creates a new DEK and capsule. The DEK lives in a
  `Zeroizing` buffer and never leaves the machine in the clear.
- **No member keys needed:** the sender uses only `gpk`.

### 8.2 Get (download, verify, decrypt)

```mermaid
sequenceDiagram
  participant App as caller
  participant A as Agent
  participant S as Server
  App->>A: get(blob_id)
  A->>S: manifest() (verified)
  A->>S: GET /v1/blobs/{id} (signed)
  S-->>A: {blob, seq, stored_at, cfrag}
  A->>A: blob.blob_id == requested id
  A->>A: sender known in manifest → verify_sender (hash + Ed25519)
  A->>A: gpk of blob.group, root signer key from manifest
  A->>A: open_reencrypted(umbral_sk, gpk, signer_vk, cfrag)
  Note over A: verify cfrag (capsule, signer, gpk, own pk)<br/>DEK = decrypt_reencrypted<br/>data = AES-GCM open with AAD
  A-->>App: Opened {blob_id, group, sender_id, seq, stored_at, data}
```

| Verification | Detects |
|---|---|
| `blob_id` matches the request | the server substituting another blob |
| sender listed in the verified manifest + `verify_sender` | forged blobs; a tampered capsule, enc_dek, nonce or payload |
| cfrag verification against the capsule, root signer, `gpk` and own public key | forged cfrags, or ones made for another member, capsule or group |
| AES-GCM with AAD `blob_id‖group‖sender_id` | a payload moved to another blob, group or sender |

The sender only needs to be **listed** in the manifest, so blobs from machines that were later
revoked stay readable. Revoked entries are kept as tombstones with their keys.

`Opened.data` is a `Zeroizing<Vec<u8>>`, so the plaintext is wiped when the caller drops it.

### 8.3 List

`list(group, after, limit)` calls `GET /v1/groups/{g}/blobs?after=&limit=` and returns `BlobMeta`
entries (id, sender, seq, stored_at, size). The server applies the membership and history rules.
Page through results by passing the last `seq` as `after`.

### 8.4 Leave

`leave(group)` builds `LeaveRequest::new(group, id, now, ed_sk)` and posts it to
`/v1/groups/{g}/leave`. The server deletes this machine's kfrag immediately, so the machine can no
longer read that group. The same signed request is later carried to the root.

### 8.5 Collect leave requests

`leaves()` fetches `GET /v1/leaves`. The CLI writes them to a file for the root's
`group apply-leaves`. The requests are signed by the leaving machines, so whoever carries them
can't forge or alter them.

---

## 9. CLI

```text
cipherloop-agent [--home DIR] <command>        (env CIPHERLOOP_HOME, default ~/.cipherloop)
```

| Command | Needs keys | What it does |
|---|---|---|
| `init --id ID --server URL --root-pub FILE [--out FILE]` | creates them | generate the identity, pin the root key, write `keys.json`, `state.json` and `enroll-<id>.req`, print the fingerprint |
| `enroll-request --out FILE` | yes | re-export the enrollment request |
| `fingerprint` | yes | print the id and key fingerprint |
| `put --group G FILE` | yes | encrypt a file (`-` for stdin) and upload; prints the blob id |
| `get BLOB_ID [-o FILE]` | yes | download and decrypt to a file (mode 0600) or stdout |
| `ls --group G [--after N] [--limit N]` | yes | list visible blobs: `seq  blob_id  sender  stored_at  size` |
| `leave G` | yes | leave a group (effective immediately) |
| `leaves --out FILE` | yes | export pending leave requests for the root |
| `manifest` | yes | verify and print the current manifest's version and groups |
| `upload PKG --server URL` | no | upload a root update package (admin) |

| Environment variable | Meaning |
|---|---|
| `CIPHERLOOP_HOME` | home directory |
| `CIPHERLOOP_AGENT_PASSPHRASE` | at `init`: encrypt `keys.json`; later: decrypt it |

**Typical first run**

```sh
cipherloop-agent init --id m1 --server https://server.example --root-pub root.pub
# carry enroll-m1.req to the root, which enrolls m1 and adds it to groups
cipherloop-agent manifest
id=$(cipherloop-agent put --group ops report.pdf)
cipherloop-agent get "$id" -o report.pdf
```

---

## 10. Security properties

| Threat | Outcome |
|---|---|
| Server reads stored data | Encryption happens on the machine; the server sees only capsules and ciphertext |
| Server forges a member, group key or machine key | Rejected: manifests must chain to the pinned root key |
| Server serves an older manifest (to hide a removal) | `Error::Rollback` |
| Server shows a different history (fork) | Same-version hash mismatch is detected |
| Server substitutes or tampers with a blob | `blob_id` check, sender signature, AAD |
| Server returns a forged or misdirected cfrag | cfrag verification fails |
| Network attacker replays a request | Rejected by the server (nonce + timestamp) |
| Disk theft of the machine | Exposes the identity, unless `keys.json` is passphrase-sealed. The root should then revoke the machine |
| Removed member keeps its keys | Useless: the server no longer has its kfrag, and its key can't open capsules under `gpk` |

**The agent can't protect against:**
- Plaintext it has already decrypted and saved.
- A compromised active machine reading what that machine is allowed to read.
- Metadata visible to the server (who reads what, when, and how much).

---

## 11. Limits and trade-offs

| Choice | Why | When to revisit |
|---|---|---|
| Whole payload held in memory | simple; matches the server's inline storage | large files: chunked or streaming encryption |
| A manifest round trip before every `put`/`get` | always uses the latest verified membership | high request rates: cache with a freshness window |
| Keys stored as plain files (optionally sealed) | portable, no platform dependencies | stronger protection: TPM, Secure Enclave or OS keychain |
| `get` checks the sender is in the manifest, not that it was a group member when it sent | the server enforces membership on put; tombstones keep old senders verifiable | if the server must not be trusted for this: record membership history in the manifest |
| `state.json` is an unsigned local file | it holds only public data | if local tampering is in scope: protect it with the OS or hardware |
| Clocks must be within ±300 s of the server | required by request authentication | run NTP on machines |

---

## 12. Tests

`crates/cipherloop-agent/tests/e2e.rs` drives real agents against an in-process server, with
`cipherloop-root` acting as the air-gapped root.

| Scenario | Agent behaviour verified |
|---|---|
| Cross-member reads | `put` then `get` across members; the sender reads its own blob |
| Non-member put | refused locally by the agent (and by the server for a forged request) |
| Removal | `get` returns 404 (`http_status`); `put` fails |
| History on vs off | `get` and `list` respect `share_history` for newcomers |
| Leave | `leave` takes effect immediately; `leaves` exports the request for the root |
| Revocation | a revoked machine's requests return 401 |
| Rollback | an agent that saw a newer manifest rejects a server holding only older ones, using its persisted `state.json` |
| Request authentication | stale timestamp, replayed nonce, missing headers, unknown machine |
