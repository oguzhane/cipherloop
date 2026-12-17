# cipherloop-agent architecture

`cipherloop-agent` runs on every machine. It owns the machine's **static secret keys**, verifies
everything the server returns against the pinned root public key, and performs encryption and
decryption locally.

**What the agent does:**
- Encrypts data for a group before anything leaves the machine.
- Decrypts blobs using the server's re-encryption output (cfrag) and its own key.
- Never trusts the server for authenticity: group certificates, sender certificates, senders'
  signatures and cfrags are all verified locally.
- Learns only about its **own** groups. It never receives the manifest, other groups or member
  lists (minimal disclosure).
- Detects rollback and forks **per group** by remembering the highest group version it verified.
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
7. [Group certificates and rollback protection](#7-group-certificates-and-rollback-protection)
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
    State[("state.json<br/>server URL, pinned root public key,<br/>highest gversion per group")]
    CLI --> Lib
    Lib --> Keys
    Lib --> State
  end
  Core["cipherloop-core<br/>Blob, certificates, request signing,<br/>Umbral, AES-GCM, Ed25519"]
  Lib --> Core
  Lib -->|"signed HTTP (reqwest)"| Server["cipherloop-server"]
  Root["Air-gapped root"] -.->|"root.pub (pinned at init)"| CLI
  CLI -.->|"enroll-&lt;id&gt;.req (USB)"| Root
```

| Responsibility | How |
|---|---|
| Hold the machine's identity | `Identity`: Ed25519 seed + Umbral seed, generated locally and never exported |
| Join the system | write a self-signed `EnrollRequest` and show its fingerprint |
| Know its own groups | `Agent::groups()`: fetch `GET /v1/me`, verify every certificate, check rollback per group, persist |
| Encrypt | `Agent::put()`: `Blob::seal` with its membership certificate and the group's public key, then upload |
| Decrypt | `Agent::get()`: download blob + cfrag, verify the sender's certificate and signature and the cfrag, `open_reencrypted` |
| Leave a group | `Agent::leave()`: send a signed `LeaveRequest` |
| Ship root packages | `upload_update()`: deliver a root `UpdatePackage` to the server |

---

## 2. Code layout

| File | Contents |
|---|---|
| `src/lib.rs` | `Identity`, `LocalState`, `SeenGroup`, `HttpError`, `http_status`, `Opened`, `Agent`, `upload_update`, `write_private`, `parse_root_pub` |
| `src/main.rs` | the `cipherloop-agent` CLI (clap) built on the library |
| `tests/e2e/` | end-to-end suite: in-process server, root library, several agents (see [`testing.md`](testing.md)) |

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
| `state.json` | `LocalState { server, root_pk, groups: {group: {gversion, cert_hash}} }` | mode `0600`; no secrets, but its integrity matters (it holds the rollback anchors) |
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
  root_pk: [u8; 32],              // pinned root public key (Ed25519)
  home: Option<PathBuf>,          // None = in-memory agent (nothing persisted)
  seen: Mutex<BTreeMap<String, SeenGroup>>,  // highest gversion + cert hash per group (rollback anchors)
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
- `groups()`, `put(group, blob_id, data)`, `get(group, blob_id)`, `list(group, after, limit)`
- `leave(group)`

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

## 7. Group certificates and rollback protection

The agent never sees the manifest. It asks the server for **its own** groups only, and verifies
what comes back against the root public key it pinned at `init`:

```text
GET /v1/me → { machine_id, groups: [ { group_cert, membership_cert } ] }
GroupCert      { group, gversion, gpk, kfrag_signing_pk, issued_at, root_sig }
MembershipCert { group, gversion_from, machine_id, ed25519_pk, issued_at, root_sig }
```

```mermaid
flowchart TD
  F["GET /v1/me"] --> M{"machine_id == me?"}
  M -->|no| X["error"]
  M --> L["for each group"]
  L --> C1{"GroupCert root-signed?"}
  C1 -->|no| X
  C1 --> C2{"MembershipCert root-signed,<br/>same group, my id, my key,<br/>gversion_from ≤ gversion?"}
  C2 -->|no| X
  C2 --> R{"compare with seen[group]"}
  R -->|"gversion &lt; seen"| RB["Error::Rollback"]
  R -->|"same gversion, different hash"| FK["error: fork detected"]
  R -->|"newer or equal"| OK["seen[group] = (gversion, hash)"]
  OK --> SAVE["write state.json if changed"]
```

| Check | Prevents |
|---|---|
| Root signature on both certificates (pinned `root_pk`) | the server inventing groups, keys or memberships |
| Membership certificate names this machine and its own signing key | the server handing out another machine's certificate |
| `gversion` not lower than the highest seen | hiding a recent change (for example a removal) by serving an older group version |
| Same `gversion`, different certificate hash → fork error | the server showing different views of a group to different machines |

**What the agent learns:** for each of its groups, the name, `gpk`, version and kfrag signing key.
It learns nothing about other groups or other members. Other machines appear only as senders of
blobs it reads (see [§8.2](#82-get-download-verify-decrypt)).

**Removal:** after a removal, `/v1/me` simply no longer lists that group. The agent keeps the
group's anchor in `state.json`, so a later rollback to an older version would still be detected.

**Persistence:** anchors are written to `state.json` only after successful verification. `put`
and `get` call `groups()` first, so every operation runs against a freshly verified view.

---

## 8. Operations

### 8.1 Put (encrypt and upload)

```mermaid
sequenceDiagram
  participant App as caller
  participant A as Agent
  participant S as Server
  App->>A: put(group, blob_id, data)
  A->>S: groups() → GET /v1/me (verified)
  A->>A: my GroupCert + MembershipCert for group (else: not a member)
  A->>A: gpk = umbral_pk_from(group_cert.gpk)
  A->>A: Blob::seal(blob_id, membership_cert, ed_sk, gpk, data)
  Note over A: valid blob_id, random DEK,<br/>capsule + enc_dek = umbral.encrypt(gpk, DEK),<br/>payload = AES-GCM(DEK, data, AAD),<br/>attach sender_cert, sign
  A->>S: POST /v1/blobs (signed)
  S-->>A: 201 {blob_id, seq}, or 409 if the id exists in the group
  A-->>App: blob_id
```

- **The agent refuses** to encrypt for an unknown group or one it doesn't belong to. The server
  enforces the same rule independently and returns 403.
- **Sender-chosen id:** `blob_id` is required and checked locally with `valid_blob_id`. It must be
  unique within the group; the server answers 409 for a duplicate and never overwrites. Ids are
  plaintext metadata, so don't put secrets in them.
- **Fresh keys per blob:** each call creates a new DEK and capsule. The DEK lives in a
  `Zeroizing` buffer and never leaves the machine in the clear.
- **No member keys needed:** the sender uses only `gpk`.
- **Proof of membership travels with the blob:** the sender attaches its root-signed membership
  certificate, which the signature also covers.

### 8.2 Get (download, verify, decrypt)

```mermaid
sequenceDiagram
  participant App as caller
  participant A as Agent
  participant S as Server
  App->>A: get(group, blob_id)
  A->>S: GET /v1/groups/{group}/blobs/{blob_id} (signed)
  S-->>A: {blob, seq, stored_at, cfrag}
  A->>A: blob.group and blob.blob_id == requested
  A->>S: groups() → my GroupCert for blob.group (verified)
  A->>A: verify_sender_cert: sender cert root-signed, same group and sender,<br/>gversion_from ≤ my gversion, sender_sig valid
  A->>A: gpk and kfrag signing key from my GroupCert
  A->>A: open_reencrypted(umbral_sk, gpk, kfrag_signing_pk, cfrag)
  Note over A: verify cfrag (capsule, kfrag signing key, gpk, own pk)<br/>DEK = decrypt_reencrypted<br/>data = AES-GCM open with AAD
  A-->>App: Opened {blob_id, group, sender_id, seq, stored_at, data}
```

| Verification | Detects |
|---|---|
| `group` and `blob_id` match the request | the server substituting another blob |
| sender certificate (root-signed, for this group and sender) + `sender_sig` under the certified key | forged blobs; blobs signed by a machine that was never in the group; a tampered capsule, enc_dek, nonce, payload or certificate |
| cfrag verification against the capsule, kfrag signing key, `gpk` and own public key | forged cfrags, or ones made for another member, capsule or group |
| AES-GCM with AAD `blob_id‖group‖sender_id` | a payload moved to another blob, group or sender |

The reader needs **no directory**: the blob itself carries the sender's certificate. Blobs from
machines that were later removed or revoked stay readable, because their certificates remain
valid proof that they **were** members. That the sender was still a member at the moment of
sending is enforced by the server on upload.

`Opened.data` is a `Zeroizing<Vec<u8>>`, so the plaintext is wiped when the caller drops it.

### 8.3 List

`list(group, after, limit)` calls `GET /v1/groups/{g}/blobs?after=&limit=` and returns `BlobMeta`
entries (id, sender, seq, stored_at, size). The server applies the membership and history rules.
Page through results by passing the last `seq` as `after`.

### 8.4 Leave

`leave(group)` builds `LeaveRequest::new(group, id, now, ed_sk)` and posts it to
`/v1/groups/{g}/leave`. The server deletes this machine's kfrag immediately, so the machine can no
longer read that group. The same signed request is later carried to the root.

### 8.5 Collecting leave requests

This isn't an agent operation. Leave requests carry group and machine names, so machines can't
download them. The operator exports them on the server host with
`cipherloop-server leaves --out leaves.json` for the root's `group apply-leaves`. The requests
are signed by the leaving machines, so whoever carries them can't forge or alter them.

---

## 9. CLI

```text
cipherloop-agent [--home DIR] <command>        (env CIPHERLOOP_HOME, default ~/.cipherloop)
```

| Command | Needs keys | What it does |
|---|---|---|
| `init --id ID --server URL --root-pub FILE [--out FILE]` | creates them | generate the identity, pin the root public key, write `keys.json`, `state.json` and `enroll-<id>.req`, print the fingerprint |
| `enroll-request --out FILE` | yes | re-export the enrollment request |
| `fingerprint` | yes | print the id and key fingerprint |
| `put --group G --id ID FILE` | yes | encrypt a file (`-` for stdin) and upload under the given id (unique within the group); prints the id |
| `get --group G ID [-o FILE]` | yes | download and decrypt to a file (mode 0600) or stdout |
| `ls --group G [--after N] [--limit N]` | yes | list visible blobs: `seq  blob_id  sender  stored_at  size` |
| `leave G` | yes | leave a group (effective immediately) |
| `groups` | yes | verify and print this machine's groups: `group  gversion  member_since  gpk` |
| `upload PKG --server URL` | no | upload a root update package (admin) |

| Environment variable | Meaning |
|---|---|
| `CIPHERLOOP_HOME` | home directory |
| `CIPHERLOOP_AGENT_PASSPHRASE` | at `init`: encrypt `keys.json`; later: decrypt it |

**Typical first run**

```sh
cipherloop-agent init --id m1 --server https://server.example --root-pub root.pub
# carry enroll-m1.req to the root, which enrolls m1 and adds it to groups
cipherloop-agent groups
cipherloop-agent put --group ops --id reports/2026/q4.pdf report.pdf
cipherloop-agent get --group ops reports/2026/q4.pdf -o report.pdf
```

---

## 10. Security properties

| Threat | Outcome |
|---|---|
| Server reads stored data | Encryption happens on the machine; the server sees only capsules and ciphertext |
| Server forges a group, group key or membership | Rejected: certificates must be signed by the pinned root public key |
| Server serves an older group version (to hide a change) | `Error::Rollback` |
| Server shows different views of a group (fork) | Same-version hash mismatch is detected |
| Server substitutes or tampers with a blob | `blob_id` check, sender certificate and signature, AAD |
| Server injects a blob signed by a non-member | Rejected: the sender's certificate must be for the blob's group |
| Curious member | Learns only its own groups, plus the ids and signing keys of senders in those groups |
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
| A `/v1/me` round trip before every `put`/`get` | always uses the latest verified group view | high request rates: cache with a freshness window |
| Keys stored as plain files (optionally sealed) | portable, no platform dependencies | stronger protection: TPM, Secure Enclave or OS keychain |
| `get` proves the sender **was** a group member, not that it still was when sending | the root is offline and the server is untrusted for time; the server enforces send-time membership | if needed: short-lived membership certificates |
| `state.json` is an unsigned local file | it holds only public data | if local tampering is in scope: protect it with the OS or hardware |
| Clocks must be within ±300 s of the server | required by request authentication | run NTP on machines |

---

## 12. Tests

`crates/cipherloop-agent/tests/e2e/` (see [`testing.md`](testing.md)) drives real agents against an in-process server, with
`cipherloop-root` acting as the air-gapped root.

| Scenario | Agent behaviour verified |
|---|---|
| Sender-chosen ids | a duplicate in the same group gets 409 and isn't overwritten; the same id in another group is accepted; the agent rejects invalid ids |
| Cross-member reads | `put` then `get` across members; the sender reads its own blob |
| Non-member put | refused locally by the agent (and by the server for a forged request that reuses a certificate from another group) |
| Minimal disclosure | `groups()` returns only the machine's own groups; `/v1/me` leaks no other group or member; there's no manifest or leaves endpoint |
| Removal | `get` returns 404 (`http_status`); `put` fails; `groups()` no longer lists the group |
| History on vs off | `get` and `list` respect `share_history` for newcomers |
| Leave | `leave` takes effect immediately; the server's `leaves` export carries the request to the root |
| Revocation | a revoked machine's requests return 401 |
| Rollback | an agent that saw a newer group version rejects a server holding only older ones, using its persisted `state.json` |
| Request authentication | stale timestamp, replayed nonce, missing headers, unknown machine |
