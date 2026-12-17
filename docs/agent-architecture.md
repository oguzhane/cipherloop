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
    Keys[("keys.json<br/>Identity seeds<br/>0600, optional YubiKey (age) and/or passphrase")]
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
| `src/lib.rs` | `Identity`, `LocalState`, `SeenGroup`, `HttpError`, `http_status`, `Opened`, `Agent`, `protect_keys`, `disable_core_dumps`, `upload_update`, `write_private`, `parse_root_pub` |
| `src/keyfile.rs` | `keys.json` layers: binary identity payload, passphrase seal, age wrapping (`KeyOptions`, `AgeWrap`), plugin prompts |
| `src/main.rs` | the `cipherloop-agent` CLI (clap) built on the library |
| `tests/e2e/` | end-to-end suite: in-process server, root library, several agents (see [`testing.md`](testing.md)) |

**Dependencies:**
- **Protocol and crypto:** `cipherloop-core`.
- **Key protection:** `age` (with the `plugin` feature, which runs plugins such as
  `age-plugin-yubikey`), `rpassword` (PIN prompts), `libc` (core dump settings, Unix only).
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
  when it's dropped. Protected key files are built and parsed in zeroized buffers (see
  [4.1](#41-protecting-keys-with-a-yubikey-age)), and the CLI disables core dumps at start
  (`setrlimit(RLIMIT_CORE, 0)`, plus `PR_SET_DUMPABLE` 0 on Linux) so decrypted keys can't reach
  the disk through a crash dump.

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
| `keys.json` | the `Identity` (id + two seeds): plaintext JSON, a passphrase `SealedFile`, or a `cipherloop-age-v1` envelope (see [4.1](#41-protecting-keys-with-a-yubikey-age)) | mode `0600`; with `--age-identity`/`--age-recipient` at `init`, encrypted with age (for example to a YubiKey); with `CIPHERLOOP_AGENT_PASSPHRASE`, also sealed with Argon2id (64 MiB, t=3) + AES-256-GCM |
| `state.json` | `LocalState { server, root_pk, groups: {group: {gversion, cert_hash}} }` | mode `0600`; no secrets, but its integrity matters (it holds the rollback anchors) |
| `enroll-<id>.req` | the enrollment request (public keys + self-signature) | public; written to the current directory or `--out` |

- **Atomic writes:** every write goes through `write_private`, which writes a `.tmp` file with
  mode `0600`, `fsync`s it, then renames it over the target. A crash never leaves a half-written
  key or state file.
- **Load:** `Agent::load(home, keys)` unwraps whatever layers `keys.json` has: the age envelope
  (needs the YubiKey or another listed identity), then the passphrase seal (needs
  `CIPHERLOOP_AGENT_PASSPHRASE`), then the identity. A file without layers is read as a
  plaintext `Identity`.

### 4.1 Protecting keys with a YubiKey (age)

The agent can encrypt `keys.json` with [age](https://age-encryption.org), so the keys can only be
unlocked with a hardware key. For a YubiKey, that's [`age-plugin-yubikey`](https://github.com/str4d/age-plugin-yubikey):
it keeps a P-256 key in a PIV slot, and the slot's PIN and touch policies decide what each
unlock needs. Other age recipients work too (other plugins, or a native age key file), and
several can be combined, for example a backup YubiKey or an offline backup key. age doesn't mix
post-quantum recipients (`age1pq1…`, `age1tagpq1…`) with classic ones such as `age1yubikey1…`,
so a backup key for a classic YubiKey must be classic too (`age1…`).

This protects the keys **at rest**. The YubiKey can't hold the keys themselves: Umbral uses
secp256k1, which no YubiKey application supports. So each command unwraps them into memory,
uses them and zeroizes them.

**Layers**

```text
keys.json:  { "format": "cipherloop-age-v1",
              "identities": ["AGE-PLUGIN-YUBIKEY-1…"],   // non-secret YubiKey stubs
              "ciphertext": "<age file, base64>" }
age plaintext (memory only):
              0x01 || identity payload                     // YubiKey only
              0x02 || SealedFile(identity payload)         // YubiKey + passphrase
identity payload:
              "CLK1" || id_len:u8 || id || ed_seed[32] || umbral_seed[32]
```

- **YubiKey stubs only:** a YubiKey stub names a key held in hardware (serial, slot and a tag),
  so it's stored in `keys.json` and normal commands need no flags. Nothing else is stored:
  native age keys (`AGE-SECRET-KEY-…`) are secret, and other plugins may put the secret key
  itself in their identities. Those are given with `CIPHERLOOP_AGENT_AGE_IDENTITY` when needed.
- **Every identity gets a chance:** identities from `CIPHERLOOP_AGENT_AGE_IDENTITY` are tried
  first, then the stored stubs, each on its own. An unplugged YubiKey therefore doesn't stop a
  backup from unlocking.
- **Binary payload:** a fixed layout written into and read from pre-sized `Zeroizing` buffers.
  JSON and base64 would leave un-zeroized copies of the seeds in freed memory.

**`init` never writes plaintext keys**

```text
Identity::generate (OS RNG)
  → identity payload in a zeroized buffer
  → [passphrase seal]
  → age encryption in memory (age zeroizes its plaintext buffers;
                              a plugin only ever sees the age file key, over a pipe)
  → lockout guard: decrypt once in memory (YubiKey PIN/touch), compare in constant time
  → create the home directory and write keys.json: the only disk write
```

- **Lockout guard:** if none of the identities at hand can open the new file (for example only
  `--age-recipient` was given), nothing is written. A failed `init` leaves no home directory.
- **Migrating:** `keys protect` re-encrypts an existing `keys.json` the same way and keeps the
  passphrase layer and the machine identity. A file that was plaintext before may survive in old
  disk blocks; for keys that never touched the disk, run `init` on a fresh home and re-enroll.
- **Losing the YubiKey:** without a backup recipient the keys are gone. Machine keys are
  replaceable: the root revokes the machine and enrolls a new one.

**Unlocking (PIN and touch)**

| Situation | What happens |
|---|---|
| Terminal available | the plugin's PIN request is prompted on `/dev/tty` (never stdin, which may carry `put` data); messages such as "touch your YubiKey" go to stderr |
| `CIPHERLOOP_AGENT_PIN` set | answers the PIN request (at most 4 times per run, so a malformed PIN can't loop) |
| No terminal and no PIN | the unlock fails, unless the YubiKey key was created with `--pin-policy never` |

For unattended machines, create the key with `--touch-policy never` and either
`--pin-policy never` or a PIN in `CIPHERLOOP_AGENT_PIN`. `--pin-policy once` asks once per
YubiKey session.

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
| `Agent::init(home, id, server, root_pk, keys, wrap)` | first run: refuses if `keys.json` already exists; generates the identity, writes `keys.json` (encrypted to `wrap`'s age recipients and/or the passphrase in `keys`) and `state.json` |
| `Agent::load(home, keys)` | every later run: reads keys (unlocking them with `keys`) and state |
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
- **TLS:** the client speaks HTTPS (rustls) and verifies the server certificate against the
  platform trust store. `init --insecure-skip-tls-verify` stores `insecure_skip_tls_verify` in
  `state.json` (and `upload --insecure-skip-tls-verify` applies it once): any certificate is
  accepted, for example a self-signed one. The connection stays encrypted, but anyone on the
  network path can impersonate the server: blobs and requests stay protected end to end, while
  metadata is exposed and traffic can be dropped or delayed.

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
| `init --id ID --server URL --root-pub FILE [--out FILE] [--age-identity FILE]… [--age-recipient R]…` | creates them | generate the identity, pin the root public key, write `keys.json` (encrypted in memory to the age recipients when given), `state.json` and `enroll-<id>.req`, print the fingerprint |
| `keys protect [--age-identity FILE]… [--age-recipient R]…` | yes | encrypt the existing `keys.json` to these age recipients, replacing any previous age layer; keeps the passphrase layer and the identity |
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
| `CIPHERLOOP_AGENT_PIN` | PIN for age plugins such as `age-plugin-yubikey` (unattended runs) |
| `CIPHERLOOP_AGENT_AGE_IDENTITY` | extra age identity files that can unlock `keys.json` (path list, `:`-separated on Unix), for example a backup key |

`--age-identity FILE` takes an age identity file: the keys are encrypted to its recipient, and
YubiKey stubs in it are stored in `keys.json`. `--age-recipient` adds a recipient without its
identity, for example a backup YubiKey kept elsewhere. Both can be repeated.

**Typical first run**

```sh
cipherloop-agent init --id m1 --server https://server.example --root-pub root.pub
# carry enroll-m1.req to the root, which enrolls m1 and adds it to groups
cipherloop-agent groups
cipherloop-agent put --group ops --id reports/2026/q4.pdf report.pdf
cipherloop-agent get --group ops reports/2026/q4.pdf -o report.pdf
```

**With a YubiKey**

```sh
age-plugin-yubikey --generate --pin-policy once --touch-policy always > yubikey.txt
cipherloop-agent init --id m1 --server https://server.example --root-pub root.pub \
  --age-identity yubikey.txt \
  --age-recipient age1yubikey1…        # optional backup YubiKey (its recipient, from --list)
cipherloop-agent groups               # asks for the PIN and a touch, then runs as usual

# an existing machine
cipherloop-agent keys protect --age-identity yubikey.txt
```

The plugin reads a YubiKey's public key to encrypt to an `--age-identity` stub, so that YubiKey
must be inserted at `init`. A backup given as `--age-recipient` needn't be; to unlock with it
later, set `CIPHERLOOP_AGENT_AGE_IDENTITY` to its identity file (or run `keys protect` with both
identity files so both stubs are stored).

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
| Disk theft of the machine | Exposes the identity, unless `keys.json` is protected: with age to a YubiKey, the thief also needs the YubiKey (and its PIN); with a passphrase, the passphrase. The root should then revoke the machine |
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
| Keys stored as files, optionally encrypted to a YubiKey (age) and/or a passphrase | portable; the YubiKey guards the keys at rest, and plugins cover other hardware | keys that never leave hardware: Ed25519 on the YubiKey (PIV, firmware 5.7+) is possible, but the Umbral key (secp256k1) has no YubiKey support |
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
| Protected keys | a machine whose `keys.json` is encrypted with age reads and writes as usual, and can't load without its identity |

Unit tests in `src/keyfile.rs` cover the key file itself: no seed on disk after an age `init`
(raw, base64 or hex, with a positive control), both layers required, any recipient unlocks,
`keys protect` from plaintext and passphrase files, the lockout guard, only YubiKey stubs
stored, an identity that errors (an unplugged YubiKey) not hiding a backup, the bounded PIN
answer, legacy files, and malformed payloads.

**Manual check with a real YubiKey** (not possible in CI):

1. `age-plugin-yubikey --generate --pin-policy once --touch-policy always > yk.txt`, then
   `init … --age-identity yk.txt`: one PIN prompt and one touch (the lockout guard);
   `keys.json` lists one `AGE-PLUGIN-YUBIKEY-…` stub.
2. `groups`: a PIN prompt (or none while the PIN is cached) and a touch.
3. Unplug the YubiKey: commands fail with "could not unlock the keys".
4. No terminal (`… </dev/null` from cron): fails without `CIPHERLOOP_AGENT_PIN`, works with it.
   With a wrong PIN the command fails; each attempt uses one of the YubiKey's PIN retries.
5. A `--touch-policy never --pin-policy never` key works fully unattended.
6. Two YubiKeys (`--age-identity` twice with both inserted, or one plus `--age-recipient`):
   either unlocks alone. With one unplugged and a backup in `CIPHERLOOP_AGENT_AGE_IDENTITY`,
   the backup unlocks.
7. Without `age-plugin-yubikey` on `PATH`: a clear "install the plugin" error.
