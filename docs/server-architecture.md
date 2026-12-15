# cipherloop-server architecture

`cipherloop-server` is the online component. It stores blobs, holds the membership state
published by the root, and acts as the **proxy** in proxy re-encryption: when a member reads a
blob, the server converts the blob's capsule into a cfrag that only that member can use.

**The server holds no secret keys.**
- Its database, memory and logs contain only public keys, kfrags (which can't decrypt),
  capsules and ciphertexts.
- Stealing the whole server reveals no plaintext.

**What it is trusted to do:**
- Enforce membership.
- Delete kfrags of removed members.
- Apply the history rule.
- Stay available.

See [`spec.md`](spec.md) for the protocol and [`core-architecture.md`](core-architecture.md) for
the shared types and crypto this crate builds on.

## Contents

1. [Overview](#1-overview)
2. [Code layout](#2-code-layout)
3. [Runtime model](#3-runtime-model)
4. [Request authentication](#4-request-authentication)
5. [Endpoints](#5-endpoints)
6. [Storage](#6-storage)
7. [Membership lifecycle](#7-membership-lifecycle)
8. [Key flows](#8-key-flows)
9. [Error handling](#9-error-handling)
10. [Operator CLI and configuration](#10-operator-cli-and-configuration)
11. [Security properties](#11-security-properties)
12. [Limits and trade-offs](#12-limits-and-trade-offs)
13. [Tests](#13-tests)

---

## 1. Overview

```mermaid
flowchart TB
  subgraph Clients
    Admin["Admin workstation<br/>(root update package)"]
    Agents["Machines<br/>cipherloop-agent"]
  end
  subgraph Process["cipherloop-server serve"]
    Router["axum Router<br/>body size limit"]
    Auth["authenticate()<br/>signed-request check"]
    Handlers["Handlers"]
    Proxy["Proxy step<br/>verify_kfrag → reencrypt"]
    State["AppState<br/>Config + Mutex&lt;Db&gt;"]
  end
  DB[("SQLite file<br/>secure_delete · WAL · synchronous=FULL")]
  Export["cipherloop-server export"]
  Admin -->|"POST /v1/admin/update"| Router
  Agents -->|"signed HTTP"| Router
  Router --> Auth --> Handlers
  Router -->|"admin update: root signature instead"| Handlers
  Handlers --> State --> DB
  Handlers --> Proxy
  Export -->|"reads blobs"| DB
```

| Responsibility | How |
|---|---|
| Accept membership changes | Verify the root-signed `UpdatePackage` and apply it in one transaction |
| Authenticate machines | Ed25519-signed requests with clock-skew and nonce-replay checks |
| Authorize | Active membership, plus the per-group history rule |
| Store blobs | One row per blob in SQLite; the payload is stored inline |
| Proxy re-encryption | On read: verify the member's kfrag, then `reencrypt(capsule)` gives a cfrag |
| Revocation | Delete the kfrag (physically) when a member leaves or is removed |
| Disaster recovery support | `export` writes blobs only (no kfrags) for the offline root |

---

## 2. Code layout

| File | Contents |
|---|---|
| `src/main.rs` | the CLI binary: `serve` (starts axum) and `export` (writes a `BlobExport` file); `read_root_pub` |
| `src/lib.rs` | `Config`, `AppState`, `router()`, `export_blobs()`, error type, `authenticate()`, all HTTP handlers |
| `src/db.rs` | `Db` (SQLite wrapper): schema, `apply_update`, lookups, blob insert, read and list, `leave`, `use_nonce` |

The library/binary split lets the end-to-end tests start the real router in-process
(`AppState::new` + `router`) on a random port.

**Dependencies:**
- **Server:** `axum` 0.8, `tokio`, `rusqlite` (bundled SQLite, `fallible_uint`).
- **Utilities:** `serde`/`serde_json`, `tracing`, `clap`, `anyhow`.
- **Shared:** `cipherloop-core` for every type, verification rule and crypto operation.

---

## 3. Runtime model

```text
Config   { root_pk: [u8; 32], max_payload: usize }
AppState { db: Mutex<Db>, cfg: Config }      // shared as Arc<AppState>
Db       { conn: rusqlite::Connection }      // one connection to one SQLite file
```

**Execution**
- A single process runs on the tokio multi-threaded runtime; axum handles requests concurrently.
- All database access goes through **one SQLite connection behind a `std::sync::Mutex`**, so
  database operations are serialized. That keeps the logic simple and transactions consistent,
  which suits the intended small scale.
- If a handler panics while holding the lock, `AppState::db()` recovers the mutex
  (`into_inner`) instead of failing every later request.

**Lock scope on reads**
- `get_blob` copies what it needs (blob, kfrag, `gpk`, root signer key) while holding the lock,
  then **releases it**.
- kfrag verification and re-encryption are the CPU-heavy elliptic-curve operations, and they
  run outside the lock.

**Body size limit**
- `DefaultBodyLimit` is `max_payload / 3 × 4 + 1 MiB`, because the payload is base64 inside JSON.
- `put_blob` additionally checks the decoded payload against `max_payload`.

**Transport**
- The server speaks plain HTTP and logs a reminder to put a TLS-terminating proxy in front.
- Request signatures provide authenticity and replay protection, but not confidentiality of
  metadata.

---

## 4. Request authentication

Every endpoint except `/v1/health` and `/v1/admin/update` runs `authenticate()` first.

```mermaid
flowchart TD
  A["Read headers<br/>x-cl-machine, x-cl-ts, x-cl-nonce, x-cl-sig"] -->|missing or malformed| X401["401"]
  A --> B{"|ts − now| ≤ 300 s?"}
  B -->|no| X401
  B --> C{"machine exists<br/>and is active?"}
  C -->|no| X401
  C --> D{"Ed25519 verify over<br/>Enc(req, METHOD, path+query, SHA-256(body), ts, nonce)"}
  D -->|fail| X401
  D --> E{"nonce unused?<br/>(insert into nonces)"}
  E -->|already used| X401r["401 replayed request"]
  E --> OK["authenticated MachineEntry → handler"]
```

| Check | Detail |
|---|---|
| Header parsing | `RequestAuth::parse`: numeric `ts`, 32-hex-character nonce, 64-byte base64 signature |
| Clock skew | `MAX_SKEW_SECS = 300` |
| Machine status | looked up in `machines`. Revoked machines (`status = revoked`) fail here, so revocation blocks **all** access |
| Signature | covers the method, exact path and query string, body hash, timestamp and nonce |
| Replay | `use_nonce` first deletes nonces older than `NONCE_TTL_SECS = 900`, then `INSERT OR IGNORE`. A duplicate means a replay. The TTL is longer than twice the skew window, so a nonce can't expire while its timestamp is still accepted |

`POST /v1/admin/update` doesn't use request signatures. The package is authenticated by the
**root signature inside it**, checked against the pinned `root_pk`. Anyone may deliver a package,
but only a correctly signed one is applied.

---

## 5. Endpoints

| Method & path | Auth | Handler | Success | Errors |
|---|---|---|---|---|
| `GET /v1/health` | none | inline | 200 `ok` | – |
| `POST /v1/admin/update` | root signature | `admin_update` | 200 `{version}` | 400 invalid package; 409 version ≤ current |
| `GET /v1/manifest[?version=N]` | machine | `get_manifest` | 200 manifest | 401; 404 unknown version |
| `POST /v1/blobs` | machine | `put_blob` | 201 `{blob_id, seq}` | 400 bad blob; 401; 403 wrong sender or not a member; 409 duplicate id; 413 too large |
| `GET /v1/blobs/{id}` | machine | `get_blob` | 200 `{blob, seq, stored_at, cfrag}` | 401; 404 missing, not a member, history-blocked or no kfrag |
| `GET /v1/groups/{g}/blobs?after=&limit=` | machine | `list_blobs` | 200 `[BlobMeta]` | 401; 404 not a member |
| `POST /v1/groups/{g}/leave` | machine | `leave` | 204 | 400 mismatched, stale or badly signed request; 401; 404 not an active member |
| `GET /v1/leaves` | machine | `get_leaves` | 200 `[LeaveRequest]` | 401 |

### `admin_update`
1. Parse the body as an `UpdatePackage`.
2. Load the current manifest.
3. Run `UpdatePackage::verify(root_pk, current)`: root signature, chain link, structure, bundle
   hash, exact coverage of new memberships, and every kfrag.
4. On failure, return 409 if the version isn't newer than the current one (a stale or replayed
   package), otherwise 400.
5. Run `Db::apply_update` (one transaction; see [§8.1](#81-applying-an-update)).

### `get_manifest`
Returns the latest manifest, or `?version=N`. Agents fetch the intermediate versions to verify
the chain from the last one they trust.

### `put_blob`
1. Authenticate (the signature covers the body).
2. Parse the `Blob`.
3. `sender_id` must equal the authenticated machine (otherwise 403).
4. `valid_blob_id`.
5. Size: `payload.len() ≤ max_payload` (otherwise 413).
6. `verify_sender` (payload hash plus Ed25519 signature) and the capsule must parse.
7. The caller must be an **active** member of `blob.group` (otherwise 403).
8. Insert; a `UNIQUE(blob_id)` conflict gives 409.

### `get_blob`
1. Authenticate.
2. **Under the lock:**
   - load the blob;
   - require an active membership in the blob's group;
   - load the group, and if `share_history` is off, require `blob.seq ≥ access_from_seq`;
   - load the caller's kfrag;
   - read the root signer key from the current manifest.
3. **After releasing the lock:** `verify_kfrag(kfrag, signer, gpk, caller.umbral_pk)`, then
   `reencrypt(capsule)` gives the cfrag.
4. Return `GetBlobResponse`.

Every denial returns **404, the same response as for a missing blob**, so non-members can't
probe which blob ids exist.

### `list_blobs`
- Requires active membership.
- The lower bound is `0` if `share_history` is on, otherwise `access_from_seq`.
- `limit` is clamped to 1–1000 (default 100).
- Returns metadata only, ordered by `seq`. Use `after` for paging.

### `leave`
1. Authenticate.
2. Parse the `LeaveRequest`. It must name the caller and the path's group, be within the skew
   window, and carry a valid signature.
3. The caller must be an active member.
4. Run `Db::leave`: delete the kfrag, set the state to `left`, and store the request, all in one
   transaction.

### `get_leaves`
Returns every stored leave request, oldest first. An operator carries them to the root, which
runs `group apply-leaves`. Requests that were already applied come back as `not_a_member` and
are harmless.

---

## 6. Storage

### Connection settings (`Db::init`)

| Setting | Why |
|---|---|
| `PRAGMA secure_delete = ON` | SQLite overwrites deleted content with zeros, so a removed member's kfrag doesn't survive in free pages |
| `PRAGMA journal_mode = WAL` | write-ahead log: readers don't block writers; good durability |
| `PRAGMA synchronous = FULL` | fsync on commit; committed changes survive power loss |
| `wal_checkpoint(TRUNCATE)` after `apply_update` and `leave` | moves changes into the main file and truncates the WAL, so a deleted kfrag doesn't linger in the log |

### Schema

```mermaid
erDiagram
  manifests { int version PK  blob hash  text body  int applied_at }
  machines  { text id PK  blob ed25519_pk  blob umbral_pk  text status }
  groups    { text name PK  blob gpk  int share_history }
  memberships { text grp PK  text machine PK  text state  int access_from_seq }
  kfrags    { text grp PK  text machine PK  blob kfrag }
  blobs     { int seq PK  text blob_id UK  text grp  text sender_id  int stored_at  blob capsule  blob enc_dek  blob nonce  blob payload  blob payload_sha256  blob sender_sig }
  leaves    { int id PK  text grp  text machine  text request  int created_at }
  nonces    { text machine PK  text nonce PK  int ts }
  groups ||--o{ memberships : has
  machines ||--o{ memberships : "member of"
  memberships ||--o| kfrags : "active has one"
  groups ||--o{ blobs : contains
  machines ||--o{ blobs : sends
```

| Table | Contents | Written by | Read by |
|---|---|---|---|
| `manifests` | every applied manifest as JSON, plus its chain hash | `apply_update` | `get_manifest`, `admin_update` (current), `get_blob` (root signer key) |
| `machines` | machine id, keys and `active`/`revoked` status (a copy of the manifest) | `apply_update` | `authenticate` |
| `groups` | group name, `gpk`, `share_history` | `apply_update` | `get_blob`, `list_blobs` |
| `memberships` | server-side membership state and `access_from_seq` | `apply_update`, `leave` | every authorization check |
| `kfrags` | one re-encryption key per **active** (group, machine) | `apply_update` (insert/delete), `leave` (delete) | `get_blob` |
| `blobs` | encrypted blobs (see below) | `put_blob` | `get_blob`, `list_blobs`, `export` |
| `leaves` | signed leave requests | `leave` | `get_leaves` |
| `nonces` | recently used request nonces | `authenticate` | `authenticate` |

### The `blobs` table

| Column | Meaning |
|---|---|
| `seq` | `INTEGER PRIMARY KEY AUTOINCREMENT`: increases and is never reused. Drives the history rule, paging and export order |
| `blob_id` | random 32-hex-character id from the sender, `UNIQUE` |
| `grp`, `sender_id` | group and sender (the sender is verified to be the caller) |
| `stored_at` | server unix time of insert |
| `capsule`, `enc_dek` | Umbral key wrapper for the per-blob DEK |
| `nonce`, `payload` | AES-256-GCM nonce and ciphertext |
| `payload_sha256`, `sender_sig` | integrity and the sender's Ed25519 signature |

The index `blobs_by_group (grp, seq)` serves listing and the history filter. Blob rows are
**never updated**: removing a member touches only `memberships` and `kfrags`.

---

## 7. Membership lifecycle

The server keeps its own membership state because a member can **leave** before the root
publishes the change, and because the history rule needs to know when each membership started.

```mermaid
stateDiagram-v2
  [*] --> active: manifest adds member (kfrag stored, access_from_seq = next seq)
  active --> left: POST leave (kfrag deleted)
  active --> removed: manifest drops member (kfrag deleted)
  left --> removed: manifest drops member
  removed --> active: later manifest re-adds member (fresh kfrag, new access_from_seq)
```

| State | Has kfrag | Can read or write | Notes |
|---|---|---|---|
| `active` | yes | yes | the only state that passes authorization |
| `left` | no | no | **sticky**: a manifest that still lists the member doesn't restore access (it carries no new kfrag) |
| `removed` | no | no | can return to `active` only through a later manifest with a fresh kfrag |

**`access_from_seq`**
- Set to the next blob sequence number when a membership becomes active, and kept unchanged
  while it stays active.
- With `share_history = false`, the member sees only blobs with `seq ≥ access_from_seq`, meaning
  blobs stored after the server applied the membership.
- Using the sequence number instead of a timestamp makes the boundary exact.

---

## 8. Key flows

### 8.1 Applying an update

```mermaid
sequenceDiagram
  participant Admin
  participant H as admin_update
  participant DB as Db (transaction)
  Admin->>H: POST UpdatePackage
  H->>H: UpdatePackage::verify(root_pk, current)
  H->>DB: BEGIN
  DB->>DB: insert manifest
  DB->>DB: upsert machines (status) and groups (share_history)
  loop each membership in the manifest
    alt kfrag in bundle
      DB->>DB: store kfrag, state = active, access_from_seq = next seq (or keep if already active)
    else no kfrag
      DB->>DB: must already be active or left (else abort)
    end
  end
  loop each non-removed server membership missing from the manifest
    DB->>DB: DELETE kfrag, state = removed
  end
  DB->>DB: COMMIT, then wal_checkpoint(TRUNCATE)
  H-->>Admin: {version}
```

The transaction is all or nothing. A crash before `COMMIT` leaves the previous state intact,
and the package can simply be uploaded again.

### 8.2 Put

```mermaid
sequenceDiagram
  participant M2
  participant S as Server
  M2->>S: POST /v1/blobs (signed)
  S->>S: authenticate (skew, machine active, signature, nonce)
  S->>S: sender_id == caller, id format, size
  S->>S: verify_sender (hash + Ed25519), capsule parses
  S->>S: caller active in group?
  S->>S: INSERT (UNIQUE blob_id)
  S-->>M2: 201 {blob_id, seq}
```

### 8.3 Get (proxy re-encryption)

```mermaid
sequenceDiagram
  participant M5
  participant S as Server
  M5->>S: GET /v1/blobs/{id} (signed)
  S->>S: authenticate
  rect rgb(240,240,240)
  Note over S: holding the DB lock
  S->>S: load blob → active membership? → history rule → kfrag → gpk, root signer key
  end
  S->>S: verify_kfrag(kfrag, signer, gpk, pk_M5)
  S->>S: cfrag = reencrypt(capsule, kfrag)
  S-->>M5: blob + cfrag
```

The server never decrypts. The cfrag is useful only to the holder of M5's Umbral secret key, and
M5 verifies it before using it.

### 8.4 Leave

`POST /v1/groups/{g}/leave` deletes the kfrag at once, so the leaver is denied immediately. The
signed request is kept for the root (`GET /v1/leaves`). The root later publishes a manifest
without the member, which moves the state from `left` to `removed`.

### 8.5 Remove or revoke

The root publishes a manifest without the member. `apply_update` deletes the kfrag and marks the
membership `removed`. With `machine revoke`, the machine's status also becomes `revoked`, so
`authenticate` rejects every request it makes.

### 8.6 Export for disaster recovery

`cipherloop-server export` opens the database, reads blobs filtered by `--group`, `--since`
(unix time) and `--ids`, and writes a `BlobExport` JSON file. It includes **no kfrags and no
keys**. The root decrypts the export offline with the group secret keys.

---

## 9. Error handling

All errors are returned as JSON `{"error": "<message>"}`.

| Status | Constructor | Used for |
|---|---|---|
| 400 | `bad_request` | malformed JSON, invalid package, bad blob or leave request |
| 401 | `unauthorized` | any authentication failure (generic message), plus distinct messages for skew and replay |
| 403 | `err(FORBIDDEN)` | put by a non-member, or `sender_id` isn't the caller |
| 404 | `not_found` | missing resources **and** every read denial (no existence leak) |
| 409 | `err(CONFLICT)` | stale update version, duplicate blob id |
| 413 | `err(PAYLOAD_TOO_LARGE)` | payload above `max_payload` |
| 500 | `internal` | database or crypto failures. Logged with `tracing::error`; the client sees only `internal error` |

---

## 10. Operator CLI and configuration

```text
cipherloop-server serve  --bind <addr>     (env CIPHERLOOP_BIND, default 127.0.0.1:8443)
                         --db <path>       (env CIPHERLOOP_DB,   default cipherloop.db)
                         --root-pub <file> (env CIPHERLOOP_ROOT_PUB, hex Ed25519 root public key)
                         --max-payload-mib <n> (default 64)
cipherloop-server export --db <path> [--group g] [--since unix_ts] [--ids id...] --out <file>
```

- **`root.pub`** is the file written by `cipherloop-root init`. Pinning it is the server's only
  trust anchor.
- **Logging** uses `tracing` with `RUST_LOG`-style filters (default `info`). It logs applied
  updates (version, kfrag count) and leaves. It never logs payloads or keys.
- **Deployment:** run behind a TLS-terminating reverse proxy. Back up the SQLite file, and
  encrypt and expire those backups (see [§11](#11-security-properties)).

---

## 11. Security properties

| Threat | Outcome |
|---|---|
| Attacker steals the server (database, memory, logs) | No plaintext and no secret keys: kfrags can't decrypt, and capsules need a member key or `gsk` |
| Removed or left member, with its own keys and a copy of the database taken after removal | Can't decrypt: its kfrag was deleted and securely overwritten, and other members' kfrags only re-encrypt to their keys |
| Revoked machine | Every request fails authentication |
| Non-member probes blob ids | Gets 404, the same as for a missing blob |
| Forged or tampered update package | Rejected by `UpdatePackage::verify` (root signature, chain, bundle hash, kfrag proofs) |
| Replayed old package | 409 (version not newer) |
| Captured request replayed | Rejected by the nonce table; expired timestamps are rejected by the skew check |
| Client uploads a blob claiming another sender | 403 (`sender_id` must equal the caller), and the signature check fails anyway |
| Server returns tampered data | Detected by the client: sender signature, AAD and cfrag proofs |
| Server serves a stale manifest | Detected by the agent's rollback check |

**What the server must be trusted for:**
- Actually deleting kfrags. A dishonest server that kept a removed member's kfrag could still
  serve it.
- Enforcing membership and the history policy.
- Availability.
- Not handing a member's kfrag to someone who also holds that member's key.

**Backups:** a backup taken before a removal still contains that member's kfrag. Encrypt server
backups and expire them.

**Metadata visible to the server:** group names, machine ids, blob sizes, timing, and who reads
what.

---

## 12. Limits and trade-offs

| Choice | Why | When to revisit |
|---|---|---|
| One SQLite connection behind a mutex | simple, consistent, enough at small scale | many concurrent writers: use a connection pool or Postgres |
| Payload stored inline in SQLite (64 MiB cap) | a single file to back up | large blobs: object storage plus streaming or chunked upload |
| Base64 payload in a JSON body | simple wire format | bandwidth-sensitive deployments: binary or multipart bodies |
| Plain HTTP | TLS is left to a standard proxy | built-in TLS if no proxy is available |
| Single proxy (threshold 1 of 1) | simplest Umbral setup | to remove trust in one server: M-of-N threshold proxies |
| Synchronous DB calls inside async handlers | short queries; the CPU-heavy re-encryption runs outside the lock | heavy load: `spawn_blocking` or a dedicated DB thread |
| `GET /v1/leaves` open to any authenticated machine | leave requests are signed and harmless to read | restrict to an admin role if desired |
| Nonce pruning on every request | no background task needed | high request rates: periodic pruning |

---

## 13. Tests

Server behaviour is exercised end to end in `crates/cipherloop-agent/tests/e2e.rs`, which starts
`router()` in-process on a random port with a temporary SQLite file.

| Scenario | Verifies |
|---|---|
| Cross-member reads; non-member get and put | membership enforcement; 404 for non-members; 403 for a forged put |
| Remove m3 from billing | 404 for m3; the kfrag bytes are on disk before removal and **gone after** (`secure_delete` + checkpoint); stolen database plus m3's key decrypts nothing, while the same attack with a member's key works |
| m6 joins ops (history on), m7 joins billing (history off) | the `access_from_seq` rule for both get and list |
| m5 leaves ops | immediate denial; `left` survives an unrelated manifest; root `apply-leaves`, then `removed` |
| Revoke m4 | 401 on every request; its blobs stay readable by others |
| Stale or tampered packages | 409 for a stale version; 400 for a tampered manifest |
| `request_authentication` test | skew rejection, nonce replay rejection, missing headers, unknown machine |
| Export | `export_blobs` feeds root recovery; recovery from a raw database copy |
