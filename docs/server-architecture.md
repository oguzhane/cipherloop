# cipherloop-server architecture

`cipherloop-server` is the online component. It stores blobs, holds the membership state
published by the root, and acts as the **proxy** in proxy re-encryption: when a member reads a
blob, the server converts the blob's capsule into a cfrag that only that member can use.

**The server holds no secret keys.**
- Its databases, memory and logs contain only public keys, kfrags (which can't decrypt),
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
6. [Wire format](#6-wire-format)
7. [Storage](#7-storage)
8. [Membership lifecycle](#8-membership-lifecycle)
9. [Key flows](#9-key-flows)
10. [Error handling](#10-error-handling)
11. [Operator CLI and configuration](#11-operator-cli-and-configuration)
12. [Security properties](#12-security-properties)
13. [Limits and trade-offs](#13-limits-and-trade-offs)
14. [Tests](#14-tests)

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
| Minimal disclosure | Serve each machine only its own groups' certificates (`GET /v1/me`); keep the manifest server-side |
| Disaster recovery support | `export` writes blobs only (no kfrags) for the offline root |

---

## 2. Code layout

| File | Contents |
|---|---|
| `src/main.rs` | the CLI binary: `serve` (starts axum), `info`, `export` (writes a `BlobExport` file), `leaves`, `import-kfrags`; `read_root_pub` |
| `src/lib.rs` | `Config`, `AppState`, `router()`, `export_blobs()`, `export_leaves()`, `db_info()`, `import_kfrags()`, error type, `authenticate()`, all HTTP handlers |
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
- `get_blob` copies what it needs (blob, kfrag, `gpk`, kfrag signing key) while holding the lock,
  then **releases it**.
- kfrag verification and re-encryption are the CPU-heavy elliptic-curve operations, and they
  run outside the lock.

**Body size limit**
- `DefaultBodyLimit` is `max_payload / 3 × 4 + 1 MiB`, because the payload is base64 inside JSON.
- `put_blob` additionally checks the decoded payload against `max_payload`.

**Transport**
- `serve --tls-cert FILE --tls-key FILE` (env `CIPHERLOOP_TLS_CERT` / `CIPHERLOOP_TLS_KEY`)
  serves HTTPS with rustls via `axum-server` (`tls.rs`). The PEM certificate chain (X.509 v3)
  and private key are loaded and checked at startup, including that the key matches.
- On SIGHUP (unix) both files are read again and swapped in for new connections. If that fails
  the error is logged and the previous certificate stays in use.
- `--allow-plain-http` (env `CIPHERLOOP_ALLOW_PLAIN_HTTP`) serves plain HTTP behind a
  TLS-terminating proxy. With neither option the server refuses to start.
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
| `POST /v1/admin/update` | root signature | `admin_update` | 200 `{version}` (also for re-uploading the current package) | 400 invalid package; 409 older than current |
| `GET /v1/me` | machine | `get_me` | 200 `{machine_id, groups: [{group_cert, membership_cert}]}` (own groups only) | 401 |
| `POST /v1/blobs` | machine | `put_blob` | 201 `{blob_id, seq}` | 400 bad blob, id or certificate; 401; 403 wrong sender, mismatched certificate or not a member; 409 id already exists in the group; 413 too large |
| `GET /v1/groups/{g}/blobs/{*id}` | machine | `get_blob` | 200 `{blob, seq, stored_at, cfrag}` | 401; 404 missing, not a member, history-blocked or no kfrag |
| `GET /v1/groups/{g}/blobs?after=&limit=` | machine | `list_blobs` | 200 `[BlobMeta]` | 401; 404 not a member |
| `POST /v1/groups/{g}/leave` | machine | `leave` | 204 | 400 mismatched, stale or badly signed request; 401; 404 not an active member |

### `admin_update`
1. Parse the body as an `UpdatePackage`.
2. Load the current manifest.
3. Run `UpdatePackage::verify(root_pk, current)`: root signature, chain link, structure, bundle
   hash, exact coverage of new memberships, and every kfrag.
4. On failure, return 409 if the version isn't newer than the current one (a stale or replayed
   package), otherwise 400.
5. Run `Db::apply_update` (see [§9.1](#91-applying-an-update)).

**Re-uploading the current package** (same version and hash) is accepted. It's verified against
the previous manifest, and only its kfrag step is re-run, so a crash between committing the
membership state and storing the kfrags can be completed.

### `get_me`
Returns the caller's **own** active memberships, each as a `GroupCert` plus the caller's
`MembershipCert`. This is all a machine learns about membership: there's no machine-facing
endpoint for the full manifest, other groups or member lists. The agent verifies both
certificates against its pinned root public key and checks rollback per group.

### `put_blob`
1. Authenticate (the signature covers the body).
2. Parse the `Blob`.
3. `sender_id` must equal the authenticated machine (otherwise 403).
4. `valid_blob_id`: the sender-chosen id follows the id rules (otherwise 400).
5. Size: `payload.len() ≤ max_payload` (otherwise 413).
6. `verify_sender` (payload hash plus Ed25519 signature, which also covers the certificate hash)
   and the capsule must parse.
7. `sender_cert` must be root-signed and name `blob.group`, the caller and the caller's key
   (otherwise 400 or 403).
8. The caller must be an **active** member of `blob.group` (otherwise 403).
9. Insert; a `UNIQUE(grp, blob_id)` conflict gives 409. Membership is checked first, so only
   members of the group can ever see a 409. Non-members can't probe which ids exist.

### `get_blob`
1. Authenticate.
2. **Under the lock:**
   - load the blob;
   - require an active membership in the blob's group;
   - load the group, and if `share_history` is off, require `blob.seq ≥ access_from_seq`;
   - load the caller's kfrag;
   - read the kfrag signing key from the current manifest.
3. **After releasing the lock:** `verify_kfrag(kfrag, kfrag_signing_pk, gpk, caller.umbral_pk)`, then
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
4. Run `Db::leave`: delete the kfrag first, then set the state to `left` and store the request
   in one transaction.

### Leave export (operator CLI, not HTTP)
`cipherloop-server leaves --out leaves.json` writes every stored leave request, oldest first. An
operator carries the file to the root, which runs `group apply-leaves`. Requests that were already
applied come back as `not_a_member` and are harmless. There's no HTTP endpoint, so machines can't
learn who left which group.

---

## 6. Wire format

This section is enough to write a compatible client in another language. Byte sizes below were
measured on a running server.

### 6.1 General rules

| Aspect | Rule |
|---|---|
| Transport | HTTPS (built-in, `--tls-cert`/`--tls-key`) or plain HTTP behind a TLS-terminating proxy (`--allow-plain-http`) |
| Bodies | UTF-8 JSON. Requests with a body send `content-type: application/json` |
| Responses | JSON. Exceptions: `GET /v1/health` returns plain `ok`, and `204` responses have no body |
| Byte fields | standard base64 **with padding** (RFC 4648 §4), never hex |
| `blob_id` | sender-chosen text: 1–200 bytes of `[A-Za-z0-9._/-]`, case-sensitive, with no leading or trailing `/`, no empty segment and no `.`/`..` segment. These characters need no percent-encoding, so the id appears literally in the path |
| Integers | JSON numbers (unsigned 64-bit). Times are unix seconds (UTC) |
| Identifiers | machine ids and group names match `[a-z0-9][a-z0-9._-]{0,63}` |
| Field order | irrelevant in JSON; signatures cover the canonical encoding ([§6.4](#64-signed-bytes)), never JSON text |
| Unknown fields | ignored when parsing |
| Errors | `{"error": "<message>"}` with the status codes in [§10](#10-error-handling) |

### 6.2 Field encodings and sizes

| Field | Raw bytes | Base64 chars | Content |
|---|---|---|---|
| `ed25519_pk` | 32 | 44 | Ed25519 public key |
| `umbral_pk`, `gpk`, `kfrag_signing_pk` | 33 | 44 | compressed secp256k1 point (SEC1) |
| `prev_hash`, `kfrag_bundle_hash`, `payload_sha256` | 32 | 44 | SHA-256 digest |
| `root_sig`, `sender_sig`, `sig` | 64 | 88 | Ed25519 signature |
| `nonce` (blob) | 12 | 16 | AES-GCM nonce |
| `capsule` | 105 | 140 | Umbral `Capsule` |
| `enc_dek` | 72 | 96 | the 32-byte DEK under Umbral's built-in encryption (32 + 24-byte nonce + 16-byte tag) |
| `kfrag` | 310 | 416 | Umbral `KeyFrag` |
| `cfrag` | 381 | 508 | Umbral `CapsuleFrag`, including its proof of correct re-encryption |
| `payload` | plaintext + 16 | – | AES-256-GCM ciphertext followed by its 16-byte tag |
| `gversion`, `gversion_from`, `issued_at` | – | – | JSON numbers |

Umbral objects (`capsule`, `kfrag`, `cfrag`) use the `umbral-pre` default MessagePack
serialization, and those bytes are then base64-encoded. Public keys use the compressed 33-byte
form, not MessagePack.

### 6.3 Request authentication headers

Every endpoint except `/v1/health` and `/v1/admin/update` requires these headers:

```http
POST /v1/blobs HTTP/1.1
content-type: application/json
x-cl-machine: m1
x-cl-ts: 1797379838
x-cl-nonce: d1ff45e7a09d6f74368e6d678ed2b52c
x-cl-sig: gvk8DibRj8g4BX0gkFXU5n8tIQdZps6Rgh5q5OwndIQR2qSU6TnqizWPPrubiZZsnVy/PBwSTldPZ+HUCx41Cg==

{ …blob JSON… }
```

| Header | Format |
|---|---|
| `x-cl-machine` | machine id |
| `x-cl-ts` | decimal unix seconds; must be within ±300 s of the server clock |
| `x-cl-nonce` | 32 hex characters (16 random bytes), unique per request |
| `x-cl-sig` | base64 Ed25519 signature over the request's signing bytes ([§6.4](#64-signed-bytes)) |

`GET` requests have an empty body, so the body hash is `SHA-256("")`.

### 6.4 Signed bytes

All signed or hashed data uses the canonical encoding `Enc` from `cipherloop-core`. Each field is
written as a 4-byte big-endian length followed by the bytes. A `u64` is written as 8 big-endian
bytes, so with its prefix it takes 12 bytes. A `bool` is one byte, `0x00` or `0x01`. The first
field is always the domain tag.

```text
Enc(tag, f1, f2, …) = len(tag) ‖ tag ‖ len(f1) ‖ f1 ‖ len(f2) ‖ f2 ‖ …      (len = u32 big-endian)
```

| What | Signed or hashed bytes |
|---|---|
| Request (`x-cl-sig`) | `Enc("cipherloop/v1/req", METHOD, path_and_query, SHA-256(body), u64 ts, nonce)`. `METHOD` is upper-case; `path_and_query` is exactly as sent, for example `/v1/groups/ops/blobs?after=3&limit=100` |
| Blob (`sender_sig`) | `Enc("cipherloop/v1/blob", blob_id, group, sender_id, capsule, enc_dek, nonce, payload_sha256, SHA-256(sender_cert signing bytes))` |
| Group certificate (`root_sig`) | `Enc("cipherloop/v1/group-cert", group, u64 gversion, gpk, kfrag_signing_pk, u64 issued_at)` |
| Membership certificate (`root_sig`) | `Enc("cipherloop/v1/membership-cert", group, u64 gversion_from, machine_id, ed25519_pk, u64 issued_at)` |
| Payload AAD | `Enc("cipherloop/v1/payload", blob_id, group, sender_id)` |
| Leave (`sig`) | `Enc("cipherloop/v1/leave", group, machine_id, u64 ts)` |
| Enrollment (`sig`) | `Enc("cipherloop/v1/enroll", id, ed25519_pk, umbral_pk)` |
| Manifest (`root_sig`; `hash` = SHA-256 of these bytes) | `Enc("cipherloop/v1/manifest", u64 version, prev_hash, u64 created_at, kfrag_signing_pk, u64 n_machines, {id, ed25519_pk, umbral_pk, bool active}…, u64 n_groups, {name, u64 gversion, gpk, bool share_history, u64 n_members, member…}…, kfrag_bundle_hash, cert_bundle_hash)` |
| `kfrag_bundle_hash` | `SHA-256(Enc("cipherloop/v1/kfrag-bundle", u64 n, {group, machine_id, kfrag}…))` |
| Kfrag reissue (`root_sig`) | `Enc("cipherloop/v1/kfrag-reissue", u64 manifest_version, manifest_hash, kfrag_bundle_hash(kfrags))` |
| `cert_bundle_hash` | `SHA-256(Enc("cipherloop/v1/cert-bundle", u64 n, {SHA-256(group cert), root_sig}…, u64 m, {SHA-256(membership cert), root_sig}…))` |

Strings are encoded as their UTF-8 bytes. Byte fields are the raw bytes, not base64.

### 6.5 Endpoint messages

The samples below are from the demo. Long base64 values are shortened to `…`.

#### `POST /v1/admin/update`: `UpdatePackage`

Request body (also the content of a `.clu` file written by `cipherloop-root export`):

```json
{
  "manifest": {
    "version": 4,
    "prev_hash": "+OFS8se9RNLtE203EQ4b…=",
    "created_at": 1797379838,
    "kfrag_signing_pk": "A98xlovtViGZFizdPAgt…",
    "machines": [
      { "id": "m1", "ed25519_pk": "jlyjEJcUasEDQpOxYdfE…=", "umbral_pk": "Ax5TpaF9XNLvo+RR6JZx…", "status": "active" },
      { "id": "m3", "ed25519_pk": "…", "umbral_pk": "…", "status": "active" }
    ],
    "groups": [
      { "name": "finance", "gversion": 1, "gpk": "A9g9UZU+ow3YwNVhNp2J…", "share_history": false, "members": ["m2", "m4"] },
      { "name": "ops",     "gversion": 3, "gpk": "AoXCu7YhubVYIyC40gp0…", "share_history": true,  "members": ["m1", "m2", "m4"] }
    ],
    "kfrag_bundle_hash": "iGhM46BPNbPadCPLtzly…=",
    "cert_bundle_hash": "Qx2c0b6r1mJd7tYvA3nK…=",
    "root_sig": "4/fQmy4ol0/VnJ4DF/lP…=="
  },
  "kfrags": [
    { "group": "ops", "machine_id": "m4", "kfrag": "lZHEIQMHk5DQ++Ig/DSq…" }
  ],
  "group_certs": [
    { "group": "ops", "gversion": 3, "gpk": "AoXCu7YhubVYIyC40gp0…", "kfrag_signing_pk": "A98xlovtViGZFizdPAgt…",
      "issued_at": 1797379838, "root_sig": "AGMnIJYzdf+rL6C3XQPO…==" }
  ],
  "membership_certs": [
    { "group": "ops", "gversion_from": 3, "machine_id": "m4", "ed25519_pk": "+w4zOz27U3SfjS/v7EhC…=",
      "issued_at": 1797379838, "root_sig": "KenezuSDAtOCTiz4DUPi…==" }
  ]
}
```

| Field | Notes |
|---|---|
| `machines` | sorted by `id`; `status` is `"active"` or `"revoked"`. Revoked machines stay listed |
| `groups` | sorted by `name`; `members` sorted and unique |
| `kfrags`, `membership_certs` | sorted by `(group, machine_id)`. Each must contain exactly the memberships that are new compared with the previous manifest, and an empty list `[]` when there are none |
| `group_certs` | sorted by `group`; exactly the groups that are new or whose `gversion` changed |
| `gversion` | starts at 1; goes up by one when a group's members or `share_history` change |

Response `200`:

```json
{ "version": 4 }
```

#### `GET /v1/me`: `MeResponse`

Only the caller's own active groups. There are no member lists and nothing about other groups:

```json
{
  "machine_id": "m4",
  "groups": [
    {
      "group_cert": { "group": "ops", "gversion": 3, "gpk": "AoXCu7YhubVYIyC40gp0…",
                      "kfrag_signing_pk": "A98xlovtViGZFizdPAgt…", "issued_at": 1797379838,
                      "root_sig": "AGMnIJYzdf+rL6C3XQPO…==" },
      "membership_cert": { "group": "ops", "gversion_from": 3, "machine_id": "m4",
                           "ed25519_pk": "+w4zOz27U3SfjS/v7EhC…=", "issued_at": 1797379838,
                           "root_sig": "KenezuSDAtOCTiz4DUPi…==" }
    }
  ]
}
```

There's no machine-facing endpoint for the manifest.

#### `POST /v1/blobs`: `Blob`

Request body:

```json
{
  "blob_id": "reports/2026/q4",
  "group": "ops",
  "sender_id": "m1",
  "capsule": "k8QhAy3bCKJ5hHw1iuPi…",
  "enc_dek": "VFxlXNFvUQtSBfr4jjzh…",
  "nonce": "xqoTKp81300KmnyV",
  "payload": "YQxJqWsttLBgEzCgSzo/…",
  "payload_sha256": "kGQh53rZR6PjloanceW1…=",
  "sender_cert": { "group": "ops", "gversion_from": 1, "machine_id": "m1",
                   "ed25519_pk": "jlyjEJcUasEDQpOxYdfE…=", "issued_at": 1797379825,
                   "root_sig": "…==" },
  "sender_sig": "F+yZ7o7IUu+PcSC/hTrd…=="
}
```

| Rule | Error |
|---|---|
| `sender_id` must equal `x-cl-machine` | 403 |
| `blob_id` must follow the id rules and not already exist in the group | 400 / 409 |
| `payload_sha256 == SHA-256(payload)`, and `sender_sig` must verify | 400 |
| decoded `payload` must be at most `max_payload` (64 MiB by default) | 413 |
| `sender_cert` must be root-signed and name the blob's `group`, the caller and the caller's key | 400 / 403 |
| the caller must be an active member of `group` | 403 |

Response `201`:

```json
{ "blob_id": "reports/2026/q4", "seq": 1 }
```

#### `GET /v1/groups/{group}/blobs/{blob_id}`: `GetBlobResponse`

The id may contain `/`, for example `GET /v1/groups/ops/blobs/reports/2026/q4.pdf`. Membership
of `{group}` is checked **before** the lookup, so a non-member gets the same 404 whether or not
the id exists.

```json
{
  "blob": { "blob_id": "reports/2026/q4", "group": "ops", "sender_id": "m1", "capsule": "…", "enc_dek": "…",
            "nonce": "…", "payload": "…", "payload_sha256": "…", "sender_cert": { … }, "sender_sig": "…" },
  "seq": 1,
  "stored_at": 1797379825,
  "cfrag": "…(508 base64 chars)…"
}
```

- `blob` is byte-for-byte what the sender uploaded, including the sender's certificate, which
  the reader verifies instead of looking the sender up in a directory.
- `cfrag` is freshly computed for the caller on every request, from the caller's kfrag. It's
  useless to anyone else.

#### `GET /v1/groups/{group}/blobs?after=<seq>&limit=<n>`: `[BlobMeta]`

```json
[
  { "blob_id": "reports/2026/q4", "group": "ops", "sender_id": "m1",
    "seq": 1, "stored_at": 1797379825, "size": 57 }
]
```

- `size` is the encrypted payload length in bytes.
- Results are ordered by `seq`.
- `after` defaults to `0`; `limit` defaults to `100` and is clamped to 1–1000.
- To page, pass the last `seq` as `after`.

#### `POST /v1/groups/{group}/leave`: `LeaveRequest`

Request body:

```json
{ "group": "finance", "machine_id": "m2", "ts": 1797379838, "sig": "coc6MayWDrIdqhgd+Dhn…==" }
```

`machine_id` must equal `x-cl-machine`, and `group` must equal the path segment. `ts` must be
within ±300 s of the server clock. Response: `204` with no body.

#### Error response (any endpoint)

```json
{ "error": "not a member of this group" }
```

### 6.6 Files exchanged offline

| File | Produced by | Format |
|---|---|---|
| `root.pub` | `cipherloop-root init` | 64 hex characters (the root public key, Ed25519) and a newline |
| `update-vN.clu` | `cipherloop-root export` | `UpdatePackage` JSON (the same as the `admin/update` body) |
| `enroll-<id>.req` | `cipherloop-agent init` | `{"id", "ed25519_pk", "umbral_pk", "sig"}` (see §6.4 for the signed bytes) |
| `leaves.json` | `cipherloop-server leaves` | `[LeaveRequest]`, oldest first |
| `reissue.clk` | `cipherloop-root reissue-kfrags` | `KfragReissue` JSON, read by `cipherloop-server import-kfrags` (see below) |
| `blobs.clx` | `cipherloop-server export` | `{"exported_at": <unix>, "blobs": [Blob, …]}` |

`reissue.clk` example:

```json
{
  "manifest_version": 7,
  "manifest_hash": "Qx2c0b6r1mJd7tYvA3nK…=",
  "kfrags": [
    { "group": "ops", "machine_id": "m1", "kfrag": "lZHEIQMHk5DQ++Ig/DSq…" },
    { "group": "ops", "machine_id": "m2", "kfrag": "lZHEIQPa8Hb0YtqR2wLc…" }
  ],
  "root_sig": "c1Fk2vX9…=="
}
```

`kfrags` covers exactly the memberships of manifest `manifest_version`, sorted by
`(group, machine_id)`.

### 6.7 Body size

The server rejects request bodies larger than `max_payload / 3 × 4 + 1 MiB`. Base64 makes a
payload about a third larger, and the extra MiB covers the rest of the JSON. That's 86 MiB with
the 64 MiB default.

---

## 7. Storage

The server uses three SQLite files:

| File | Contents | Backed up |
|---|---|---|
| `server.db` (`--db`) | blobs and all non-secret state: manifests, machines, groups, memberships, certificates, leaves | yes, with Litestream (see [`backup.md`](backup.md)) |
| `<stem>-kfrags.db` (`--kfrag-db`) | kfrags (one per active membership) | **no**: secret-equivalent; reissued by the root after a loss |
| `<stem>-nonces.db` (`--nonce-db`) | recent request nonces only | no: ephemeral, written on every request |

Serving instances open all three (`Db::open_for_serving`). Offline commands (`export`,
`leaves`) open only `server.db`; `info` also reads the kfrag database if it exists.

**Serving lock.** `serve` holds an exclusive lock on `<stem>.lock` next to `server.db` for as
long as it runs. `import-kfrags` takes the same lock, so it refuses to run while the server is
serving, and two servers can't share one database. Without it, an import could store a kfrag
for a member the running server removes or lets leave at the same moment.

### Importing reissued kfrags (`import-kfrags`)
After the kfrag database is lost (for example after a restore), the root signs fresh kfrags
for its latest manifest (`cipherloop-root reissue-kfrags`). With the server stopped, the
operator runs `cipherloop-server import-kfrags reissue.clk` on the server host, which:
1. takes the serving lock (fails if the server is running);
2. requires the reissue to be for the server's **current** manifest version, with a hint either
   to re-run the reissue (older) or to upload the missing update packages first (newer);
3. runs `KfragReissue::verify`: root signature, manifest hash, exact coverage, every kfrag;
4. stores kfrags **only for memberships active on this server**. A member who left (server-side
   state the root may not know yet) is skipped. It prints how many were stored and skipped.

**Cross-file ordering.** SQLite can't commit atomically across WAL databases, so kfrag writes are
ordered to fail safe:
- **Removal or leave:** the kfrag is deleted before the membership changes.
- **New membership:** the membership is committed before the kfrag is stored.
- **Startup:** kfrags without an active membership are deleted. A legacy `kfrags` table found
  in `server.db` is moved to the kfrag database and dropped.

A crash can only leave an active member without a kfrag, never a removed member with one.

### Connection settings (all files)

| Setting | Why |
|---|---|
| `busy_timeout = 5 s` | wait instead of failing when another process (for example Litestream's checkpoint) briefly holds a lock |
| `PRAGMA secure_delete = ON` | SQLite overwrites deleted content with zeros, so a removed member's kfrag doesn't survive in free pages |
| `PRAGMA journal_mode = WAL` | write-ahead log: readers don't block writers; good durability |
| `PRAGMA synchronous = FULL` | fsync on commit; committed changes survive power loss |
| `wal_checkpoint(TRUNCATE)` on the kfrag database after every kfrag delete or insert, and on `server.db` after `apply_update` and `leave` (the latter skipped with `--litestream`, where Litestream owns checkpointing) | moves changes into the main file and truncates the WAL, so a deleted kfrag doesn't linger in the log |

### Schema

```mermaid
erDiagram
  manifests { int version PK  blob hash  text body  int applied_at }
  machines  { text id PK  blob ed25519_pk  blob umbral_pk  text status }
  groups    { text name PK  blob gpk  int share_history }
  memberships { text grp PK  text machine PK  text state  int access_from_seq }
  kfrags    { text grp PK  text machine PK  blob kfrag }
  blobs     { int seq PK  text blob_id  text grp  text sender_id  int stored_at  blob capsule  blob enc_dek  blob nonce  blob payload  blob payload_sha256  blob sender_sig  text sender_cert }
  group_certs { text grp PK  int gversion  text body }
  membership_certs { text grp PK  text machine PK  text body }
  leaves    { int id PK  text grp  text machine  text request  int created_at }
  groups ||--o{ memberships : has
  machines ||--o{ memberships : "member of"
  memberships ||--o| kfrags : "active has one"
  groups ||--o{ blobs : contains
  groups ||--|| group_certs : "latest cert"
  memberships ||--|| membership_certs : "cert"
  machines ||--o{ blobs : sends
```

| Table | Contents | Written by | Read by |
|---|---|---|---|
| `manifests` | every applied manifest as JSON, plus its chain hash. Never served to machines | `apply_update` | `admin_update` (current), `get_blob` (kfrag signing key) |
| `machines` | machine id, keys and `active`/`revoked` status (a copy of the manifest) | `apply_update` | `authenticate` |
| `groups` | group name, `gpk`, `share_history` | `apply_update` | `get_blob`, `list_blobs` |
| `memberships` | server-side membership state and `access_from_seq` | `apply_update`, `leave` | every authorization check |
| `kfrags` (in the kfrag database) | one re-encryption key per **active** (group, machine) | `apply_update` (insert/delete), `leave` (delete), `import-kfrags` (offline), startup reconciliation | `get_blob` |
| `group_certs` | the latest root-signed `GroupCert` per group | `apply_update` | `get_me` |
| `membership_certs` | the root-signed `MembershipCert` per (group, machine). Kept after removal | `apply_update` | `get_me` |
| `blobs` | encrypted blobs (see below) | `put_blob` | `get_blob`, `list_blobs`, `export` |
| `leaves` | signed leave requests | `leave` | `cipherloop-server leaves` (operator CLI) |
| `nonces` (in the nonce database) | recently used request nonces | `authenticate` | `authenticate` |

### The `blobs` table

| Column | Meaning |
|---|---|
| `seq` | `INTEGER PRIMARY KEY AUTOINCREMENT`: increases and is never reused. Drives the history rule, paging and export order |
| `blob_id` | sender-chosen id; `UNIQUE (grp, blob_id)`, so ids are unique per group |
| `grp`, `sender_id` | group and sender (the sender is verified to be the caller) |
| `stored_at` | server unix time of insert |
| `capsule`, `enc_dek` | Umbral key wrapper for the per-blob DEK |
| `nonce`, `payload` | AES-256-GCM nonce and ciphertext |
| `payload_sha256`, `sender_sig` | integrity and the sender's Ed25519 signature |
| `sender_cert` | the sender's root-signed `MembershipCert` (JSON), returned with the blob so readers can verify the sender |

The index `blobs_by_group (grp, seq)` serves listing and the history filter. Blob rows are
**never updated**: removing a member touches only `memberships` and `kfrags`.

---

## 8. Membership lifecycle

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

## 9. Key flows

### 9.1 Applying an update

```mermaid
sequenceDiagram
  participant Admin
  participant H as admin_update
  participant K as kfrag database
  participant DB as server.db
  Admin->>H: POST UpdatePackage
  H->>H: UpdatePackage::verify(root_pk, current)
  H->>H: validate: every membership without a kfrag in the bundle is already active or left
  H->>K: 1. DELETE kfrags of memberships missing from the manifest; checkpoint
  H->>DB: 2. BEGIN
  DB->>DB: insert manifest; upsert machines and groups; group and membership certs
  DB->>DB: memberships with a bundled kfrag: state = active, access_from_seq = next seq (or keep)
  DB->>DB: memberships missing from the manifest: state = removed
  DB->>DB: COMMIT, then wal_checkpoint(TRUNCATE) unless --litestream
  H->>K: 3. INSERT bundled kfrags (active memberships only); checkpoint
  H-->>Admin: {version}
```

Each step is atomic within its file:
- **Crash after step 1:** removed members already lost access, and the package can be
  re-uploaded as a new version.
- **Crash after step 2:** new members have no kfrag yet. Re-uploading the same (now current)
  package completes step 3.

### 9.2 Put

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

### 9.3 Get (proxy re-encryption)

```mermaid
sequenceDiagram
  participant M5
  participant S as Server
  M5->>S: GET /v1/groups/{g}/blobs/{id} (signed)
  S->>S: authenticate
  rect rgb(240,240,240)
  Note over S: holding the DB lock
  S->>S: load blob → active membership? → history rule → kfrag → gpk, kfrag signing key
  end
  S->>S: verify_kfrag(kfrag, kfrag_signing_pk, gpk, pk_M5)
  S->>S: cfrag = reencrypt(capsule, kfrag)
  S-->>M5: blob + cfrag
```

The server never decrypts. The cfrag is useful only to the holder of M5's Umbral secret key, and
M5 verifies it before using it.

### 9.4 Leave

`POST /v1/groups/{g}/leave` deletes the kfrag at once (before the membership changes), so the leaver is denied immediately. The
signed request is kept for the root (`cipherloop-server leaves`). The root later publishes a manifest
without the member, which moves the state from `left` to `removed`.

### 9.5 Remove or revoke

The root publishes a manifest without the member. `apply_update` deletes the kfrag and marks the
membership `removed`. With `machine revoke`, the machine's status also becomes `revoked`, so
`authenticate` rejects every request it makes.

### 9.6 Export for disaster recovery

`cipherloop-server export` opens the database, reads blobs filtered by `--group`, `--since`
(unix time) and `--ids`, and writes a `BlobExport` JSON file. It includes **no kfrags and no
keys**. The root decrypts the export offline with the group secret keys.

---

## 10. Error handling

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

## 11. Operator CLI and configuration

```text
cipherloop-server serve  --bind <addr>     (env CIPHERLOOP_BIND, default 127.0.0.1:8443)
                         --db <path>       (env CIPHERLOOP_DB,   default cipherloop.db)
                         --root-pub <file> (env CIPHERLOOP_ROOT_PUB, hex root public key)
                         --max-payload-mib <n> (default 64)
                         --kfrag-db <path> (env CIPHERLOOP_KFRAG_DB, default <db stem>-kfrags.db)
                         --nonce-db <path> (env CIPHERLOOP_NONCE_DB, default <db stem>-nonces.db)
                         --litestream      (env CIPHERLOOP_LITESTREAM; Litestream owns WAL checkpoints)
cipherloop-server info   --db <path> [--kfrag-db <path>]  (manifest version, counts, kfrags, missing kfrags)
cipherloop-server export --db <path> [--group g] [--since unix_ts] [--ids id...] --out <file>
cipherloop-server leaves --db <path> --out <file>     (member-signed leave requests for the root)
cipherloop-server import-kfrags <reissue.clk> --db <path> --root-pub <file> [--kfrag-db <path>]
                                                      (server stopped; root-reissued kfrags)
```

- **`root.pub`** is the file written by `cipherloop-root init`. Pinning it is the server's only
  source of trust.
- **Logging** uses `tracing` with `RUST_LOG`-style filters (default `info`). It logs applied
  updates (version, kfrag count) and leaves. It never logs payloads or keys.
- **Deployment:** serve HTTPS with `--tls-cert`/`--tls-key` (send SIGHUP after renewing the
  certificate), or run behind a TLS-terminating reverse proxy with `--allow-plain-http`. Back
  up the SQLite file, and
  encrypt and expire those backups (see [§12](#12-security-properties)).

---

## 12. Security properties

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
| Server injects a blob signed by a non-member | Rejected by the reader: the root-signed sender certificate must be for the blob's group |
| Server serves an older group certificate | Detected by the agent's per-group rollback check |
| A machine tries to learn other groups or members | Nothing to fetch: `/v1/me` returns only its own groups, and there's no manifest or leaves endpoint |

**What the server must be trusted for:**
- Actually deleting kfrags. A dishonest server that kept a removed member's kfrag could still
  serve it.
- Enforcing membership and the history policy.
- Availability.
- Not handing a member's kfrag to someone who also holds that member's key.

**Backups:** only `server.db` is backed up, and it contains no kfrags, so a backup can't
decrypt anything, even together with a removed member's key. Never back up the kfrag database.
After a loss of it, the root reissues kfrags for current members (see [`backup.md`](backup.md)).

**Metadata visible to the server:** group names, machine ids, blob sizes, timing, and who reads
what.

---

## 13. Limits and trade-offs

| Choice | Why | When to revisit |
|---|---|---|
| One SQLite connection behind a mutex | simple, consistent, enough at small scale | many concurrent writers: use a connection pool or Postgres |
| Payload stored inline in SQLite (64 MiB cap) | a single file to back up | large blobs: object storage plus streaming or chunked upload |
| Base64 payload in a JSON body | simple wire format | bandwidth-sensitive deployments: binary or multipart bodies |
| Built-in TLS from PEM files, reloaded on SIGHUP | works without a proxy; renewals need no restart | automatic certificates (ACME) |
| Single proxy (threshold 1 of 1) | simplest Umbral setup | to remove trust in one server: M-of-N threshold proxies |
| Synchronous DB calls inside async handlers | short queries; the CPU-heavy re-encryption runs outside the lock | heavy load: `spawn_blocking` or a dedicated DB thread |
| Readers prove a sender **was** a member, not that it still was when sending | the root is offline and the server is untrusted for time; the server enforces send-time membership | if needed: short-lived membership certificates |
| Nonce pruning on every request | no background task needed | high request rates: periodic pruning |

---

## 14. Tests

Server behaviour is exercised end to end in `crates/cipherloop-agent/tests/e2e/` (see [`testing.md`](testing.md)), which starts
`router()` in-process on a random port with a temporary SQLite file.

| Scenario | Verifies |
|---|---|
| Cross-member reads; non-member get and put | membership enforcement; 404 for non-members; 403 for a forged put that reuses a certificate from another group |
| Sender-chosen ids | a duplicate in the same group gets 409; the same id in another group is accepted; an invalid id (`../escape`) gets 400; a non-member gets 403 (not 409) on put and the same 404 for an existing or missing id on get |
| Minimal disclosure | `/v1/me` lists only the caller's groups and leaks no other group or member; `/v1/manifest` and `/v1/leaves` return 404; a removed member gets an empty group list |
| Remove m3 from billing | 404 for m3; the kfrag bytes are on disk before removal and **gone after** (`secure_delete` + checkpoint); stolen database plus m3's key decrypts nothing, while the same attack with a member's key works |
| m6 joins ops (history on), m7 joins billing (history off) | the `access_from_seq` rule for both get and list |
| m5 leaves ops | immediate denial; `left` survives an unrelated manifest; root `apply-leaves`, then `removed` |
| Revoke m4 | 401 on every request; its blobs stay readable by others |
| Stale or tampered packages | 409 for a stale version; 400 for a tampered manifest; a server holding only older packages is rejected by agents (per-group rollback) |
| `request_authentication` test | skew rejection, nonce replay rejection, missing headers, unknown machine |
| Export | `export_blobs` feeds root recovery; recovery from a raw database copy |
| Storage split | `server.db` never contains kfrag bytes or nonces; replay protection works through the nonce database; the WAL is truncated after a removal by default and left to Litestream with `--litestream`; `info` reports kfrag counts |
| kfrag recovery | a root reissue restores current members only (removed and left members get nothing); an older, forged or unsigned reissue is refused; `import-kfrags` refuses while the server runs; re-uploading the current package completes a failed kfrag step |
| Litestream (`scripts/litestream-check.sh`) | real replication under concurrent writes, restore, root recovery, and serving from the restored database after a kfrag reissue |
