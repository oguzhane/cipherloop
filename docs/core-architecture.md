# cipherloop-core architecture

`cipherloop-core` is the library shared by the three binaries (`cipherloop-root`,
`cipherloop-server`, `cipherloop-agent`). It holds the data types, the canonical byte encodings,
the cryptographic wrappers and every verification rule. All security decisions are made here,
so the root, the server and the machines cannot disagree about what is valid.

**What it deliberately doesn't contain:**
- networking
- storage, filesystem or database access
- clocks other than `now_unix()`
- global state

The protocol itself is specified in [`spec.md`](spec.md). This document explains how the core
crate implements it and defines every term it uses.

## Contents

1. [Module map](#1-module-map)
2. [Building blocks (`crypto`)](#2-building-blocks-crypto)
3. [Proxy re-encryption (Umbral)](#3-proxy-re-encryption-umbral)
4. [Keys](#4-keys)
5. [Canonical encoding (`encoding`)](#5-canonical-encoding-encoding)
6. [Manifest and update package (`manifest`)](#6-manifest-and-update-package-manifest)
7. [Blob (`blob`)](#7-blob-blob)
8. [Messages: enrollment, leave, signed requests](#8-messages-enrollment-leave-signed-requests)
9. [Sealed files (`sealed`)](#9-sealed-files-sealed)
10. [Errors (`error`)](#10-errors-error)
11. [End-to-end walkthrough](#11-end-to-end-walkthrough)
12. [Design rules and invariants](#12-design-rules-and-invariants)
13. [Tests](#13-tests)
14. [Glossary](#14-glossary)

---

## 1. Module map

```mermaid
flowchart TB
  subgraph core["cipherloop-core"]
    lib["lib<br/>valid_name, now_unix"]
    err["error<br/>Error, Result"]
    enc["encoding<br/>Enc, b64"]
    cr["crypto<br/>Umbral · Ed25519 · AES-GCM · SHA-256"]
    man["manifest<br/>Manifest, UpdatePackage, verify_chain"]
    cert["cert<br/>GroupCert, MembershipCert, MeResponse"]
    blob["blob<br/>Blob seal / open / verify"]
    req["request<br/>signed HTTP headers"]
    enr["enroll<br/>EnrollRequest, fingerprint"]
    lv["leave<br/>LeaveRequest"]
    sea["sealed<br/>Argon2id + AES-GCM files"]
    man --> enc & cr & cert
    cert --> enc & cr
    blob --> enc & cr & cert
    req --> enc & cr
    enr --> enc & cr
    lv --> enc & cr
    sea --> cr
  end
  root["cipherloop-root"] --> core
  server["cipherloop-server"] --> core
  agent["cipherloop-agent"] --> core
```

| Module | File | Public items | Used by |
|---|---|---|---|
| `lib` | `lib.rs` | `valid_name`, `now_unix`, re-exports `Error`, `Result` | all |
| `error` | `error.rs` | `Error` | all |
| `encoding` | `encoding.rs` | `Enc`, `b64` (serde helper), `b64_encode`, `b64_decode` | everything that signs or hashes |
| `crypto` | `crypto.rs` | `random_bytes`, `sha256`, `ed25519_*`, `umbral_*`, `to/from_umbral_bytes`, `generate_kfrag`, `verify_kfrag`, `reencrypt`, `aead_seal`, `aead_open`, re-exported key types | all |
| `manifest` | `manifest.rs` | `MachineStatus`, `MachineEntry`, `GroupEntry`, `Manifest`, `KfragEntry`, `kfrag_bundle_hash`, `cert_bundle_hash`, `UpdatePackage`, `KfragReissue`, `verify_chain` | root builds it, server applies it (machines never receive it) |
| `cert` | `cert.rs` | `GroupCert`, `MembershipCert`, `MyGroup`, `MeResponse` | root issues them, server stores and serves them, agent verifies them |
| `blob` | `blob.rs` | `Blob`, `GetBlobResponse`, `BlobMeta`, `BlobExport`, `valid_blob_id` | agent seals and opens, server validates, root recovers |
| `request` | `request.rs` | `H_*` header names, `MAX_SKEW_SECS`, `NONCE_TTL_SECS`, `signing_bytes`, `sign`, `RequestAuth` | agent signs, server verifies |
| `enroll` | `enroll.rs` | `EnrollRequest`, `key_fingerprint` | agent creates, root verifies |
| `leave` | `leave.rs` | `LeaveRequest` | agent creates, server and root verify |
| `sealed` | `sealed.rs` | `KdfParams`, `SealedFile`, `seal`, `open` | root state file, optional machine key file |

**Dependencies:**
- **Crypto:** `umbral-pre` (with `serde` and `default-serialization`), `ed25519-dalek`, `aes-gcm`,
  `sha2`, `argon2`, `getrandom`, `zeroize`.
- **Utilities:** `serde`, `serde_json`, `base64`, `hex`, `thiserror`.

---

## 2. Building blocks (`crypto`)

| Term | Plain meaning | Function(s) |
|---|---|---|
| **Randomness** | Unpredictable bytes from the operating system. The only source of randomness in the crate | `random_bytes::<N>()` (via `getrandom`; panics if the OS RNG is unavailable) |
| **Hash (SHA-256)** | A one-way, 32-byte fingerprint of data: any change gives a completely different result | `sha256(data)` |
| **Digital signature (Ed25519)** | Proof that the holder of a secret key approved exactly these bytes | `ed25519_generate()`, `ed25519_sign(sk, msg)`, `ed25519_verify(pk, msg, sig, what)` |
| **Strict verification** | Rejects non-canonical signatures and weak public keys, so there is exactly one valid signature form | `ed25519_verify` calls `verify_strict` |
| **Symmetric authenticated encryption (AES-256-GCM)** | One 32-byte key both encrypts and decrypts, and any change to the ciphertext or AAD is detected | `aead_seal(key, nonce, aad, pt)`, `aead_open(key, nonce, aad, ct)` |
| **Nonce** | A 12-byte value that must never repeat for the same key. Here it is random and stored next to the ciphertext | callers pass `random_bytes::<12>()` |
| **AAD (additional authenticated data)** | Labels that are not encrypted but are bound to the ciphertext; decryption fails if they differ | the payload AAD in `blob.rs` |
| **Zeroize** | Overwriting secrets in memory when they go out of scope | `Zeroizing<…>` wrappers for DEKs, seeds and decrypted files |

`ed25519_verify` takes a `what` label, which is reported in `Error::BadSignature(what)`, so
callers learn which check failed without the error leaking any data.

---

## 3. Proxy re-encryption (Umbral)

**Proxy re-encryption (PRE)** lets data be encrypted to one public key (the *delegator*, here the
group) and later be converted by a **proxy** (the server) so that a different key (the *delegatee*,
here a member) can decrypt it. The proxy needs a **re-encryption key** for that conversion, and
that key cannot decrypt anything by itself.

cipherloop uses [Umbral](https://github.com/nucypher/umbral-doc) over secp256k1, via `umbral-pre`
0.11, with threshold 1 of 1: one proxy, one fragment.

```mermaid
flowchart LR
  Root["Root<br/>holds gsk"] -->|"generate_kfrag(gsk, pk_M5, kfrag_signing_key)"| K["kfrag_M5"]
  K --> Server
  Sender["Sender M2<br/>knows gpk"] -->|"umbral.encrypt(gpk, DEK)"| C["capsule + enc_dek"]
  C --> Server["Server (proxy)"]
  Server -->|"reencrypt(capsule, kfrag_M5)"| CF["cfrag for M5"]
  CF --> M5["M5: decrypt_reencrypted(sk_M5, gpk, capsule, cfrag, enc_dek) → DEK"]
  C -.->|"decrypt_original(gsk, capsule, enc_dek)"| RootR["Root recovery → DEK"]
```

| Term | Plain meaning | Where |
|---|---|---|
| **gpk / gsk** | The group's public key / group secret key. Senders encrypt with `gpk`. Only the root holds `gsk` | `GroupEntry.gpk`; `gsk` is derived on the root from the master root seed |
| **Capsule** | The per-blob key encapsulation created by `umbral_pre::encrypt`. It is public and safe to store | `Blob.capsule`, serialized with `to_umbral_bytes` |
| **enc_dek** | The 32-byte DEK encrypted under the key inside the capsule | `Blob.enc_dek` |
| **kfrag** (key fragment) | A re-encryption key "from the group to machine X", signed by the kfrag signing key. It can convert capsules for X only and cannot decrypt anything | `generate_kfrag(gsk, receiver, kfrag_signing_key)` → bytes |
| **Verified kfrag** | A kfrag checked against the kfrag signing key, the group's `gpk` and the receiver's key | `verify_kfrag(bytes, kfrag_signing_pk, gpk, receiver)` → `VerifiedKeyFrag` |
| **cfrag** (capsule fragment) | The output of converting one capsule with one kfrag; usable only by that kfrag's receiver | `reencrypt(capsule_bytes, verified_kfrag)` → bytes |
| **Verified cfrag** | A cfrag checked to belong to this capsule, this group, this receiver and the real kfrag signing key. It carries a proof that the proxy did the conversion correctly | inside `Blob::open_reencrypted` |
| **decrypt_reencrypted** | The member recovers the DEK from its own secret key plus the cfrag | inside `Blob::open_reencrypted` |
| **decrypt_original** | The holder of `gsk` recovers the DEK directly, with no proxy | inside `Blob::open_with_group_secret` |
| **Umbral serialization** | Umbral objects (capsule, kfrag, cfrag) are stored as the library's default MessagePack bytes | `to_umbral_bytes`, `from_umbral_bytes(bytes, what)` |

`generate_kfrag` always requests a kfrag that is signed for both the delegating key and the
receiving key. `verify_kfrag` therefore rejects a kfrag that:
- was made by a different kfrag signing key,
- belongs to a different group,
- was issued for a different machine.

Umbral's built-in data encryption has no AAD input. So Umbral only protects the **32-byte DEK**,
and the payload itself is encrypted with AES-GCM, which can bind blob metadata as AAD.

---

## 4. Keys

```mermaid
flowchart TB
  subgraph RootHost["Root (air-gapped)"]
    MS["Master root seed<br/>32 bytes, the only root backup"]
    RK["Root signing key (Ed25519)<br/>signs manifests and certificates"]
    RS["Kfrag signing key<br/>signs kfrags"]
    GSK["gsk per group<br/>makes kfrags, recovery"]
    MS -->|derives| RK
    MS -->|derives| RS
    MS -->|derives| GSK
  end
  subgraph Machine["Each machine"]
    ME["Machine Ed25519 key<br/>identity, signs blobs, requests, enroll, leave"]
    MU["Machine Umbral key<br/>receives cfrags"]
  end
  subgraph PerBlob["Each blob"]
    DEK["DEK<br/>random 32 bytes"]
  end
  GSK -->|kfrag| MU
  DEK -->|"umbral.encrypt(gpk)"| Capsule["capsule + enc_dek"]
```

| Key | Type | Owner | Stored as | Purpose |
|---|---|---|---|---|
| Master root seed | 32 random bytes | root | in `root.clr`, plus offline backups (hex) | the source of the three root keys below; never used directly |
| Root signing key | Ed25519 | root | derived: master root seed + label `cipherloop/v1/root-signing` | signs manifests and certificates. Machines and the server **pin** its public key (store it once and trust only it) |
| Kfrag signing key | Umbral `Signer` (ECDSA, secp256k1) | root | derived: master root seed + label `cipherloop/v1/kfrag-signing` | signs kfrags. Its public key is published as `Manifest.kfrag_signing_pk` and in every `GroupCert` |
| Group key `gsk`/`gpk` | Umbral key pair | root (`gsk`), everyone (`gpk`) | derived: master root seed + label `cipherloop/v1/group/<name>` | one per group, never changed, never deleted |
| Machine identity | Ed25519 | machine | seed in `keys.json` | authenticates requests and signs blobs, enrollment and leave requests |
| Machine receiving key | Umbral key pair | machine | seed + label `cipherloop/v1/machine` | the target of that machine's kfrags; opens cfrags |
| DEK (data encryption key) | 32 random bytes | nobody stores it in the clear | inside `enc_dek` | encrypts one blob's payload; a fresh one for every blob |

**Seeds and labels.** `umbral-pre` cannot import a raw secret scalar, so every Umbral secret
comes from a 32-byte **seed** (`UMBRAL_SEED_LEN`): the machine's own seed, or the master root
seed for root keys. It is turned into a key with `umbral_sk_from_seed(seed, label)`, which wraps
`SecretKeyFactory::make_key(label)`.
- The same seed and label always give the same key.
- Different labels give unrelated keys.

Machine Ed25519 keys are also stored as 32-byte seeds (`SigningKey::from_bytes`). The root
signing key is derived instead: `ed25519_from_seed(seed, label)` takes the first 32 bytes of
`SecretKeyFactory::make_secret(label)`. Because every root key comes from one master root seed,
backing up that seed once covers groups created later, and `cipherloop-root restore` rebuilds
`root.clr` from the seed and the signed manifests.

**Public key encodings:**
- Ed25519 public keys: 32 bytes.
- Umbral public keys: 33-byte compressed SEC1 points (`umbral_pk_bytes` / `umbral_pk_from`).

---

## 5. Canonical encoding (`encoding`)

A signature covers **bytes**. If two parties could encode the same object into different bytes,
signatures would break, or worse, be ambiguous. The core therefore never signs JSON. Every
signed or hashed object has exactly one byte form, built with `Enc`.

| Term | Plain meaning |
|---|---|
| **Canonical encoding** | A single, agreed byte representation of an object |
| **Length prefix** | Every field is written as `u32` big-endian length followed by the bytes. `("ab","c")` and `("a","bc")` therefore differ |
| **Domain separation** | The first field is a tag naming the object type, so a signature for one type can never be accepted as a signature for another |
| **Signing bytes** | The `Enc` output that a signature or hash covers |
| **Base64** | Text form of bytes inside JSON. A transport format only |

**`Enc` API:**
- `Enc::new(domain)` starts an encoding with the domain tag.
- `.bytes(b)`, `.str(s)`, `.u64(v)` (8-byte big endian) and `.bool(v)` (1 byte) append fields.
- `.finish()` returns the bytes.

The `b64` module is a serde adapter (`#[serde(with = "b64")]`) for both `Vec<u8>` and fixed-size
arrays. Decoding checks the exact length.

**Domain tags used:**

| Tag | Object |
|---|---|
| `cipherloop/v1/manifest` | `Manifest::signing_bytes` |
| `cipherloop/v1/kfrag-bundle` | `kfrag_bundle_hash` |
| `cipherloop/v1/cert-bundle` | `cert_bundle_hash` |
| `cipherloop/v1/kfrag-reissue` | `KfragReissue::signing_bytes` |
| `cipherloop/v1/group-cert` | `GroupCert::signing_bytes` |
| `cipherloop/v1/membership-cert` | `MembershipCert::signing_bytes` |
| `cipherloop/v1/blob` | `Blob::signing_bytes` |
| `cipherloop/v1/payload` | payload AAD |
| `cipherloop/v1/req` | `request::signing_bytes` |
| `cipherloop/v1/enroll` | enrollment self-signature |
| `cipherloop/v1/fingerprint` | `key_fingerprint` |
| `cipherloop/v1/leave` | `LeaveRequest` signature |
| `cipherloop/v1/sealed-file` | AAD of sealed files |

---

## 6. Manifest and update package (`manifest`)

The **manifest** is the root-signed membership list: every machine with its keys and status,
and every group with its public key and members. Each new manifest points to the previous one,
forming a **hash chain**.

The manifest is the **server's** source of truth. Machines never receive it. They get the
certificates described in [§6.1](#61-certificates-for-members-cert) for their own groups only.

### Types

```text
Manifest {
  version: u64,                     // 1, 2, 3 …
  prev_hash: [u8; 32],              // hash of the previous manifest (zeros for v1)
  created_at: u64,
  kfrag_signing_pk: bytes,  // kfrag signing public key (verifies kfrags and cfrags)
  machines: [MachineEntry],         // sorted by id
  groups: [GroupEntry],             // sorted by name
  kfrag_bundle_hash: [u8; 32],      // binds the kfrags shipped with this version
  cert_bundle_hash: [u8; 32],       // binds the certificates shipped with this version
  root_sig: [u8; 64],               // Ed25519 over signing_bytes()
}
MachineEntry { id, ed25519_pk: [u8; 32], umbral_pk: bytes, status: Active | Revoked }
GroupEntry   { name, gversion: u64, gpk: bytes, share_history: bool, members: [id] /* sorted */ }
KfragEntry   { group, machine_id, kfrag: bytes }
UpdatePackage {
  manifest: Manifest,
  kfrags: [KfragEntry],                 // new memberships, sorted by (group, machine_id)
  group_certs: [GroupCert],             // new or changed groups, sorted by group
  membership_certs: [MembershipCert],   // new memberships, sorted by (group, machine_id)
}
```

| Term | Plain meaning |
|---|---|
| **Version** | Manifest counter; each change adds exactly one |
| **Genesis** | Version 1, with `prev_hash` all zeros |
| **Hash chain / `prev_hash`** | `hash()` is SHA-256 of the signing bytes. Each manifest stores its predecessor's hash, so history can't be edited, reordered or forked unnoticed |
| **Tombstone** | Revoked machines stay listed forever with `status: Revoked`, so their id and keys can never be reused |
| **Membership** | A `(group, machine)` pair. `memberships()` returns them all |
| **share_history** | If true, members added later may read blobs stored before they joined. The server enforces it |
| **gversion** | Per-group version: starts at 1 and goes up by one whenever that group's members or `share_history` change. Members use it to detect rollback per group |
| **kfrag bundle** | The kfrags for memberships that are **new** in this version. Existing members' kfrags are not re-sent |
| **Bundle hash** | `kfrag_bundle_hash(entries)`, stored inside the signed manifest. Adding, dropping or swapping a kfrag breaks it |
| **Update package** | What the root exports and the server applies: the manifest, its kfrag bundle and the new certificates |
| **Rollback** | Presenting an older group version than one already seen, for example to hide a removal. Agents reject it with `Error::Rollback` |

**Lookups.** `machine(id)`, `group(name)` and `is_member(group, id)` use binary search, which
relies on the sort invariants below. `kfrag_verifying_key()` parses the kfrag signing public key.

### Verification ladder

```mermaid
flowchart LR
  A["verify_signature(root_pk)"] --> B["validate()"] --> C["verify_successor(prev)"]
  subgraph link["verify_link(root_pk, prev)"]
    A
    B
    C
  end
  link --> D["UpdatePackage::verify<br/>+ bundle hash, coverage, every kfrag"]
  link --> E["verify_chain<br/>verify_link over a sequence"]
```

| Function | Checks |
|---|---|
| `verify_signature(root_pk)` | root signing key's Ed25519 signature over `signing_bytes()` |
| `validate()` | `version ≥ 1`; genesis has a zero `prev_hash`; the kfrag signing key parses; machines are sorted and unique; ids are valid; Umbral keys parse; no Ed25519 or Umbral key is used by two machines; groups are sorted and unique; names are valid; `gpk` parses; members are sorted, unique and **active** |
| `verify_successor(prev)` | `version == prev.version + 1`; `prev_hash == prev.hash()`; the kfrag signing key is unchanged; no machine disappears; machine keys never change; revoked machines stay revoked; no group disappears; `gpk` never changes; `gversion` goes up by exactly one if members or `share_history` changed, otherwise stays the same; new groups start at 1 |
| `verify_link(root_pk, prev)` | all three above; without `prev`, only genesis is accepted |
| `verify_chain(root_pk, prev, chain)` | `verify_link` for each manifest in turn, to check a sequence of versions |
| `UpdatePackage::verify(root_pk, prev)` | `verify_link`; both bundle hashes match; lists are sorted and unique; kfrags and membership certificates cover **exactly** `memberships(new) − memberships(prev)`; group certificates cover exactly the new or changed groups; each kfrag verifies against the kfrag signing key, the group's `gpk` and the member's Umbral key; each certificate is root-signed and matches the manifest (gpk, gversion, kfrag signing key, machine key, `gversion_from`) |

### Kfrag reissue

```text
KfragReissue { manifest_version, manifest_hash: [u8; 32], kfrags: [KfragEntry], root_sig }
```

The server keeps kfrags in a local database that is never backed up. If it's lost, the root
signs fresh kfrags for **every** membership of its latest manifest (`RootState::reissue_kfrags`).

`KfragReissue::verify(root_pk, manifest)` checks:
- the root signature over `Enc("…/kfrag-reissue", version, manifest_hash, kfrag_bundle_hash)`;
- that the reissue is bound to that exact manifest (version and hash);
- sorted, exact coverage of its memberships;
- every kfrag against the kfrag signing key, the group's `gpk` and the member's key.

The binding prevents replaying an old reissue after a removal. The server additionally stores
kfrags only for memberships it considers active.

### 6.1 Certificates for members (`cert`)

Members only need their own groups' public keys and, for each blob they read, proof of who sent
it. Instead of the full manifest, the root issues two small certificates:

```text
GroupCert      { group, gversion, gpk, kfrag_signing_pk, issued_at, root_sig }
MembershipCert { group, gversion_from, machine_id, ed25519_pk, issued_at, root_sig }
MyGroup        { group_cert, membership_cert }
MeResponse     { machine_id, groups: [MyGroup] }      // GET /v1/me
```

| Term | Plain meaning |
|---|---|
| **GroupCert** | "Group G at version V has public key `gpk`, and cfrags are signed by this kfrag signing key." It has **no member list**. It's issued whenever a group is new or its `gversion` changes |
| **MembershipCert** | "Machine M, with this signing key, joined group G at version V." Issued once per new membership. A sender attaches it to every blob |
| **MeResponse** | The server's answer to `GET /v1/me`: the caller's **own** active memberships only |

| Function | Checks |
|---|---|
| `GroupCert::verify(root_pk)` | valid name; `gversion ≥ 1`; both keys parse; root signature |
| `MembershipCert::verify(root_pk)` | valid names; `gversion_from ≥ 1`; root signature |
| `hash()` | SHA-256 of the signing bytes. The agent stores it per group to detect forks |

Both are signed with the **root signing key**, the same pinned key that signs manifests.

---

## 7. Blob (`blob`)

A **blob** is one encrypted item together with everything needed to authenticate and decrypt it.

```text
Blob {
  blob_id: String,          // sender-chosen, unique within the group (see valid_blob_id)
  group: String,
  sender_id: String,
  capsule: bytes,           // Umbral capsule (key encapsulation under gpk)
  enc_dek: bytes,           // DEK encrypted under the capsule's key
  nonce: [u8; 12],          // AES-GCM nonce for the payload
  payload: bytes,           // AES-256-GCM(DEK, data, aad)
  payload_sha256: [u8; 32],
  sender_cert: MembershipCert, // root-signed proof that the sender is in `group`
  sender_sig: [u8; 64],     // Ed25519 by the sender
}
```

**Two-layer encryption**

```mermaid
flowchart LR
  data["plaintext"] --> aes["AES-256-GCM<br/>key = DEK, nonce<br/>AAD = Enc(payload, blob_id, group, sender_id)"] --> payload
  DEK["DEK = random 32 bytes"] --> aes
  DEK --> um["umbral.encrypt(gpk, DEK)"] --> capsule & enc_dek
  payload --> h["sha256"] --> payload_sha256
  sig["sender_sig = Ed25519(Enc(blob, blob_id, group, sender_id, capsule, enc_dek, nonce, payload_sha256, SHA-256(sender_cert)))"]
```

**Operations**

| Function | Who | Steps |
|---|---|---|
| `Blob::seal(blob_id, sender_cert, sender_sk, gpk, data)` | sender | `blob_id` must pass `valid_blob_id`; the signing key must match the certificate; group and sender come from the certificate; random DEK (zeroized); `umbral_pre::encrypt(gpk, DEK)` → capsule + enc_dek; random nonce; AES-GCM with AAD; hash the payload; attach the certificate; sign |
| `verify_sender(sender_pk)` | server, root | blob id format, payload hash, Ed25519 signature |
| `verify_sender_cert(root_pk, group_cert)` | member | `sender_cert` is root-signed and names this blob's group and sender; `group_cert` is for the same group; `sender_cert.gversion_from ≤ group_cert.gversion`; then `verify_sender` with the certified key. No directory of other machines is needed |
| `open_reencrypted(my_sk, gpk, kfrag_signing_pk, cfrag)` | member | parse the capsule and cfrag; **verify the cfrag** for (capsule, kfrag signing key, gpk, my public key); `decrypt_reencrypted` → DEK; open the payload |
| `open_with_group_secret(gsk)` | root | `decrypt_original(gsk, capsule, enc_dek)` → DEK; open the payload |
| `open_payload(dek)` (private) | both paths | DEK must be 32 bytes; recheck the payload hash; AES-GCM open with the AAD |

**What each field protects against**

| Mechanism | Stops |
|---|---|
| A fresh DEK and capsule per blob | one leaked DEK exposing other blobs |
| AAD = `blob_id‖group‖sender_id` | the server moving a payload to another blob, group or sender |
| `sender_sig` over all crypto fields and the certificate hash | the server substituting a capsule, enc_dek, nonce, payload or certificate, or forging a sender |
| `sender_cert` (root-signed, group-specific) | a blob signed by a machine that was never a member of the group, including reuse of a certificate from another group |
| `payload_sha256` | lets the signature cover large payloads cheaply; detects corruption early |
| cfrag verification | a forged cfrag, or one made for another member, capsule or group |

**Related wire types**
- `GetBlobResponse { blob, seq, stored_at, cfrag }`: the server's answer to a read.
- `BlobMeta { blob_id, group, sender_id, seq, stored_at, size }`: a list entry with no ciphertext.
- `BlobExport { exported_at, blobs }`: the disaster-recovery file; contains no keys.
- `valid_blob_id(id)`: sender-chosen ids are 1–200 bytes of `[A-Za-z0-9._/-]`, case-sensitive, with no leading or trailing `/`, no empty segment and no `.`/`..` segment (`MAX_BLOB_ID_LEN = 200`). The rules make ids safe in URL paths without escaping and safe as relative file paths during recovery. Uniqueness is per group and is enforced by the server.

---

## 8. Messages: enrollment, leave, signed requests

### Enrollment (`enroll`)

```text
EnrollRequest { id, ed25519_pk, umbral_pk, sig }   // sig = Ed25519(Enc(enroll, id, ed25519_pk, umbral_pk))
```

| Term | Plain meaning |
|---|---|
| **Self-signature** | The machine signs its own request, proving it holds the Ed25519 secret key and binding the Umbral key to it |
| **Fingerprint** | `key_fingerprint(ed25519_pk, umbral_pk)` = first 10 bytes of `SHA-256(Enc(fingerprint, …))` in hex, grouped like `fe22-e610-07c6-8d7a-eaae`. The operator compares it on the machine and on the root to detect a swapped request file |

`verify()` checks the id format, that the Umbral key parses, and the self-signature.

### Leave (`leave`)

```text
LeaveRequest { group, machine_id, ts, sig }   // sig = Ed25519(Enc(leave, group, machine_id, ts))
```

A **portable** signed statement, meaning anyone holding the machine's public key can verify it:
the server (online, immediately) and the root (offline, when it applies the leave). The
timestamp lets the server reject stale requests.

### Signed requests (`request`)

| Item | Value / meaning |
|---|---|
| Headers | `x-cl-machine`, `x-cl-ts` (unix seconds), `x-cl-nonce` (32 hex characters), `x-cl-sig` (base64) |
| Signing bytes | `Enc(req, METHOD (upper-case), path_and_query, SHA-256(body), ts, nonce)` |
| `sign(machine_id, sk, method, path_and_query, body, ts)` | generates a random nonce and returns the four headers |
| `RequestAuth::parse(…)` | parses the headers: numeric timestamp, 32-hex-character nonce, 64-byte signature |
| `RequestAuth::verify(pk, method, path_and_query, body)` | checks the signature |
| **Clock skew**: `MAX_SKEW_SECS = 300` | the server rejects timestamps more than ±5 minutes from its clock |
| **Replay protection**: `NONCE_TTL_SECS = 900` | the server remembers nonces for 15 minutes (more than twice the skew window), so a captured request can't be resent |

Binding the query string matters: `/v1/blobs?x=1` and `/v1/blobs` have different signatures.
Binding the body hash means a request body can't be swapped in transit.

---

## 9. Sealed files (`sealed`)

These protect the root's state file (`root.clr`) and, optionally, a machine's `keys.json` with a
passphrase. A machine can also encrypt `keys.json` to a YubiKey with age, with or without this
layer inside; see [agent-architecture.md](agent-architecture.md#41-protecting-keys-with-a-yubikey-age).

```text
SealedFile { format: "cipherloop-sealed-v1", kdf: KdfParams, salt: [u8; 16], nonce: [u8; 12], ciphertext }
key = Argon2id(passphrase, salt, kdf) ;  ciphertext = AES-256-GCM(key, nonce, aad = "cipherloop/v1/sealed-file", plaintext)
```

| Term | Plain meaning |
|---|---|
| **KDF (key derivation function), Argon2id** | Turns a passphrase into a 32-byte key, deliberately slowly and with lots of memory, so guessing passphrases offline is expensive |
| **Salt** | Random per file, so equal passphrases give different keys and precomputed guesses don't work |
| **`KdfParams::STRONG`** | 64 MiB memory, 3 passes, 1 lane: the default for real secrets |
| **`KdfParams::TEST`** | 64 KiB, 1 pass: for tests and demos only (`--insecure-fast-kdf`) |

`open` returns `Zeroizing<Vec<u8>>`. A wrong passphrase and a corrupted file give the same error,
so the error reveals nothing about which happened.

---

## 10. Errors (`error`)

| Variant | Raised when |
|---|---|
| `Invalid(String)` | the structure breaks a rule: bad name, unsorted list, version gap, bundle mismatch |
| `BadSignature(&'static str)` | an Ed25519 signature, a kfrag or a cfrag fails verification; the label names which |
| `Crypto(String)` | encryption or decryption fails: wrong key, tampered ciphertext or AAD |
| `Decode(String)` | bytes can't be parsed (keys, Umbral objects, base64, JSON) |
| `Rollback { seen, got }` | an agent is shown a group version older than one it already verified |

---

## 11. End-to-end walkthrough

Example: M2 sends `invoice.pdf` (id `invoices/2026/12`) to group `ops` = {M1, M2, M5}. M5 reads it, M5 is removed later,
and finally the root recovers the blob.

```mermaid
sequenceDiagram
  participant Root
  participant S as Server
  participant M2
  participant M5
  Root->>S: UpdatePackage (Manifest vN + kfrags + GroupCert(ops) + MembershipCerts for M1, M2, M5)
  Note over S: UpdatePackage::verify(root_pk, current)
  M2->>S: GET /v1/me (request::sign)
  Note over M2: verify GroupCert(ops) + own MembershipCert, per-group rollback check
  Note over M2: Blob::seal(cert_M2) → DEK, capsule, enc_dek, nonce, payload, sender_cert, sender_sig
  M2->>S: POST /v1/blobs (request::sign)
  Note over S: RequestAuth::verify, verify_sender, sender_cert, membership
  M5->>S: GET /v1/groups/ops/blobs/{id} (request::sign)
  Note over S: verify_kfrag(kfrag_M5) → reencrypt(capsule) → cfrag
  S-->>M5: GetBlobResponse
  Note over M5: verify_sender_cert → open_reencrypted → invoice.pdf
```

1. **Publish membership (root).**
   - Builds a `Manifest` listing `ops` (`gversion` 1) with `gpk_ops` and members {M1, M2, M5}.
   - Creates a `KfragEntry` for each new membership with `generate_kfrag(gsk_ops, pk_Mi, kfrag_signing_key)`.
   - Signs a `GroupCert` for `ops` and a `MembershipCert` for each new member.
   - Stores `kfrag_bundle_hash` and `cert_bundle_hash` in the manifest and signs it
     (`Manifest::sign`).
   - Exports an `UpdatePackage`.
2. **Accept the update (server).**
   - `UpdatePackage::verify(root_pk, current)` checks the signature, chain, structure, the bundle
     hashes, exact coverage of new memberships and changed groups, every kfrag and every
     certificate.
   - If anything is off, the package is refused.
3. **Encrypt (M2).**
   - Fetches `GET /v1/me`, which lists only its own groups. It verifies `GroupCert(ops)` and its
     own `MembershipCert`, and checks `gversion` against the highest it has seen. A rollback raises
     `Error::Rollback`.
   - `Blob::seal("invoices/2026/12", cert_M2, …)` creates a fresh DEK, `capsule + enc_dek` under `gpk_ops`, and the
     AES-GCM payload with AAD `blob_id‖ops‖m2`, attaches `cert_M2`, then adds the hash and
     `sender_sig`.
   - It uploads with `request::sign` headers.
4. **Store (server).** `RequestAuth::verify` (plus skew and nonce checks); `sender_id` must equal
   the caller; `verify_sender`; `sender_cert` is root-signed and matches M2 and `ops`; the
   capsule parses; M2 is an active member.
5. **Re-encrypt on read (server).** M5 is an active member and the history rule allows it.
   `verify_kfrag(kfrag_M5, kfrag_signing_pk, gpk_ops, pk_M5)`, then `reencrypt(capsule)` gives a cfrag.
6. **Decrypt (M5).**
   - `verify_sender_cert(root_pk, GroupCert(ops))`: `cert_M2` is root-signed, is for `ops` and
     M2, and its key verifies `sender_sig`. M5 never needs to know who else is in `ops`.
   - `open_reencrypted(sk_M5, gpk_ops, kfrag_signing_pk, cfrag)`: verify the cfrag, then
     `decrypt_reencrypted` gives the DEK, and AES-GCM with the AAD gives `invoice.pdf`.
7. **Removal.** The root's next manifest omits M5 from `ops`; its bundle carries no kfrag for M5.
   The server deletes `kfrag_M5`. No cfrag can ever be produced for M5 again, and M5's own key
   can't open a capsule made under `gpk_ops`. Stored blobs are unchanged.
8. **Disaster recovery (root).** For each blob in a `BlobExport`: `verify_sender` and the sender
   certificate, then `open_with_group_secret(gsk_ops)`. No server, kfrag or member is needed.

---

## 12. Design rules and invariants

1. **Sign canonical bytes, never JSON.** Every signature and hash goes through `Enc` with a unique
   domain tag.
2. **Verification lives on the type.** Callers use `Manifest::verify_link`,
   `UpdatePackage::verify`, `GroupCert::verify`, `MembershipCert::verify`,
   `Blob::verify_sender_cert`, `EnrollRequest::verify` and `LeaveRequest::verify` instead of
   re-implementing checks.
3. **Sorted, unique lists.** Machines, groups, members and kfrag bundles are sorted. This makes
   encodings deterministic and lookups binary searches.
4. **Append-only identity.**
   - Machines and groups never disappear from the manifest.
   - Keys never change.
   - Revoked stays revoked.
   - `gpk` never changes, so old blobs stay decryptable by the root.
5. **Exact kfrag and certificate coverage.** An update carries kfrags and membership
   certificates for **exactly** the memberships it adds, and group certificates for exactly the
   groups it creates or changes.
6. **Minimal disclosure.** Members only ever handle certificates: their own groups' `GroupCert`s
   and senders' `MembershipCert`s. The manifest stays on the server.
7. **One key per blob.** The DEK is random per blob and never derived from another key.
8. **Umbral protects keys, AES-GCM protects data.** Only the 32-byte DEK goes through Umbral; the
   payload uses AES-GCM so metadata can be bound as AAD.
9. **No hidden I/O.** The crate is pure: callers decide where bytes come from and go.
10. **Secrets are short-lived in memory.** DEKs, seeds and decrypted sealed files are held in
   `Zeroizing` buffers.

**Out of scope for the core (handled elsewhere or not at all):**
- Enforcing membership and the history policy (server).
- Deleting kfrags (server).
- Persisting the highest group versions seen (agent).
- Passphrase handling (CLIs).
- Transport security (the server's built-in TLS or a TLS proxy, and the agent's HTTP client).

---

## 13. Tests

`cargo test -p cipherloop-core` runs 19 unit tests:

| Module | Tests |
|---|---|
| `encoding` | field boundaries are unambiguous; domain tags separate encodings |
| `crypto` | AEAD rejects a wrong AAD; a kfrag is bound to its receiver, group and kfrag signing key; seed derivation is deterministic and differs by label |
| `manifest` | chain verification (wrong root signing key, wrong `prev_hash`, tampered field, skipped version, full chain); non-active members rejected |
| `cert` | group and membership certificates: valid signature, wrong root, tampered version, key, group; `gversion_from = 0` rejected |
| `blob` | blob id rules (valid and invalid ids, length limit, `seal` and `verify_sender` reject bad ids); sender certificate checks (wrong group certificate, older group version, other root, certificate swapped from another group, sealing with a mismatched key); round trip for member and recovery paths; unique capsule and payload per blob; another member's cfrag fails; another blob's cfrag fails; tampered payload, group and enc_dek are detected; a wrong sender key or wrong `gsk` fails |
| `enroll` | a swapped Umbral key breaks the self-signature |
| `request` | method, path, query and body are all bound |
| `sealed` | round trip; a wrong passphrase fails |

End-to-end behaviour (revocation, history policy, rollback, recovery) is covered in
`crates/cipherloop-agent/tests/e2e/` (see [`testing.md`](testing.md)).

---

## 14. Glossary

| Term | Meaning |
|---|---|
| AAD | Additional authenticated data: labels bound to a ciphertext without being encrypted |
| AES-256-GCM | Symmetric authenticated encryption used for payloads and sealed files |
| Argon2id | Memory-hard passphrase-to-key function used for sealed files |
| Blob | One encrypted item: capsule, enc_dek, nonce, payload, hash and signature |
| BlobExport | File of blobs (no keys) used for disaster recovery |
| Bundle hash | Hash of an update's kfrags, stored in the signed manifest |
| Canonical encoding | The single byte form of an object used for signing and hashing (`Enc`) |
| Capsule | Umbral key encapsulation for one blob, made with `gpk` |
| cfrag | Capsule fragment: a capsule re-encrypted for one member |
| Clock skew | Allowed difference between a request's timestamp and server time (300 s) |
| DEK | Data encryption key: a random 32-byte AES key, one per blob |
| Domain separation | A type tag at the start of an encoding so signatures can't be reused across types |
| Ed25519 | Signature scheme for identities, manifests, blobs and requests |
| enc_dek | The DEK encrypted under the capsule's key |
| Fingerprint | Short hex code of a machine's two public keys, compared during enrollment |
| Genesis | Manifest version 1 |
| gpk / gsk | Group public key / group secret key (Umbral) |
| Hash chain | Each manifest stores the previous manifest's hash |
| kfrag | Key fragment: re-encryption key from a group to one machine |
| Label | Text that separates keys derived from seeds |
| GroupCert | Root-signed public parameters of one group version (`gpk`, `gversion`, kfrag signing key); no member list |
| gversion | Per-group version, incremented when a group's membership or settings change |
| Manifest | Root-signed list of machines, groups and members; kept by the server, never sent to machines |
| MembershipCert | Root-signed proof that a machine (and its signing key) joined a group; attached to blobs |
| Membership | A (group, machine) pair |
| Nonce | A once-only value: AES-GCM nonces, and request nonces for replay protection |
| Pinning | Trusting only one specific root public key, configured in advance |
| Proxy re-encryption (PRE) | A proxy converts ciphertexts from one key to another without being able to decrypt |
| Replay | Resending a captured request; blocked by nonces and timestamps |
| Rollback | Showing an older group version; rejected by agents |
| Kfrag signing key | The root's Umbral signing key that authenticates kfrags |
| Salt | Random per-file input to Argon2id |
| Sealed file | Passphrase-encrypted file (Argon2id + AES-GCM) |
| Seed | 32 random bytes from which a secret key is derived |
| share_history | Group flag: whether newcomers may read older blobs |
| Signing bytes | The canonical bytes a signature covers |
| Threshold (1 of 1) | Umbral parameters: one proxy, one fragment |
| Tombstone | A revoked machine kept in the manifest so its id and keys are never reused |
| Umbral | The proxy re-encryption scheme used (secp256k1, `umbral-pre`) |
| UpdatePackage | Manifest plus kfrag bundle, exported by the root and applied by the server |
| Zeroize | Overwriting secrets in memory when they are dropped |
