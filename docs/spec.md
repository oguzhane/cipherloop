# cipherloop protocol specification (v1)

cipherloop distributes data to named groups of machines with end-to-end encryption. An
air-gapped **root** decides group membership. An untrusted **server** stores ciphertexts and
re-encrypts them for members through **proxy re-encryption** (Umbral), without ever holding a
secret key.

## 1. Requirements

| # | Requirement | How it is met |
|---|---|---|
| R1 | The server never sees any secret key | The server stores public keys, kfrags (re-encryption keys that cannot decrypt), capsules and ciphertexts only |
| R2 | Members can join, leave or be removed | Join: the root issues a kfrag. Remove/leave: the server deletes the member's kfrag. Stored blobs are never touched |
| R3 | Any member can decrypt any blob of its group | The server re-encrypts the blob's capsule to the requesting member's key, and the member decrypts with its own key |
| R4 | A unique secret per blob | A fresh random DEK and a fresh Umbral capsule per blob; a leaked DEK exposes one blob |
| R5 | No group secret on members | Members hold only their own keys. Group secrets exist only on the root |
| R6 | Disaster recovery | The root decrypts any blob with the group secret (`decrypt_original`), offline, without the server or any member. All root keys derive from one master root seed, so a single backup taken at `init` covers every group, including later ones |
| R7 | Minimal disclosure | Members receive certificates for their own groups only; they never see other groups, member lists or the full manifest |

## 2. Parties and keys

| Party | Secret material | Public material |
|---|---|---|
| Root (air-gapped) | One 256-bit **master root seed** (inside the encrypted state file, plus offline backups). Every root key is derived from it | the manifest |
| Machine | Ed25519 identity key; Umbral receiving key (stored as seeds in `keys.json`, mode 0600, optionally encrypted to a YubiKey with age and/or a passphrase) | pinned root public key (Ed25519); its own verified group and membership certificates; highest `gversion` seen per group |
| Server | **none** | `server.db`: manifests, certificates, blobs (backed up); local-only: kfrags, nonces |

**Root keys.** "Root" names the offline authority. It holds four kinds of secret:

| Key | Count | Purpose |
|---|---|---|
| Master root seed | 1 | Random 32 bytes; the source of every key below; never used directly; the only root secret to back up |
| Root signing key (Ed25519) | 1 | Signs manifests, update packages, group and membership certificates and kfrag reissues. Its public half (`root.pub`) is pinned by the server and every machine |
| Kfrag signing key (Umbral) | 1 | Signs kfrags; published as `kfrag_signing_pk` so the server and members can verify kfrags and cfrags |
| Group key `gsk`/`gpk` (Umbral) | 1 per group | Confidentiality: each blob's DEK is encrypted to `gpk`; `gsk` creates kfrags and decrypts during recovery |

```mermaid
flowchart TD
  S["master root seed (32 bytes)"] -->|"make_secret(cipherloop/v1/root-signing)"| R["root signing key (Ed25519)"]
  S -->|"make_key(cipherloop/v1/kfrag-signing)"| K["kfrag signing key (Umbral)"]
  S -->|"make_key(cipherloop/v1/group/ops)"| G1["group key of ops"]
  S -->|"make_key(cipherloop/v1/group/NAME)"| G2["group key of any later group"]
```

- Derivation uses Umbral's `SecretKeyFactory` seeded with the master root seed. The root signing
  key is the first 32 bytes of `make_secret(label)`; Umbral keys use `make_key(label)`.
- 256 bits is enough: the curves (Ed25519, secp256k1) give about 128-bit security, and the
  public keys are the cheaper target whatever the seed size.
- Group names are never reused and groups are never deleted, so a name always identifies the
  same key. Group keys never change. They are needed for recovery (R6).
- Machine Umbral keys are derived the same way from the machine's own seed, with the label
  `cipherloop/v1/machine`.

**Generating the master root seed.** `cipherloop-root init` or `master-seed generate` draws 32
bytes from the OS RNG. With `--extra-entropy dice|text`, the operator's own randomness is mixed in:
`seed = SHA-256(Enc("cipherloop/v1/master-seed", os_random, user_entropy))`.
- The OS RNG is always used, so the seed is at least as strong as the stronger source: good dice
  protect against a weak or backdoored RNG, and a good RNG against bad dice.
- Dice need at least 100 rolls (100 × log2 6 ≈ 258 bits, a full-strength seed on their own).
  Typed text needs at least 100 characters; its strength can't be measured, so it only adds to
  the RNG.
- `master-seed generate` creates no state. It writes the seed and the `root.pub` it produces, so
  a written copy can be checked (`master-seed check --root-pub`) before `init --master-seed-file`.

## 3. Cryptography

| Purpose | Primitive |
|---|---|
| Re-encryption | Umbral PRE over secp256k1 (`umbral-pre` 0.11), threshold 1 of 1 |
| Payload | AES-256-GCM, random 96-bit nonce |
| Signatures | Ed25519 (`verify_strict`) |
| Hashing | SHA-256 |
| Root state / optional machine keys at rest | Argon2id (64 MiB, t=3) + AES-256-GCM |

**Umbral operations**
- `encrypt(gpk, DEK) → (capsule, enc_dek)`: sender; only `gpk` needed.
- `generate_kfrags(gsk, pk_member, kfrag_signing_key, 1, 1, sign_delegating, sign_receiving)`: root.
- `KeyFrag::verify(kfrag_signing_pk, gpk, pk_member)`: server, on upload and on every use.
- `reencrypt(capsule, kfrag) → cfrag`: server, on read.
- `CapsuleFrag::verify(capsule, kfrag_signing_pk, gpk, pk_member)`: member.
- `decrypt_reencrypted(sk_member, gpk, capsule, [cfrag], enc_dek) → DEK`: member.
- `decrypt_original(gsk, capsule, enc_dek) → DEK`: root, disaster recovery.

**Canonical encoding.** Everything signed or hashed uses `Enc(domain, fields…)`.
- Each field is a big-endian `u32` length followed by its bytes; integers are 8-byte big endian.
- The first field is a domain tag: `cipherloop/v1/{manifest,kfrag-bundle,cert-bundle,group-cert,membership-cert,blob,payload,req,leave,enroll}`.
- JSON is a wire format only. Byte fields are standard base64.

## 4. Data formats

### Manifest (root-signed, hash-chained)
```
version, prev_hash, created_at, kfrag_signing_pk,
machines: [{id, ed25519_pk, umbral_pk, status: active|revoked}]   sorted by id
groups:   [{name, gversion, gpk, share_history, members: [id]}]   sorted by name, members sorted
kfrag_bundle_hash, cert_bundle_hash, root_sig
```
The manifest is the server's source of truth. **Machines never receive it**; they get
certificates for their own groups instead (see below).
- `hash = SHA-256(signing bytes)`. `prev_hash` of v1 is all zeros.
- **Validity:**
  - Ids and names match `[a-z0-9][a-z0-9._-]{0,63}`.
  - Keys are unique across machines.
  - Members are active machines.
- **Successor rules (v → v+1):**
  - `prev_hash` matches and the kfrag signing key is unchanged.
  - Machines never disappear or change keys, and revoked machines stay revoked.
  - Groups never disappear and their `gpk` never changes.
  - `gversion` starts at 1. It goes up by exactly one when a group's members or `share_history`
    change, and otherwise stays the same.

### Certificates (root-signed, given to members)
```
GroupCert      {group, gversion, gpk, kfrag_signing_pk, issued_at, root_sig}
MembershipCert {group, gversion_from, machine_id, ed25519_pk, issued_at, root_sig}
```
- **`GroupCert`:** issued whenever a group is new or its `gversion` changes. A member uses it to
  encrypt (`gpk`) and to verify cfrags (`kfrag_signing_pk`). It contains **no member
  list**.
- **`MembershipCert`:** issued for every new membership. It proves the machine with that signing
  key joined the group at `gversion_from`. Senders attach it to blobs.
- **Signing:** `Enc("…/group-cert", …)` and `Enc("…/membership-cert", …)`, signed with the root
  Ed25519 key.

### Update package
- `{manifest, kfrags, group_certs, membership_certs}`. Lists are sorted by `(group, machine_id)`,
  or by `group` for group certificates.
- `kfrags` and `membership_certs` must cover **exactly** the memberships that are new compared
  with the previous manifest. `group_certs` must cover exactly the groups that are new or whose
  `gversion` changed.
- Their hashes must equal `manifest.kfrag_bundle_hash` and `manifest.cert_bundle_hash`.
- Each kfrag must verify against the kfrag signing key, the group's `gpk` and the member's key.
- Each certificate must match the manifest (gpk, gversion, machine key) and carry a valid root
  signature.

### Blob
```
blob_id (sender-chosen, unique within group), group, sender_id,
capsule, enc_dek, nonce, payload, payload_sha256, sender_cert (MembershipCert),
sender_sig = Ed25519(Enc("…/blob", blob_id, group, sender_id, capsule, enc_dek, nonce,
                         payload_sha256, SHA-256(sender_cert)))
payload = AES-256-GCM(DEK, data, aad = Enc("…/payload", blob_id, group, sender_id))
```
- **`blob_id`** is chosen by the sender: 1–200 bytes of `[A-Za-z0-9._/-]`, case-sensitive, with no leading or trailing `/`, no empty segment and no `.`/`..` segment. For example, `reports/2026/q4.pdf`.
- **Uniqueness:** ids are unique **per group**, so the same id may exist in different groups. A
  second upload with an existing id gets 409, and blobs are never overwritten.
- **Metadata:** ids are plaintext metadata visible to the server. Don't put secrets in them.

### Signed request
- Headers: `x-cl-machine`, `x-cl-ts` (unix seconds), `x-cl-nonce` (32 hex chars), `x-cl-sig`.
- The signature covers `Enc("…/req", METHOD, path_and_query, SHA-256(body), ts, nonce)`.
- The server rejects:
  - `|ts − now| > 300 s`;
  - nonces already used (remembered for 900 s);
  - unknown or revoked machines.

### Kfrag reissue
`{manifest_version, manifest_hash, kfrags: [{group, machine_id, kfrag}], root_sig}`.
- `root_sig = Ed25519(Enc("…/kfrag-reissue", manifest_version, manifest_hash, kfrag_bundle_hash(kfrags)))`.
- The kfrags are fresh, for **every** membership of that manifest.
- It's accepted only while that manifest is current.
- The server stores kfrags only for memberships it considers active.

### Leave request
`{group, machine_id, ts, sig = Ed25519(Enc("…/leave", group, machine_id, ts))}`. It is portable,
so the root can verify it offline.

### Enrollment request
`{id, ed25519_pk, umbral_pk, sig}`, self-signed. Operators compare the fingerprint
`SHA-256(Enc("…/fingerprint", ed25519_pk, umbral_pk))[..10]` shown on the machine and on the root.

## 5. Flows

**Provisioning**
1. Root: `init` → `export` (genesis v1). The admin uploads it to the server.
2. Machine: `init` generates its keys and an enrollment request, which travels to the root by USB.
3. Root: `machine enroll` after the fingerprint check, then `group create/add` and `export`.
4. The admin uploads the package (`POST /v1/admin/update`). It is authenticated by the root signature alone.

**The server applies an update atomically:**
1. Verify the package against the current manifest.
2. Store the manifest, upsert machines and groups, and store the group and membership
   certificates.
3. For every membership in the manifest:
   - kfrag in the bundle → store it; the membership becomes `active`. A new membership gets
     `access_from_seq` = the next blob sequence number.
   - otherwise the membership must already be `active` or `left`. **`left` is sticky** until the
     root removes the member and later re-adds it with a fresh kfrag.
4. For every server membership missing from the manifest: delete the kfrag; state → `removed`.
5. Commit, then `wal_checkpoint(TRUNCATE)`. `secure_delete=ON` zeroes deleted kfrag bytes on disk.

**Group view (`GET /v1/me`)**
- The server returns only the caller's active memberships: `[{group_cert, membership_cert}]`.
- The member verifies both certificates against the pinned root public key, checks that the membership
  certificate is its own, and checks rollback **per group**: it rejects a `gversion` below the
  highest it has seen, or the same `gversion` with different content.

**Put**
- The member takes `gpk` from its verified group certificate, generates a DEK, Umbral-encrypts it
  to `gpk`, encrypts the payload, attaches its membership certificate, signs and uploads.
- The server checks: authentication, `sender_id` equals the caller, the signature, the sender
  certificate (root-signed, same group, same machine and key), the caller is an active member,
  the payload hash and size, and that the capsule parses.

**Get**
- The server checks that the caller is an active member and that the history policy allows it:
  `share_history || blob.seq ≥ access_from_seq`. Otherwise it answers 404, the same as for a
  missing blob.
- It verifies the stored kfrag and returns the blob with a fresh cfrag.
- The member checks the blob's `sender_cert`: it must be root-signed, name the blob's group and
  sender, and have `gversion_from ≤` the member's group version. It then verifies `sender_sig`
  with the certified key and the cfrag, and decrypts.
- The member never needs a directory of other machines. A reader can prove the sender **was** a
  member of the group; that it was still a member when sending is enforced by the server.

**Removing or revoking a member**
- The root exports a manifest without the member (revoke also marks the machine revoked and
  removes it from every group).
- The server deletes the kfrag in the same transaction. Revoked machines can no longer authenticate.
- Nothing else changes: no re-encryption, no new group key.

**Leave**
- The member posts a signed leave request, and the server deletes its kfrag immediately.
- The operator runs `cipherloop-server leaves --out leaves.json` on the server host and carries
  the file to the root, which runs `group apply-leaves` and `export`.

**Join**
- The root adds the member and the next export carries its kfrag.
- With `share_history` on, the member can read all blobs of the group; with it off, only blobs
  stored after the server applied the membership.

**Losing the kfrag database** (for example after restoring `server.db` on a new host)
- Nobody can read until kfrags are back: the server has nothing to re-encrypt with.
- The root runs `reissue-kfrags`, producing fresh kfrags for the current manifest. On the
  server host, with the server stopped, the operator runs `cipherloop-server import-kfrags`.
- Removed members aren't in the manifest, so they get nothing. Members who left are skipped by
  the server.

**Losing the root state** (`root.clr` or its passphrase)
- `cipherloop-root restore --db <copy of server.db> | --package <newest update package>` takes the
  master root seed and rebuilds `root.clr`.
- Every manifest must verify against the root signing key derived from the seed, consecutive
  manifests must link, and `kfrag_signing_pk` and every group's `gpk` must match the seed. A
  wrong seed or a foreign manifest is rejected.
- Machines, groups, members and the current manifest come from the newest manifest. Changes that
  were never exported are lost. If the manifest used is not the newest, the server rejects the
  next export, so nothing forks.

**Disaster recovery**
- `cipherloop-server export` writes blobs only (no kfrags), or the operator copies the database.
- The data goes to the root by USB, where `cipherloop-root recover` verifies sender signatures and
  certificates, decrypts with `gsk`, and writes `out/<group>/<blob_id>.bin` plus `report.json`.
  Slashes in ids become subdirectories; the id rules keep every path inside `out`.

## 6. Server API

| Method & path | Auth | Purpose |
|---|---|---|
| `POST /v1/admin/update` | root signature | apply an update package (409 for older versions; re-uploading the current one re-applies its kfrags) |
| `GET /v1/me` | machine | the caller's own groups: group and membership certificates |
| `POST /v1/blobs` | machine, active member | store a blob (201; 403 for non-members; 409 if the id exists in the group) |
| `GET /v1/groups/{g}/blobs/{id}` | machine, active member + history policy | blob plus cfrag (404 otherwise; membership is checked before the lookup) |
| `GET /v1/groups/{g}/blobs?after=&limit=` | machine, active member | list visible blobs |
| `POST /v1/groups/{g}/leave` | machine, active member | leave (204) |
| `GET /v1/health` | none | liveness |

Machines have no endpoint for the full manifest or for other machines' leave requests. Leave
requests are exported with the operator command `cipherloop-server leaves`.

The server serves HTTPS with `--tls-cert`/`--tls-key` (reloaded on SIGHUP), or plain HTTP with
`--allow-plain-http` behind a TLS-terminating proxy. Agents verify the server certificate
against the platform trust store unless initialised with `--insecure-skip-tls-verify`, which
keeps the encryption but accepts any certificate.

## 7. Security model

| Adversary | Outcome |
|---|---|
| Server alone (databases, memory, logs) | Learns nothing: no secret keys; kfrags and capsules do not decrypt |
| Backup of `server.db`, even with a removed member's key | Decrypts nothing: backups contain no kfrags |
| Removed or left member, with its own key and a copy of the database taken after removal | Cannot decrypt: its kfrag is gone, and other members' kfrags only re-encrypt to their keys |
| Non-member machine | Denied by the server and has no kfrag |
| Leaked DEK | One blob |
| Leaked active member key alone | Nothing, unless the server re-encrypts for it |
| Server forging blobs or certificates | Detected by sender and root signatures and cfrag proofs |
| Server injecting a blob signed by a non-member | Rejected: the reader requires a root-signed membership certificate for the blob's group |
| Server rolling back a group | Detected by the agent (highest `gversion` seen per group) |
| Curious member | Learns only its own groups (name, `gpk`, version) and the ids and signing keys of senders in those groups |
| Root, with a blob export or database copy | Decrypts everything (intended, R6) |

**Trusted to the server:**
- Deleting kfrags of removed members.
- Enforcing membership and the history policy.
- Availability (reads need the server).

**Out of scope:**
- A dishonest server that kept a removed member's kfrag.
- Backups of `server.db` contain ciphertext and metadata, but **no kfrags**: kfrags and request
  nonces live in separate, local-only databases that are never backed up. After a loss of the
  kfrag database the root reissues kfrags for current members (see `backup.md`).
- The server database together with an active member's key: exposes that member's groups.
- Data a member already decrypted.
- Metadata visible to the server (sizes, timing, group names, access patterns).
- Proving to a reader that a sender was **still** a member at send time (the server enforces it).

**Root compromise** exposes every group, and so does the master root seed. Keep the root
air-gapped and the state file encrypted. Keep at least two offline copies of the master root
seed: losing both the seed and `root.clr` makes recovery impossible. Consider Shamir-splitting
the seed or storing it in an HSM.

**Possible future hardening:**
- Threshold proxies (M-of-N re-encryption servers).
- Group key rotation.
- Hardware-backed machine keys.
- Streaming or chunked payloads.

An independent cryptographic review is recommended before production use.
