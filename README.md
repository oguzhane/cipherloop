# cipherloop

End-to-end encrypted key management and distribution for groups of machines.

- An **air-gapped root** decides which machines belong to which groups.
- A machine encrypts a blob for one of its groups, and **any member** can decrypt it.
- The **server** stores blobs and re-encrypts them per member with
  [Umbral proxy re-encryption](https://github.com/nucypher/umbral-doc). It never holds a secret key.

**Properties**
- **Removing or leaving** deletes the member's re-encryption key on the server, so the member can
  no longer decrypt anything, including older blobs. No re-encryption of stored data is needed.
- **Every blob** has its own data key.
- **Members hold no group secret.**
- **Disaster recovery:** the root can decrypt any blob offline with the group secret.

See [`docs/spec.md`](docs/spec.md) for the protocol, formats and security model,
[`docs/core-architecture.md`](docs/core-architecture.md) for a detailed walk through the core crate
and a glossary of terms, [`docs/server-architecture.md`](docs/server-architecture.md) for the
server's internals, and [`docs/agent-architecture.md`](docs/agent-architecture.md) for the machine
agent.

## Layout

| Crate | Binary | Role |
|---|---|---|
| `cipherloop-core` | – | types, canonical encoding, crypto wrappers, verification |
| `cipherloop-root` | `cipherloop-root` | offline root CLI: enroll, groups, export, recover |
| `cipherloop-server` | `cipherloop-server` | HTTP API (axum + SQLite) and blob export |
| `cipherloop-agent` | `cipherloop-agent` | machine CLI: put, get, ls, leave |

## Build and test

```sh
cargo build --release
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Walkthrough

```sh
# --- air-gapped root ---
cipherloop-root init                       # asks for a passphrase, writes root.clr + root.pub
cipherloop-root export --out v1.clu        # genesis manifest

# --- server host ---
cipherloop-server serve --root-pub root.pub --db cipherloop.db --bind 127.0.0.1:8443
cipherloop-agent upload v1.clu --server http://127.0.0.1:8443

# --- each machine ---
cipherloop-agent init --id m1 --server https://server.example --root-pub root.pub
#   → writes enroll-m1.req and prints a fingerprint; carry the file to the root (USB)

# --- root ---
cipherloop-root machine enroll enroll-m1.req   # confirm the fingerprint matches
cipherloop-root group create ops --share-history
cipherloop-root group add ops m1 m2
cipherloop-root export --out v2.clu            # carry to the server host, then:
cipherloop-agent upload v2.clu --server https://server.example

# --- machines ---
id=$(cipherloop-agent put --group ops report.pdf)
cipherloop-agent get "$id" -o report.pdf       # on any member of ops
cipherloop-agent ls --group ops
```

**Removing a member**

```sh
cipherloop-root group remove ops m2            # or: cipherloop-root machine revoke m2
cipherloop-root export --out v3.clu            # upload it; m2's kfrag is deleted immediately
```

**A member leaving on its own**

```sh
cipherloop-agent leave ops                     # effective immediately on the server
cipherloop-agent leaves --out leaves.json      # any machine; carry to the root
cipherloop-root group apply-leaves leaves.json && cipherloop-root export --out v4.clu
```

**Disaster recovery**

```sh
cipherloop-server export --db cipherloop.db --out blobs.clx   # ciphertext only, no keys
cipherloop-root recover --in blobs.clx --out recovered/        # on the air-gapped root
cipherloop-root recover --db copy-of-cipherloop.db --group ops --out recovered/
```

## Operational notes

- **TLS:** the server speaks plain HTTP; terminate TLS in front of it.
- **Root state:** keep `root.clr` air-gapped, and keep at least two encrypted offline backups.
  Losing it makes recovery impossible, and stealing it (plus the passphrase) exposes every group.
- **Machine keys:** set `CIPHERLOOP_AGENT_PASSPHRASE` at `init` to encrypt them at rest.
- **Server backups:** a backup taken before a removal still holds the removed member's kfrag.
  Encrypt server backups and expire them.
- **Review:** this is a reference implementation; get an independent cryptographic review
  before production use.
