# Backups with Litestream

The server's durable, non-secret state lives in one SQLite file, `server.db`.
[Litestream](https://litestream.io) can replicate it continuously to object storage (S3, GCS,
Azure, SFTP or a local path) and restore it to any point in its retention window.

**Summary:**
- cipherloop is compatible with Litestream (tested with v0.5.21), provided you:
  - run the server with `--litestream`;
  - replicate **only** `server.db`.
- Re-encryption keys (kfrags) and request nonces live in two separate, local-only databases
  that are **never** backed up. A backup therefore can't be used to decrypt anything, even by a
  removed member.
- After a restore, the root reissues kfrags for current members.

## The three databases

| File | Contents | Back up? |
|---|---|---|
| `server.db` (`--db`) | blobs, manifests, group and membership certificates, memberships (including leaves and history boundaries) | **Yes**, via Litestream |
| `server-kfrags.db` (`--kfrag-db`) | kfrags: one re-encryption key per active membership | **No**: secret-equivalent, local only |
| `server-nonces.db` (`--nonce-db`) | recent request nonces (15-minute replay window) | **No**: ephemeral, written on every request |

Both local files default to siblings of `server.db` (`<stem>-kfrags.db`, `<stem>-nonces.db`).
The server also holds an exclusive lock on `server.lock` while it runs. It isn't a database and
needs no backup.

### Why kfrags are never backed up

A kfrag lets the server convert a group's blobs for one member. If a backup contained kfrags,
replica history would keep a **removed** member's kfrag for the whole retention window. The
group public key never changes, so that member, given such a backup, could decrypt every blob in
it, including blobs stored after the removal. Keeping kfrags out of the replicated file removes
that risk entirely:

| Someone obtains | Can decrypt |
|---|---|
| A backup of `server.db` | nothing: no kfrags, no secret keys |
| A backup + a removed member's secret key | nothing: no kfrag for that member exists anywhere it can reach |
| The live server (all three files) + a removed member's key | nothing: its kfrag was deleted (and overwritten) at removal |

Backups still hold ciphertext and metadata (group names, machine ids, sizes, timing), so keep
the bucket private.

### Consistency between the files

SQLite can't commit atomically across WAL databases, so the server orders its writes to fail
safe:

- **Removal or leave:** the kfrag is deleted **before** the membership changes.
- **New membership:** the membership is committed **before** the kfrag is stored.
- **Startup:** any kfrag without an active membership is deleted.

A crash can therefore only leave an active member without a kfrag (no access), never a removed
member with one. Re-uploading the current update package completes the missing kfrag step: the
server accepts a package with the same version and hash idempotently.

## Server settings

```sh
cipherloop-server serve --db /var/lib/cipherloop/server.db --root-pub root.pub --litestream \
  --tls-cert cert.pem --tls-key key.pem
```

| Setting | Why |
|---|---|
| `busy_timeout = 5 s` (always on, all three files) | Litestream briefly locks `server.db` while checkpointing. Without a busy timeout those writes fail immediately. Measured under Litestream 0.5.21 with a tight insert loop: **36% of writes failed** ("database is locked") with no timeout, **0%** with 5 s |
| `--litestream` | Stops the server running its own `wal_checkpoint(TRUNCATE)` on `server.db`, so Litestream owns checkpointing. Otherwise an application checkpoint is blocked by Litestream's read lock or makes it miss WAL frames and take a full snapshot. The kfrag database is always checkpointed by the server, since it's never replicated |
| `--kfrag-db PATH`, `--nonce-db PATH` | locations of the local-only databases |

`secure_delete` is on for all three files. Deleted kfrags are overwritten in
`server-kfrags.db` and its WAL is truncated right away.

**Upgrading from a single-file layout:** if `server.db` still has a `kfrags` table, the server
moves its rows into the kfrag database and drops the table on startup. Expire backups taken
before the upgrade: they still contain kfrags.

## Litestream configuration

S3, see [`deploy/litestream.yml`](../deploy/litestream.yml):

```yaml
dbs:
  - path: /var/lib/cipherloop/server.db
    replica:
      url: s3://${CIPHERLOOP_BACKUP_BUCKET}/cipherloop/server.db
```

Local filesystem (a second disk, NAS or NFS mount), see
[`deploy/litestream-file.yml`](../deploy/litestream-file.yml):

```yaml
dbs:
  - path: /var/lib/cipherloop/server.db
    replica:
      url: file:///var/backups/cipherloop/server.db
```

Put the replica directory on a different disk or mount than `/var/lib/cipherloop`, make it
accessible only to the Litestream user (`chmod 700`), and prefer an encrypted volume:
Litestream v0.5 doesn't encrypt backups.

Never list `server-kfrags.db` or `server-nonces.db`.

## Restore runbook

1. Stop the server.
2. Restore the main database:
   `litestream restore -o /var/lib/cipherloop/server.db s3://<bucket>/cipherloop/server.db`
   (filesystem replica: `file:///var/backups/cipherloop/server.db`).
   Add `-timestamp` for point-in-time restore.
3. Local files:
   - **Nonces:** start with an empty `server-nonces.db`. Losing nonces only reopens a replay
     window bounded by the ±5-minute timestamp check.
   - **Kfrags:** if `server-kfrags.db` survived, keep it. On startup the server deletes every
     kfrag whose membership isn't active in the restored database. If it's gone, start with an
     empty one.
4. Start the server. Run `cipherloop-server info --db /var/lib/cipherloop/server.db` and note
   `manifest_version`.
5. Re-upload, **in order**, every update package newer than that version
   (`cipherloop-agent upload vN.clu --server …`).
   - This re-applies removals and additions made after the restore point.
   - Until it's done, agents that already saw newer group versions reject the server as a
     rollback.
6. **If kfrags were lost** (`info` shows `missing_kfrags` > 0):
   1. On the air-gapped root, run `cipherloop-root reissue-kfrags --out reissue.clk`. This
      produces fresh kfrags for every member of the latest manifest. Carry the file to the
      server host.
   2. Stop the server, then run
      `cipherloop-server import-kfrags reissue.clk --db /var/lib/cipherloop/server.db --root-pub root.pub`.
      It refuses to run while the server is serving.
   3. Start the server again.

   The server only stores kfrags for memberships that are active **on the server**, so members
   who left (server-side state) get none. The reissue is bound to the exact current manifest
   version and hash, so it can't be replayed after a later membership change.
7. **Leaves made after the restore point are lost**, so those members are active again. Have
   them run `cipherloop-agent leave` again, or have the root remove them, before reopening.
8. **Blobs uploaded after the restore point are lost.** Litestream replicates about every
   second, so this is roughly the last second of uploads. Senders must re-upload; their ids are
   free again.

The root can also decrypt every blob straight from a restored file, with no server and no
kfrags: `cipherloop-root recover --db restored/server.db --out recovered/`.

## The root state

Litestream backs up the server only. The root needs one backup, made once: the **master root
seed**. Every root key is derived from it, including the keys of groups created later, so the
backup never goes stale. A typical ceremony on the air-gapped host:

```sh
cipherloop-root master-seed generate --extra-entropy dice --out seed.txt  # also writes root.pub
# write the seed on paper (two copies), then type one copy back in to verify it:
cipherloop-root master-seed check --root-pub root.pub
cipherloop-root init --master-seed-file seed.txt                          # then shred seed.txt
```

`cipherloop-root init` alone also works: it generates the seed and prints it (or writes it with
`--master-seed-out`). Check a written copy later with `cipherloop-root master-seed check`.

If `root.clr` or its passphrase is lost:

1. Get the newest manifests: a copy of `server.db` (the live one, or a restored one), or the
   newest update package written by `export`.
2. On the air-gapped host, run
   `cipherloop-root restore --db server-copy.db --root-pub root.pub` (or `--package vN.clu`),
   then enter the seed and a new passphrase. The restore verifies the manifest chain, the kfrag
   signing key and every group key against the seed, then rebuilds machines, groups and the
   current manifest.
3. Changes that were never exported are lost; redo them. Leave requests applied before the
   newest manifest are already in it; re-export pending ones with `cipherloop-server leaves`.

If the manifests come from an older backup, the restored root is behind the live server and
the server rejects its next export. Restore again from the live database.

## Verification

`scripts/litestream-check.sh` runs the real Litestream binary with a local file replica. It
skips when Litestream isn't installed; CI installs a pinned version. It checks:

- concurrent uploads from three machines while Litestream checkpoints every second: no write
  fails, and Litestream logs no errors;
- removal (root) and leave (server-only state) take effect;
- the replica contains neither local database, and the restored `server.db` has no `kfrags` or
  `nonces` table;
- the restored database reports the right manifest version and blob count, and the root
  recovers every blob from it;
- a server on the restored database has no kfrags (nobody can read) until the root's reissue
  is imported. `import-kfrags` refuses while the server runs; with the server stopped it
  stores the kfrags. Then the current member reads again, the member who left is skipped, the
  removed member stays out, and the next update package applies.

```sh
LITESTREAM=/path/to/litestream scripts/litestream-check.sh
```

The end-to-end suite also covers this without Litestream (`storage.rs`):

- the main database never contains kfrag bytes;
- a reissue restores current members only;
- an older, forged or unsigned reissue is refused, and so is an import while the server runs;
- re-uploading the current package completes a failed kfrag step.
