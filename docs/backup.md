# Backups with Litestream

The server keeps all durable state in one SQLite file, `server.db`.
[Litestream](https://litestream.io) can replicate it continuously to object storage (S3, GCS,
Azure, SFTP or a local path) and restore it to any point in its retention window.

**Summary:**
- cipherloop is compatible with Litestream (tested with v0.5.21), provided you:
  - run the server with `--litestream`;
  - replicate **only** `server.db`;
  - accept, and mitigate, the kfrag risk described below.
- Replay-protection nonces live in a separate local file that is never backed up.

## What is backed up

| File | Contents | Back up? |
|---|---|---|
| `server.db` | blobs, manifests, group and membership certificates, memberships (including leaves and history boundaries), **kfrags** | **Yes**, via Litestream |
| `server-nonces.db` (`--nonce-db`) | recent request nonces (15-minute replay window) | **No**: ephemeral and written on every request |

Keeping nonces out of `server.db` also removes most of its write traffic: every authenticated
request records a nonce, while only uploads and updates change `server.db`.

## Accepted risk: kfrags in backups

`server.db` contains the re-encryption keys (kfrags) of current members. When a member is
removed, the server deletes its kfrag. Litestream, however, has already copied the pages that
contained it, so **replica history holds removed members' kfrags until retention expires.**

The group public key never changes. So a removed member who obtains a backup from that window
(its kfrag, plus blobs) can decrypt **every blob in the backup, including blobs stored after
its removal.** A thief who has only the backup, without a removed member's secret key, still
learns nothing.

**Mitigations:**
- **Short retention:** for example `snapshot.retention: 1h`. Old kfrags then disappear from
  the replica soon after a removal.
- **A private bucket with server-side encryption** (for example SSE-KMS). Litestream v0.5 has
  no built-in encryption.
- **Least-privilege credentials:** only the Litestream host writes, and only an operator role
  reads.
- **Rotation on removal:** future group key rotation (see the security model in `spec.md`)
  would make old kfrags useless.

## Server settings

```sh
cipherloop-server serve --db /var/lib/cipherloop/server.db --root-pub root.pub --litestream
```

| Setting | Why |
|---|---|
| `busy_timeout = 5 s` (always on) | Litestream briefly locks the database while checkpointing. Without a busy timeout those writes fail immediately. Measured under Litestream 0.5.21 with a tight insert loop: **36% of writes failed** ("database is locked") with no timeout, **0%** with 5 s |
| `--litestream` | Stops the server running its own `wal_checkpoint(TRUNCATE)` on `server.db` after updates and leaves. Litestream must own checkpointing: an application checkpoint is either blocked by Litestream's read lock or makes it miss WAL frames and take a full snapshot |
| `--nonce-db PATH` | Location of the local nonce database. Defaults to `<db stem>-nonces.db` next to `server.db` |

`secure_delete` stays on. Without `--litestream`, the server truncates the WAL after removals,
so deleted kfrags leave the local disk immediately. With `--litestream`, they leave at
Litestream's next checkpoint, but remain in replica history as described above.

## Litestream configuration

See [`deploy/litestream.yml`](../deploy/litestream.yml):

```yaml
dbs:
  - path: /var/lib/cipherloop/server.db
    replica:
      url: s3://${CIPHERLOOP_BACKUP_BUCKET}/cipherloop/server.db
snapshot:
  interval: 1h
  retention: 1h
```

Don't list `server-nonces.db`.

## Restore runbook

1. Stop the server.
2. Restore:
   `litestream restore -o /var/lib/cipherloop/server.db s3://<bucket>/cipherloop/server.db`.
   Add `-timestamp` for point-in-time restore.
3. Start with an **empty** nonce database: delete the old `server-nonces.db` or let the server
   create a new one. Losing nonces only reopens a replay window bounded by the ±5-minute
   timestamp check.
4. Run `cipherloop-server info --db /var/lib/cipherloop/server.db` and note `manifest_version`.
5. Start the server and re-upload, **in order**, every update package newer than that version
   (`cipherloop-agent upload vN.clu --server …`).
   - This re-applies removals made after the restore point, which deletes those kfrags again.
   - Until it's done, agents that already saw newer group versions reject the server as a
     rollback.
6. **Leaves made after the restore point are lost**, so those members are active again. Have
   them run `cipherloop-agent leave` again, or have the root remove them, before reopening.
7. **Blobs uploaded after the restore point are lost.** Litestream replicates about every
   second, so this is roughly the last second of uploads. Senders must re-upload; their ids are
   free again.

The root can also decrypt every blob straight from a restored file, with no server:
`cipherloop-root recover --db restored/server.db --out recovered/`.

## Verification

`scripts/litestream-check.sh` runs the real Litestream binary with a local file replica. It
skips when Litestream isn't installed; CI installs a pinned version. It checks:

- concurrent uploads from three machines while Litestream checkpoints every second: no write
  fails, and Litestream logs no errors;
- removal (root) and leave (server-only state) take effect;
- the replica contains no nonce database, and the restored `server.db` has no `nonces` table;
- the restored database reports the right manifest version and blob count;
- the root recovers every blob from it;
- a server on the restored database serves current members, keeps removed and left members out,
  and applies the next update package.

```sh
LITESTREAM=/path/to/litestream scripts/litestream-check.sh
```
