# probod-bootstrap

## Application encryption and rolling key migration

`probod` reads encrypted values by key ID and encrypts new values with one
`write-key`. A row in PostgreSQL's `encryption_migration` table requests a
background rewrite to that key. The table starts empty. Starting or stopping
the rewrite needs no configuration change or restart. `probod-bootstrap`
renders configuration; it does not access the database.

**Calendar subscriptions:** This upgrade invalidates old feed URLs, even
if you keep the original encryption key. After all replicas have upgraded,
use **Add to calendar** to replace any existing subscriptions. The daemon
derives a separate signing key from the existing `PROBOD_AUTH_COOKIE_SECRET`
(`probod.auth.cookie.secret`). Rotating that secret also invalidates links;
changing application encryption keys no longer does.

Keep the cookie secret private and identical across replicas and restarts.
Mounted configurations that relied on the old built-in default must now
set it explicitly. If missing, generate it once with `openssl rand -base64 32`
and store it securely. Do not use the development examples in production.

## Configure encryption

Existing installations can keep `PROBOD_ENCRYPTION_KEY` (`probod.encryption-key`),
the base64-encoded 32-byte AES key. This configuration still writes the original
untagged AES-GCM format and never runs the worker. It also reads tagged local
`v1` values so upgraded instances can coexist during reader preparation.
Do not replace the original key or combine it with named settings.

This example shows the **new writer** stage, not the initial rollout:

```yaml
probod:
  encryption:
    keys:
      v1: {backend: local, key: "<existing base64 key>"}
      v2: {backend: aws-kms, key: "arn:aws:kms:eu-west-1:123456789012:key/12345678-1234-1234-1234-123456789012"}
    write-key: v2
```

| Environment variable | Mounted config under `probod` | Meaning |
| --- | --- | --- |
| `PROBOD_ENCRYPTION_KEYS` | `encryption.keys` | Secret JSON map of IDs to `{backend,key}` objects in the environment; a map in YAML. |
| `PROBOD_ENCRYPTION_WRITE_KEY` | `encryption.write-key` | Required ID for new writes. |
| `PROBOD_ENCRYPTION_LEGACY_KEY` | `encryption.legacy-key` | Reader for original untagged AES data; defaults to `v1` when that is a local key. |
| `PROBOD_ENCRYPTION_LEGACY_KMS_KEY` | `encryption.legacy-kms-key` | Optional reader for untagged `ProboKMS` data from pre-release builds. |


The bootstrap resolver accepts `aws://`, `awssm://` and `awsps://` secret
references for the whole map. Protect the rendered config as a secret. See
the [Helm settings](../../contrib/helm/README.md#encryption-backends).

Use stable, non-secret key IDs (1–64 ASCII letters, digits, `.`, `_`, `-`).
The ID and field are authenticated with the value; never rename an ID or
change its material in place. Unknown keys and authentication failures are
errors, not a signal to try another key.

For a **new, empty installation**, configure only the desired writer and leave
`encryption_migration` empty. For a new local key use `openssl rand -base64 32`.
For existing data, follow the rollout below.

With only `aws-kms` keys configured, Probo sends **values** to KMS `Encrypt`
and `Decrypt` and never obtains the encryption key or a data key. Plaintext
is still used in process, including in the TLS and webhook signing caches.
Any `local` entry requires its AES key in memory until removed.

## AWS permissions and availability

Use a customer-managed symmetric `ENCRYPT_DECRYPT` key and a dedicated
workload role. Set each `aws-kms` entry's `key` to a full key ARN, not an alias.
The SDK derives the region from that ARN and uses its standard credential
chain, independently of S3 settings. Grant the daemon this policy
for each configured KMS key, substituting the real ARN; the key policy must
allow its role directly or enable IAM delegation:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["kms:Encrypt", "kms:Decrypt"],
    "Resource": "arn:aws:kms:eu-west-1:123456789012:key/12345678-1234-1234-1234-123456789012",
    "Condition": {
      "StringEquals": {"kms:EncryptionContext:purpose": "probod-data"}
    }
  }]
}
```

No `GenerateDataKey`, key management, listing or `DescribeKey` permission is
needed. Bootstrap references to other secrets need separate read grants on
those resources. Allow HTTPS to the regional KMS endpoint and access to the
workload's credential provider. Trust only administrator-controlled AWS
endpoint overrides: the KMS endpoint receives plaintext. Do not enable SDK
body logging. Encryption context is visible in CloudTrail; it contains
format and field metadata, never the secret value.

Each configured KMS key requires a successful startup `Encrypt`/`Decrypt`
round trip. This checks access, **not** whether every
stored value is readable. At runtime failed KMS operations return errors, with no retry
under the local key. A KMS outage can prevent startup and interrupt
features using encrypted data, including TLS certificate loading.

Budget for one request per 4,096 plaintext bytes (rounded up) on each
encryption or decryption, plus retries. For example, a 1 MiB Slack payload
requires 256 calls in each direction. The versioned format binds each
chunk to its field, random message ID, total size and chunk index via KMS
encryption context. A value is limited to 16 MiB, four concurrent requests
and a 30-second operation deadline, subject to earlier caller deadlines.
Check latency, quotas, costs and error rates before enabling writes.

## Roll from local to KMS

This procedure starts with the original single AES key. Pre-release builds
also rendered `encryption-backend: local`. For a local-only deployment,
remove that obsolete field (or `PROBOD_ENCRYPTION_BACKEND`) before startup,
leaving the original key unchanged. If you already wrote KMS
values with a pre-release build, stop all old binaries: they cannot read
tagged values. Replace `encryption-backend` and `kms-key-arn` with named
keys, point `legacy-kms-key` at the original KMS key ID and retain any
original AES reader. Restart all readers before
enabling the worker. Keep legacy mappings until the
[retirement checks](#before-retiring-a-reader) pass.

1. Back up PostgreSQL and retain the original key separately for recovery.
   Rehearse on a restored copy.
2. Upgrade **all** instances, including workers and scheduled jobs, with
   the original encryption configuration. Apply the normal
   database schema migrations. The upgrade clears the old unlogged
   `cached_certificates` table, which held copies of plaintext TLS private
   keys. New replicas use only the encrypted `certificates` table and a
   process-local TLS cache. Old replicas may repopulate the legacy cache
   until drained. If staying on the original configuration, clear it again
   after the rollout
   with `DELETE FROM cached_certificates;`. This does not erase old backups.
   The daemon needs `SELECT` and `UPDATE` on the affected tables and
   `encryption_migration`, and `DELETE` on `cached_certificates`. Reserve
   `INSERT (target)` and `DELETE` on `encryption_migration` for operators.
3. **Prepare readers.** Only after draining all pre-upgrade binaries,
   replace the legacy setting with the two named entries above. Use `v1`
   for the original local key, `write-key: v1`, and **an empty `encryption_migration` table**.
   Wait for every replica, job and worker to have both readers.
4. **Switch writes.** Set `write-key: v2` everywhere. Wait for all previous
   writers and in-flight operations to drain. A replica cannot know what
   keys other instances or offline jobs still write.
5. **Start backfill** with the [SQL below](#control-backfill-in-postgresql).
   Leave both readers configured everywhere.
6. **Check the rollout** before removing `v1` or any legacy reader mapping.
   Follow [Before retiring a reader](#before-retiring-a-reader) below.

## Control backfill in PostgreSQL

If upgrading from a pre-release build with config-driven backfill, disable
and drain that worker before upgrading. Remove the old backfill setting
from mounted config and Helm values. The schema upgrade discards the old
cursor, not encrypted data. Start a new scan after all replicas upgrade.

Run each step separately on the primary. **Start** only after draining old
writers. Supply the logical ID, never key material or an ARN:

```sql
INSERT INTO encryption_migration (target) VALUES ('v2');
```

Only one request can exist. A second insert fails; inspect the current row
instead of updating it in place. Each named-key replica polls once per second
and claims work only if its configured `write-key` matches `target`. A
mismatched request stays pending, even across restarts, and could activate
on a later writer change. A request never changes the configured writer.

**Inspect progress:**

```sql
SELECT target, source_index, last_id, last_sub, updated_at, available_at,
       lease_id IS NOT NULL AND available_at > now() AS leased,
       last_pass_at
FROM encryption_migration;
```

No row means disabled. A NULL `source_index` means no replica has claimed
the request. Otherwise the zero-based source and last processed key pair
are the resume cursor. `updated_at` changes on claims and checkpoints, so
repeated updates without cursor movement can indicate retries. `available_at`
is the next claim time. `last_pass_at` records the last full scan and cache
cleanup, **not** a clean pass or proof of readability. The row stays present
and scans repeat until stopped.

**Stop** after the [retirement checks](#before-retiring-a-reader) call for
it, or to interrupt a migration:

```sql
DELETE FROM encryption_migration WHERE target = 'v2' RETURNING target;
```

Confirm the table is empty. The delete waits for any transaction holding
the request lock. Once committed, it fences further writes, checkpoints
and cache purges from that request. In-flight provider calls can still
finish. Committed replacements persist; keep both readers. Reinserting a
request starts from the beginning with a fresh lease, even for the same ID.
If restoring a backup, check for a restored request **before starting any
replicas** and delete it if backfill should stay off.

## Worker behavior

The worker visits connector credentials and nested Asana webhook secrets,
TLS private keys, webhook signing secrets, Slack installations, callbacks
and interactive commands, and Asana handshakes. A PostgreSQL lease allows
one page of up to eight values at a time across replicas. It checkpoints
the cursor and waits at least a second between pages. A page has a 90-second
deadline. Remote encryption happens outside database locks.

Each replacement is decrypted and compared to the original plaintext before
a conditional update. A concurrent edit or deletion is skipped, never
overwritten. Completed writes survive a crash; the next owner retries the
page after the two-minute lease expires. The worker checks only the header
of values already tagged with the writer. A value that needs migration but
cannot be decrypted blocks that page until repaired. After a pass,
the worker clears the old TLS cache in batches of up to eight rows and
waits two minutes before rescanning for conflicts or late arrivals.

## Before retiring a reader

1. Confirm all writers, including offline jobs, use the target key and old
   operations have drained. Keep both readers available. Collect logs from
   **all** replicas running `encryption-migration` against the same database.
2. Wait for an `encryption migration batch` log with `pass_complete=true`,
   then watch the **entire next pass**, through its completion log. Require
   no worker errors, no migrations and no conflicts during that interval.
   `scanned`, `migrated` and `conflicts` are **per batch**. The worker logs
   batches with migrations or conflicts and the end of a pass, not every
   batch. If anything changed or logs are missing, observe another full pass.
3. [Delete the request](#control-backfill-in-postgresql), keep the writer
   unchanged and let in-flight work finish. Confirm `SELECT count(*) FROM cached_certificates;`
   returns zero on the primary. Investigate any remaining legacy writers.
4. **A quiet pass is not proof that every value is readable.** The worker
   skips decryption for values already tagged with the target key.
   Independently check that all stored values listed above can be decrypted
   with only the target key, for example on an isolated restore of a fresh
   backup with migration disabled. Startup and spot checks alone do not
   establish this. If you cannot confirm it, keep the old reader configured.
5. Only then remove the old reader and its legacy mappings from the runtime
   configuration and deployment secrets. Retain the old key separately for
   rollback and backup recovery.

## Rollback and rotation

Stop the current request **before** changing direction:

```sql
DELETE FROM encryption_migration WHERE target = 'v2' RETURNING target;
```

Confirm the table is empty and let in-flight work finish. Restore any missing
readers on every process while keeping the current writer. Switch writes
to `v1` everywhere and drain all `v2` writers. **Only then** start a new pass:

```sql
INSERT INTO encryption_migration (target) VALUES ('v1');
```

Repeat the [retirement checks](#before-retiring-a-reader)
with `v1` as the target before removing `v2`. This restores **named local**
encryption, not compatibility with binaries predating the keyring.
At the stop step, use `DELETE FROM encryption_migration WHERE target = 'v1' RETURNING target;`.
After KMS writes, rollback requires working KMS access. If a required key
is unavailable, restore access or recover a consistent backup and its keys.

Use the same sequence for local-to-local rotation or changing KMS ARNs:
add a new ID, prepare readers, switch writers, drain, migrate and complete
the retirement checks.
KMS automatic rotation under the **same ARN** needs no database rewrite.
Keep all keys required by retained backups enabled and recoverable.
