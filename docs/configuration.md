# Configuration reference

Set the required variables in the **environment of the Odoo server process**. A Docker Compose `.env` file supplies variables to Compose and containers explicitly configured to receive them; it does not automatically configure a separately launched Odoo process.

The attachment storage backend is opt-in. Set `ODOO_SECURE_STORAGE_ENABLED=1` to enable it. MinIO and Vault settings must be available to the Odoo process when the corresponding storage workflows are used.

| Variable | Requirement | Default | Purpose |
|---|---|---|---|
| `ODOO_SECURE_STORAGE_ENABLED` | Required to enable attachment storage/migration | `false` | Boolean: `1`, `true`, `yes`, `on` enable storage |
| `ODOO_SECURE_MINIO_ENDPOINT` | Required for MinIO storage | — | MinIO host and port, without URL scheme |
| `ODOO_SECURE_MINIO_ACCESS_KEY` | Required for MinIO storage | — | MinIO access key |
| `ODOO_SECURE_MINIO_SECRET_KEY` | Required for MinIO storage | — | MinIO secret key |
| `ODOO_SECURE_MINIO_BUCKET` | Required for MinIO storage | — | Existing private bucket name |
| `ODOO_SECURE_MINIO_TLS` | Optional | `true` | Enable HTTPS for MinIO; use `false` only for trusted local development |
| `ODOO_VAULT_ADDR` | Required for Vault operations | — | Vault URL, e.g. `https://vault.example.internal:8200` |
| `ODOO_VAULT_TOKEN` | Required for Vault operations | — | Limited token with the required Transit encrypt/decrypt permissions |
| `ODOO_VAULT_TRANSIT_KEY` | Optional | `odoo-documents` | Vault Transit key name |
| `ODOO_VAULT_TRANSIT_MOUNT` | Optional | `transit` | Vault Transit secrets-engine mount |
| `ODOO_VAULT_CA_BUNDLE` | Optional | System CA verification | Path to a CA bundle used to verify Vault TLS |
| `ODOO_SECURE_STORAGE_ORPHAN_GRACE_HOURS` | Optional | `24` | Minimum age, in hours, before an unreferenced encrypted object can be considered for orphan cleanup. The implementation enforces a minimum of 24 hours. |
| `ODOO_SECURE_STORAGE_MAX_INDEX_BYTES` | Optional | `1048576` | Maximum plaintext bytes scanned for Odoo's text attachment search index during streamed uploads. Set to `0` to disable text indexing content. |

## Encryption and key management

Odoo attachments use a randomly generated 32-byte Data Encryption Key (DEK) per object. Vault Transit wraps the DEK; AES-256-GCM encrypts the attachment in authenticated chunks. The wrapped DEK is stored as MinIO object metadata. The application does not require a static attachment master-key environment variable.

The streaming encryption implementation uses a default chunk size of 4 MiB and accepts chunk sizes up to 16 MiB.

Keep Vault's persistent data and Transit key material backed up. Losing the Transit key material can make objects encrypted under its wrapped DEKs unreadable. Losing an Odoo application token is recoverable by issuing a replacement limited token while preserving the Transit key.

## Migration limit

The normal attachment migration workflow has an initial per-file limit of 100 MiB. Files larger than this limit are skipped by that workflow. This limit is separate from the streaming encryption chunk-size limit.

## Boolean values and TLS

Use explicit boolean values such as `1` or `0`. For MinIO TLS, the default is `true`. Set it to `false` only for local development on a trusted loopback interface. Production deployments should use HTTPS with certificate verification.

## Environment separation

Maintain separate MinIO credentials, buckets, Vault Transit keys/tokens and persistent volumes for development, test/staging and production. Never copy production secrets into developer workstations.


## Streaming attachment uploads

When secure storage is enabled, the native `/web/binary/upload_attachment` route uses a disk-backed upload stream for ordinary non-image attachments. The stream is read in bounded 4 MiB passes to calculate Odoo's SHA-1 checksum and the ODSDOC01 SHA-256 digest, build a bounded text search index, and encrypt/upload the object without assembling the complete attachment in process memory.

Odoo's configured image autoresizing pipeline still requires a complete image byte string. Images whose MIME subtype is listed in `base.image_autoresize_extensions` are therefore sent through Odoo's existing image-processing path. This preserves image resizing behavior but does not provide bounded-memory upload for those configured image formats. Other image formats that are not configured for autoresizing use the streaming path.

The text search index is limited by `ODOO_SECURE_STORAGE_MAX_INDEX_BYTES` because Odoo persists `index_content` as a PostgreSQL text field. The attachment itself is always hashed and encrypted in full; this limit affects only search-index coverage, not stored document content or integrity verification.

The regular ORM `ir.attachment.create({'raw': ...})`, `datas`, and `raw` APIs remain byte-oriented Odoo interfaces. This streaming optimization applies to the native HTTP upload route and the addon's explicit `_create_secure_attachment_from_stream()` service method; it does not make every third-party ORM upload caller streaming automatically.


## Odoo-managed MinIO object backup and restore

The addon provides object-level backup and restore jobs under Secure Storage. These jobs copy encrypted object bytes and MinIO user metadata; they do not decrypt or re-encrypt objects during backup or restore.

Configure `ODOO_SECURE_STORAGE_BACKUP_ROOTS` in the Odoo server process environment. It is a list of existing, administrator-approved directories, separated by the operating system path separator. For example, on Windows:

~~~powershell
$env:ODOO_SECURE_STORAGE_BACKUP_ROOTS = "D:\OdooSecureStorageBackups"
~~~

On Linux, use a colon-separated list such as `/srv/odoo-backups:/mnt/secure-backup`. Create each root in advance and grant write/execute access only to the Odoo service account and authorized backup operators. Register a location in Secure Storage → Backup Management → Backup Locations; its path must be within an approved root. The destination is on the Odoo server, not the administrator's browser workstation. Prefer a separate disk or NAS from the MinIO data volume. The addon cannot reliably determine whether an approved host path shares the same physical storage or failure domain as a MinIO Docker volume; the operator must verify this from the host/container storage configuration.

### Manual and scheduled backups

Create a backup record from Backup Records and select an approved location. A scheduled backup uses the default location configured in Backup Configuration. Scheduled execution is disabled by default. Choose daily or weekly scheduling, the server-local hour/minute, and a bounded object batch size. Odoo cron workers process one batch per run.

A completed object-level backup contains a manifest, a COMPLETE marker, and one ciphertext file per object. The manifest includes object keys, object sizes, content types, user metadata and SHA-256 digests. It contains no MinIO credentials, Vault token, or plaintext DEKs.

V1 captures the current visible object state only. It does not preserve historical MinIO object versions or delete-marker history. The source bucket's versioning status is recorded as informational metadata; this feature does not change bucket versioning configuration. The backup operation compares each object's ETag, size, user metadata, content type, and available version/last-modified identifiers before and after reading, but a whole-bucket snapshot is not atomic if applications continue writing during inventory. For an application-consistent point-in-time backup, quiesce writes during the backup window or use an independently supported MinIO snapshot/replication mechanism.

### Restore

Create a draft under Restore Management → Restore Operations, select the registered backup location, and provide the full backup directory path. The path must be a direct child of the selected approved location. Review the maintenance warning and confirm that applications writing to the target bucket have been stopped/quiesced before queueing the restore.

Restore preflight verifies the manifest and ciphertext SHA-256 values, then checks each object's wrapped DEK against the configured Vault Transit key and authenticates/decrypts the ODSDOC01 stream without writing plaintext to disk. Only after preflight completes does the restore worker begin uploading.

For each object, the restore worker uploads an object missing from the target bucket; skips an existing object only when its ciphertext digest, size, metadata and content type match; reports an object with different existing content as a conflict and does not intentionally overwrite it; and verifies uploaded ciphertext and metadata after upload.

**Concurrency limitation:** MinIO Python SDK 7.2.20 does not expose a conditional create-only PUT through the interface used here. An external writer racing between the existence check and upload could therefore create a conflict that the restore PUT supersedes. The database advisory lock serializes this addon's own backup and restore workers; it cannot lock out other applications or MinIO clients. A maintenance window that prevents all external writes to the target bucket is mandatory. Do not run a restore into an actively written bucket.

A MinIO object backup is not a complete disaster-recovery set. PostgreSQL, Vault persistent storage and Transit key material, Odoo configuration and any remaining Odoo filestore data must also be backed up and restored. Follow the backup and recovery runbook.