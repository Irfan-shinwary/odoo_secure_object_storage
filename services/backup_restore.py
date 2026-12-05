"""Object-level encrypted MinIO backup and restore primitives.

Backup files contain the original ciphertext and MinIO user metadata. They are
never decrypted or re-encrypted by this module.
"""
import hashlib
import json
import os
import re
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

from minio.error import S3Error

from . import object_storage, key_provider
from .streaming_encryption import decrypt_stream


OBJECT_KEY_RE = re.compile(r"^[0-9a-f]{32}$")
MANIFEST_SCHEMA_VERSION = 1
COPY_BUFFER_SIZE = 1024 * 1024


class BackupRestoreError(Exception):
    """Raised for backup/restore validation or execution failures."""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def _is_symlink_or_reparse_point(path):
    """Detect symbolic links and Windows reparse points using lstat metadata."""
    try:
        details = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise BackupRestoreError(
            "Unable to inspect backup path component: %s" % path
        ) from exc

    reparse_attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(details, "st_file_attributes", 0)

    return (
        stat.S_ISLNK(details.st_mode)
        or bool(attributes & reparse_attribute)
    )


def _reject_symlink_components(path):
    """Reject symbolic links and reparse points in every existing path component."""
    candidate = Path(os.path.abspath(str(path)))
    current = Path(candidate.anchor)
    for part in candidate.parts[1:]:
        current = current / part
        if _is_symlink_or_reparse_point(current):
            raise BackupRestoreError(
                "Backup paths cannot contain symbolic links or reparse points."
            )


def _approved_roots():
    raw = os.getenv("ODOO_SECURE_STORAGE_BACKUP_ROOTS", "").strip()
    if not raw:
        raise BackupRestoreError(
            "No backup roots are approved. Configure "
            "ODOO_SECURE_STORAGE_BACKUP_ROOTS for the Odoo process."
        )
    roots = []
    for item in raw.split(os.pathsep):
        item = item.strip()
        if item:
            _reject_symlink_components(Path(item).expanduser())
            root = Path(item).expanduser().resolve(strict=True)
            if not root.is_dir() or root.is_symlink():
                raise BackupRestoreError("An approved backup root is invalid.")
            roots.append(root)
    if not roots:
        raise BackupRestoreError("No valid backup roots are configured.")
    return roots


def validate_backup_location(path, require_write=True):
    """Return a resolved, approved directory; reject symlinks and traversal."""
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        raise BackupRestoreError("Backup location must be an absolute path.")
    _reject_symlink_components(candidate)
    resolved = candidate.resolve(strict=True)
    if not resolved.is_dir():
        raise BackupRestoreError("Backup location must be an existing directory.")

    approved = False
    approved_root = None
    for root in _approved_roots():
        try:
            resolved.relative_to(root)
            approved = True
            approved_root = root
            break
        except ValueError:
            continue
    if not approved:
        raise BackupRestoreError("Backup location is outside approved backup roots.")

    # Reject symlink components between the approved root and destination.
    current = resolved
    while current != approved_root:
        if current.is_symlink():
            raise BackupRestoreError("Backup location contains a symbolic link.")
        current = current.parent

    if require_write and not os.access(str(resolved), os.W_OK | os.X_OK):
        raise BackupRestoreError("Backup location is not writable by the Odoo service.")
    return resolved


def _safe_backup_directory(location_path, backup_path):
    root = validate_backup_location(location_path, require_write=False)
    raw_candidate = Path(backup_path)
    _reject_symlink_components(raw_candidate)
    candidate = raw_candidate.resolve(strict=True)
    if candidate.is_symlink() or candidate.parent != root:
        raise BackupRestoreError("Backup directory is not a direct child of its approved location.")
    if not candidate.is_dir():
        raise BackupRestoreError("Backup directory does not exist.")
    return candidate


def _metadata_from_stat(stat):
    result = {}
    for key, value in (getattr(stat, "metadata", None) or {}).items():
        name = str(key).lower().strip()
        if name.startswith("x-amz-meta-"):
            result[name[len("x-amz-meta-"):]] = str(value).strip()
    return result


def _metadata_matches(actual, expected):
    actual_normalized = {
        str(key).lower(): str(value).strip()
        for key, value in (actual or {}).items()
    }
    expected_normalized = {
        str(key).lower(): str(value).strip()
        for key, value in (expected or {}).items()
    }
    return all(actual_normalized.get(key) == value
               for key, value in expected_normalized.items())


def _hash_file(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as stream:
        while True:
            chunk = stream.read(COPY_BUFFER_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _hash_remote_object(client, bucket, object_name):
    response = None
    digest = hashlib.sha256()
    size = 0
    try:
        response = client.get_object(bucket, object_name)
        while True:
            chunk = response.read(COPY_BUFFER_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    finally:
        if response is not None:
            response.close()
            response.release_conn()
    return size, digest.hexdigest()


def _download_to_file(client, bucket, object_name, destination, expected_size, version_id=None):
    response = None
    digest = hashlib.sha256()
    size = 0
    temporary = str(destination) + ".part"
    try:
        response = client.get_object(bucket, object_name, version_id=version_id)
        with open(temporary, "wb") as output:
            while True:
                chunk = response.read(COPY_BUFFER_SIZE)
                if not chunk:
                    break
                output.write(chunk)
                digest.update(chunk)
                size += len(chunk)
            output.flush()
            os.fsync(output.fileno())
        if size != expected_size:
            raise BackupRestoreError(
                "Object size changed or download was truncated: %s" % object_name
            )
        os.replace(temporary, destination)
        return digest.hexdigest()
    except Exception:
        try:
            if os.path.exists(temporary):
                os.remove(temporary)
        except OSError:
            pass
        raise
    finally:
        if response is not None:
            response.close()
            response.release_conn()


def _append_manifest_entry(manifest_path, entry, has_entries):
    with open(manifest_path, "a", encoding="utf-8") as stream:
        if has_entries:
            stream.write(",\n")
        stream.write(json.dumps(entry, sort_keys=True, separators=(",", ":")))
        stream.flush()
        os.fsync(stream.fileno())


def begin_backup(location_path, backup_uuid, bucket):
    location = validate_backup_location(location_path)
    work_dir = location / (".minio-backup-" + backup_uuid + ".partial")
    final_dir = location / ("minio-backup-" + backup_uuid)
    _reject_symlink_components(work_dir)
    _reject_symlink_components(final_dir)
    if os.path.lexists(str(work_dir)):
        if not work_dir.is_dir() or not (work_dir / "manifest.header.json").is_file():
            raise BackupRestoreError("An unsafe or incomplete backup work directory already exists.")
        (work_dir / "objects").mkdir(mode=0o700, exist_ok=True)
        (work_dir / "entries").mkdir(mode=0o700, exist_ok=True)
        return str(work_dir), str(final_dir)
    if os.path.lexists(str(final_dir)):
        raise BackupRestoreError("Backup destination already exists.")
    work_dir.mkdir(mode=0o700)
    (work_dir / "objects").mkdir(mode=0o700)
    (work_dir / "entries").mkdir(mode=0o700)
    client = object_storage._client()
    if not client.bucket_exists(bucket):
        shutil.rmtree(work_dir, ignore_errors=True)
        raise BackupRestoreError("Configured MinIO bucket does not exist.")
    try:
        versioning = client.get_bucket_versioning(bucket)
        versioning_status = getattr(versioning, "status", None) or "Unversioned"
    except Exception:
        versioning_status = "Unknown"
    header = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "backup_id": backup_uuid,
        "backup_created_utc": utc_now(),
        "source_bucket": bucket,
        "backup_type": "encrypted-object-payload-and-metadata",
        "backup_scope": "current-object-state",
        "versioning_status": versioning_status,
        "version_scope": "latest-current-object-state-only",
    }
    with open(work_dir / "manifest.header.json", "w", encoding="utf-8") as stream:
        json.dump(header, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    return str(work_dir), str(final_dir)



def _object_stat_unchanged(
    before,
    after,
    expected_version_id=None,
    expected_size=None,
):
    """Return whether the object identity and available metadata stayed stable."""
    before_size = getattr(before, "size", None)
    after_size = getattr(after, "size", None)

    if (
        isinstance(before_size, bool)
        or not isinstance(before_size, int)
        or before_size < 0
        or isinstance(after_size, bool)
        or not isinstance(after_size, int)
        or after_size < 0
    ):
        return False

    if before_size != after_size:
        return False

    if expected_size is not None:
        if (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size < 0
            or before_size != expected_size
        ):
            return False

    before_etag = getattr(before, "etag", None)
    after_etag = getattr(after, "etag", None)

    if (
        not isinstance(before_etag, str)
        or not before_etag.strip()
        or not isinstance(after_etag, str)
        or not after_etag.strip()
        or before_etag != after_etag
    ):
        return False

    if _metadata_from_stat(after) != _metadata_from_stat(before):
        return False

    before_type = (
        getattr(before, "content_type", None)
        or "application/octet-stream"
    )
    after_type = (
        getattr(after, "content_type", None)
        or "application/octet-stream"
    )

    if after_type != before_type:
        return False

    before_version = getattr(before, "version_id", None)
    after_version = getattr(after, "version_id", None)

    if before_version != after_version:
        return False

    if (
        expected_version_id is not None
        and after_version != expected_version_id
    ):
        return False

    before_modified = getattr(before, "last_modified", None)
    after_modified = getattr(after, "last_modified", None)

    if before_modified is not None and after_modified != before_modified:
        return False

    return True

def backup_batch(
    location_path,
    work_path,
    final_path,
    bucket,
    cursor,
    batch_size,
    object_count,
    total_bytes,
):
    """Copy at most batch_size current objects; return updated checkpoint."""
    location = validate_backup_location(location_path)
    _reject_symlink_components(Path(work_path))
    work_dir = Path(work_path).resolve(strict=True)

    if work_dir.parent != location or not work_dir.name.endswith(".partial"):
        raise BackupRestoreError(
            "Backup working directory is outside its approved location."
        )

    if work_dir.is_symlink():
        raise BackupRestoreError(
            "Backup working directory cannot be a symbolic link."
        )

    client = object_storage._client()
    entries_dir = work_dir / "entries"
    objects_dir = work_dir / "objects"

    _reject_symlink_components(entries_dir)
    _reject_symlink_components(objects_dir)

    if not entries_dir.is_dir() or not objects_dir.is_dir():
        raise BackupRestoreError(
            "Backup working directories are missing or invalid."
        )

    # Reconcile durable files with the last committed database checkpoint.
    # A worker can write files successfully and then lose its DB transaction.
    durable_names = []
    durable_bytes = 0

    for entry_file in sorted(entries_dir.glob("*.json")):
        if entry_file.is_symlink():
            raise BackupRestoreError(
                "Backup checkpoint contains a symbolic link."
            )

        with open(entry_file, "r", encoding="utf-8") as stream:
            saved_entry = json.load(stream)

        saved_name = saved_entry.get("object_name")

        if (
            not isinstance(saved_name, str)
            or not OBJECT_KEY_RE.fullmatch(saved_name)
        ):
            raise BackupRestoreError(
                "Backup checkpoint contains an invalid object key."
            )

        payload_file = objects_dir / saved_name
        _reject_symlink_components(payload_file)

        if not payload_file.is_file():
            raise BackupRestoreError(
                "A checkpointed ciphertext file is missing."
            )

        payload_size, payload_digest = _hash_file(payload_file)

        if (
            payload_size != int(saved_entry.get("size", -1))
            or payload_digest != saved_entry.get("ciphertext_sha256")
        ):
            raise BackupRestoreError(
                "A checkpointed ciphertext file failed integrity verification."
            )

        durable_names.append(saved_name)
        durable_bytes += payload_size

    if len(durable_names) > object_count:
        object_count = len(durable_names)
        total_bytes = durable_bytes
    elif len(durable_names) == object_count and durable_bytes != total_bytes:
        raise BackupRestoreError(
            "Backup database checkpoint byte total is inconsistent."
        )

    if durable_names:
        cursor = max(durable_names)

    iterator = client.list_objects(
        bucket,
        recursive=True,
        start_after=cursor or None,
        include_user_meta=True,
        include_version=False,
    )

    processed = 0
    has_entries = object_count > 0
    last_name = cursor
    exhausted = True

    for listed in iterator:
        exhausted = False
        name = listed.object_name

        if not name or not OBJECT_KEY_RE.fullmatch(name):
            raise BackupRestoreError(
                "Unexpected MinIO object key encountered; backup stopped."
            )

        version_id = getattr(listed, "version_id", None)
        listed_size = getattr(listed, "size", None)

        # The listing must provide an explicit, valid object size.
        if (
            isinstance(listed_size, bool)
            or not isinstance(listed_size, int)
            or listed_size < 0
        ):
            raise BackupRestoreError(
                "MinIO listing returned an invalid object size: %s" % name
            )

        stat = client.stat_object(
            bucket,
            name,
            version_id=version_id,
        )

        size = getattr(stat, "size", None)

        # The initial stat result must agree with the listing.
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
            or size != listed_size
        ):
            raise BackupRestoreError(
                "MinIO object size differs from its listing: %s" % name
            )

        metadata = _metadata_from_stat(stat)
        content_type = (
            getattr(stat, "content_type", None)
            or "application/octet-stream"
        )

        target = objects_dir / name

        digest = _download_to_file(
            client,
            bucket,
            name,
            target,
            size,
            version_id=version_id,
        )

        after_stat = client.stat_object(
            bucket,
            name,
            version_id=version_id,
        )

        # Verify that the object remained unchanged during the download.
        if not _object_stat_unchanged(
            stat,
            after_stat,
            expected_version_id=version_id,
            expected_size=listed_size,
        ):
            raise BackupRestoreError(
                "MinIO object changed during backup: %s" % name
            )

        entry = {
            "object_name": name,
            "size": size,
            "content_type": content_type,
            "metadata": metadata,
            "etag": getattr(stat, "etag", None),
            "last_modified": (
                stat.last_modified.isoformat()
                if getattr(stat, "last_modified", None)
                else None
            ),
            "version_id": version_id,
            "ciphertext_sha256": digest,
            "backup_file": "objects/" + name,
        }

        entry_path = entries_dir / (name + ".json")
        temporary_entry = entries_dir / (name + ".json.part")

        with open(temporary_entry, "w", encoding="utf-8") as stream:
            json.dump(
                entry,
                stream,
                sort_keys=True,
                separators=(",", ":"),
            )
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary_entry, entry_path)

        processed += 1
        object_count += 1
        total_bytes += size
        last_name = name

        if processed >= batch_size:
            break

    if processed == 0:
        exhausted = True

    if exhausted or processed < batch_size:
        with open(
            work_dir / "manifest.header.json",
            "r",
            encoding="utf-8",
        ) as stream:
            header = json.load(stream)

        entries = []
        calculated_bytes = 0

        for entry_file in sorted(entries_dir.glob("*.json")):
            with open(entry_file, "r", encoding="utf-8") as stream:
                entry = json.load(stream)

            entries.append(entry)
            calculated_bytes += int(entry["size"])

        if (
            len(entries) != object_count
            or calculated_bytes != total_bytes
        ):
            raise BackupRestoreError(
                "Backup checkpoint does not match the durable object inventory."
            )

        manifest = dict(header)
        manifest.update({
            "objects": entries,
            "object_count": len(entries),
            "total_bytes": calculated_bytes,
            "backup_completed_utc": utc_now(),
        })

        manifest_temp = work_dir / "manifest.json.part"

        with open(manifest_temp, "w", encoding="utf-8") as stream:
            json.dump(
                manifest,
                stream,
                sort_keys=True,
                separators=(",", ":"),
            )
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(manifest_temp, work_dir / "manifest.json")

        shutil.rmtree(entries_dir)

        with open(work_dir / "COMPLETE", "x", encoding="ascii") as stream:
            stream.write(utc_now() + "\n")
            stream.flush()
            os.fsync(stream.fileno())

        final = Path(final_path)

        if final.exists():
            raise BackupRestoreError(
                "Final backup directory already exists."
            )

        os.replace(str(work_dir), str(final))

        return {
            "cursor": last_name or cursor,
            "object_count": object_count,
            "total_bytes": total_bytes,
            "processed": processed,
            "done": True,
            "final_path": str(final),
        }

    return {
        "cursor": last_name,
        "object_count": object_count,
        "total_bytes": total_bytes,
        "processed": processed,
        "done": False,
        "final_path": False,
    }


def load_and_validate_manifest(location_path, backup_path, verify_files=True):
    backup_dir = _safe_backup_directory(location_path, backup_path)
    complete_path = backup_dir / "COMPLETE"
    manifest_path = backup_dir / "manifest.json"
    objects_dir = backup_dir / "objects"

    _reject_symlink_components(complete_path)
    _reject_symlink_components(manifest_path)
    _reject_symlink_components(objects_dir)

    if not complete_path.is_file():
        raise BackupRestoreError("Backup is incomplete: COMPLETE marker is missing.")

    try:
        with open(manifest_path, "r", encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, UnicodeError, ValueError) as exc:
        raise BackupRestoreError("Backup manifest cannot be read or parsed.") from exc

    if not isinstance(manifest, dict):
        raise BackupRestoreError("Backup manifest root must be a JSON object.")

    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise BackupRestoreError("Unsupported backup manifest schema version.")

    if manifest.get("backup_type") != "encrypted-object-payload-and-metadata":
        raise BackupRestoreError("Backup type is not supported.")

    objects = manifest.get("objects")
    if not isinstance(objects, list):
        raise BackupRestoreError("Backup manifest object inventory is invalid.")

    object_count = manifest.get("object_count")
    if (
        isinstance(object_count, bool)
        or not isinstance(object_count, int)
        or object_count < 0
    ):
        raise BackupRestoreError("Manifest object count is invalid.")

    if len(objects) != object_count:
        raise BackupRestoreError("Manifest object count does not match its inventory.")

    seen = set()

    for entry in objects:
        if not isinstance(entry, dict):
            raise BackupRestoreError("Manifest contains an invalid object entry.")

        name = entry.get("object_name")
        if not isinstance(name, str) or not OBJECT_KEY_RE.fullmatch(name):
            raise BackupRestoreError("Manifest contains an invalid object key.")

        if name in seen:
            raise BackupRestoreError("Manifest contains duplicate object keys.")
        seen.add(name)

        relative = entry.get("backup_file")
        if relative != "objects/" + name:
            raise BackupRestoreError("Manifest contains an unsafe backup file path.")

        size = entry.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise BackupRestoreError("Manifest contains an invalid object size.")

        digest = entry.get("ciphertext_sha256")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise BackupRestoreError("Manifest contains an invalid ciphertext checksum.")

        metadata = entry.get("metadata")
        if not isinstance(metadata, dict):
            raise BackupRestoreError("Manifest object metadata is invalid.")

        if not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in metadata.items()
        ):
            raise BackupRestoreError("Manifest object metadata values are invalid.")

        content_type = entry.get("content_type")
        if not isinstance(content_type, str) or not content_type:
            raise BackupRestoreError("Manifest object content type is invalid.")

        file_path = backup_dir / "objects" / name
        _reject_symlink_components(file_path)

        if file_path.is_symlink() or not file_path.is_file():
            raise BackupRestoreError("A manifest object file is missing or unsafe.")

        if verify_files:
            actual_size, actual_digest = _hash_file(file_path)

            if actual_size != size:
                raise BackupRestoreError(
                    "Backup object size verification failed: %s" % name
                )

            if actual_digest != digest:
                raise BackupRestoreError(
                    "Backup object checksum verification failed: %s" % name
                )

    return backup_dir, manifest



def preflight_restore_batch(location_path, backup_path, target_bucket, start_index, batch_size):
    """Verify local ciphertext and Vault Transit compatibility in bounded batches."""
    backup_dir, manifest = load_and_validate_manifest(
        location_path, backup_path, verify_files=False
    )
    client = object_storage._client()
    if not client.bucket_exists(target_bucket):
        raise BackupRestoreError("The configured target MinIO bucket does not exist.")
    entries = manifest["objects"]
    end = min(len(entries), start_index + batch_size)
    checked = 0
    for entry in entries[start_index:end]:
        name = entry["object_name"]
        source = backup_dir / "objects" / name
        size, digest = _hash_file(source)
        if size != int(entry["size"]) or digest != entry["ciphertext_sha256"]:
            raise BackupRestoreError("Backup object integrity verification failed: %s" % name)
        metadata = entry["metadata"]
        if metadata.get("storage-format") != "odoo-vault-aesgcm-stream-v1":
            raise BackupRestoreError("Unsupported encrypted storage format in object %s." % name)
        wrapped_key = metadata.get("wrapped-key")
        if not isinstance(wrapped_key, str) or not wrapped_key:
            raise BackupRestoreError("Vault-wrapped key is missing for object %s." % name)

        plaintext_size_value = metadata.get("plaintext-size")
        plaintext_sha256 = metadata.get("plaintext-sha256")

        if (
            not isinstance(plaintext_size_value, str)
            or not plaintext_size_value.isdigit()
        ):
            raise BackupRestoreError(
                "Plaintext size metadata is invalid for object %s." % name
            )

        if (
            not isinstance(plaintext_sha256, str)
            or len(plaintext_sha256) != 64
            or any(char not in "0123456789abcdef" for char in plaintext_sha256)
        ):
            raise BackupRestoreError(
                "Plaintext checksum metadata is invalid for object %s." % name
            )

        try:
            key = key_provider.unwrap_data_key(wrapped_key)
            expected_plaintext_size = int(plaintext_size_value)
            expected_plaintext_sha256 = plaintext_sha256
            with open(source, "rb") as encrypted_stream:
                for _chunk in decrypt_stream(
                    encrypted_stream, key, name,
                    expected_plaintext_size, expected_plaintext_sha256,
                ):
                    pass
            del key
        except Exception as exc:
            raise BackupRestoreError(
                "Vault Transit cannot unwrap an object key in this backup."
            ) from exc
        checked += 1
    return {"next_index": end, "checked": checked, "done": end >= len(entries),
            "total": len(entries)}



def _is_missing_object_error(exc):
    return isinstance(exc, S3Error) and exc.code in ("NoSuchKey", "NoSuchObject", "NotFound")


def restore_batch(location_path, backup_path, bucket, start_index, batch_size):
    """Restore missing objects; skip identical objects; never intentionally overwrite conflicts."""
    backup_dir, manifest = load_and_validate_manifest(location_path, backup_path, verify_files=False)
    entries = manifest["objects"]
    client = object_storage._client()
    restored = skipped = conflicts = processed = 0
    end = min(len(entries), start_index + batch_size)

    for entry in entries[start_index:end]:
        name = entry["object_name"]
        source = backup_dir / "objects" / name
        size = int(entry["size"])
        digest = entry["ciphertext_sha256"]
        local_size, local_digest = _hash_file(source)
        if local_size != size or local_digest != digest:
            raise BackupRestoreError("Backup object failed integrity verification: %s" % name)
        metadata = entry["metadata"]
        content_type = entry.get("content_type") or "application/octet-stream"

        try:
            existing = client.stat_object(bucket, name)
        except S3Error as exc:
            if not _is_missing_object_error(exc):
                raise
            existing = None

        if existing is not None:
            existing_metadata = _metadata_from_stat(existing)
            existing_size, existing_digest = _hash_remote_object(client, bucket, name)
            same = (
                existing_size == size
                and existing_digest == digest
                and _metadata_matches(existing_metadata, metadata)
                and (getattr(existing, "content_type", None) or "application/octet-stream") == content_type
            )
            if same:
                skipped += 1
            else:
                conflicts += 1
            processed += 1
            continue

        # The operator must quiesce application writes for the restore window.
        # MinIO SDK 7.2.20 does not expose a conditional create-only PUT.
        with open(source, "rb") as stream:
            client.put_object(
                bucket,
                name,
                stream,
                length=size,
                content_type=content_type,
                metadata=metadata,
                part_size=10 * 1024 * 1024,
                num_parallel_uploads=1,
            )
        restored_stat = client.stat_object(bucket, name)
        actual_size, actual_digest = _hash_remote_object(client, bucket, name)
        if (
            actual_size != size
            or actual_digest != digest
            or not _metadata_matches(_metadata_from_stat(restored_stat), metadata)
        ):
            raise BackupRestoreError("Restored object verification failed: %s" % name)
        restored += 1
        processed += 1

    return {
        "next_index": end,
        "processed": processed,
        "restored": restored,
        "skipped": skipped,
        "conflicts": conflicts,
        "done": end >= len(entries),
        "total": len(entries),
    }
