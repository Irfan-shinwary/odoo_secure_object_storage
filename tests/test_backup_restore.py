import hashlib
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from minio.error import S3Error

from odoo.exceptions import UserError
from odoo.tests.common import TransactionCase

from ..services import backup_restore


class TestBackupRestorePrimitives(TransactionCase):

    def setUp(self):
        super().setUp()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.location = self.root / "approved"
        self.location.mkdir()
        self.env_backup_roots = os.environ.get("ODOO_SECURE_STORAGE_BACKUP_ROOTS")
        os.environ["ODOO_SECURE_STORAGE_BACKUP_ROOTS"] = str(self.root)

    def tearDown(self):
        if self.env_backup_roots is None:
            os.environ.pop("ODOO_SECURE_STORAGE_BACKUP_ROOTS", None)
        else:
            os.environ["ODOO_SECURE_STORAGE_BACKUP_ROOTS"] = self.env_backup_roots
        self.temp_dir.cleanup()
        super().tearDown()

    def test_approved_location_is_accepted(self):
        result = backup_restore.validate_backup_location(str(self.location))
        self.assertEqual(result, self.location.resolve())

    def test_location_outside_approved_root_is_rejected(self):
        outside = self.root.parent / (self.root.name + "-outside")
        outside.mkdir(exist_ok=True)
        try:
            with self.assertRaises(backup_restore.BackupRestoreError):
                backup_restore.validate_backup_location(str(outside))
        finally:
            outside.rmdir()

    def test_relative_location_is_rejected(self):
        with self.assertRaises(backup_restore.BackupRestoreError):
            backup_restore.validate_backup_location("relative-backup-dir")

    def test_metadata_normalization(self):
        stat = type("Stat", (), {
            "metadata": {
                "X-Amz-Meta-Wrapped-Key": "vault:v1:abc",
                "x-amz-meta-storage-format": "odoo-vault-aesgcm-stream-v1",
            }
        })()
        result = backup_restore._metadata_from_stat(stat)
        self.assertEqual(result["wrapped-key"], "vault:v1:abc")
        self.assertEqual(
            result["storage-format"], "odoo-vault-aesgcm-stream-v1"
        )

    def test_metadata_comparison_requires_all_expected_values(self):
        self.assertTrue(backup_restore._metadata_matches(
            {"wrapped-key": "key", "storage-format": "v1"},
            {"wrapped-key": "key"},
        ))
        self.assertFalse(backup_restore._metadata_matches(
            {"wrapped-key": "other"}, {"wrapped-key": "key"}
        ))

    def test_manifest_integrity_and_complete_marker(self):
        backup_dir = self.location / "backup-test"
        (backup_dir / "objects").mkdir(parents=True)
        payload = b"encrypted-payload"
        name = "a" * 32
        digest = hashlib.sha256(payload).hexdigest()
        (backup_dir / "objects" / name).write_bytes(payload)
        manifest = {
            "schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
            "backup_id": "backup-test",
            "backup_type": "encrypted-object-payload-and-metadata",
            "object_count": 1,
            "objects": [{
                "object_name": name,
                "size": len(payload),
                "content_type": "application/octet-stream",
                "metadata": {"storage-format": "odoo-vault-aesgcm-stream-v1"},
                "ciphertext_sha256": digest,
                "backup_file": "objects/" + name,
            }],
        }
        (backup_dir / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
        with self.assertRaises(backup_restore.BackupRestoreError):
            backup_restore.load_and_validate_manifest(
                str(self.location), str(backup_dir)
            )
        (backup_dir / "COMPLETE").write_text("complete\n", encoding="ascii")
        _, loaded = backup_restore.load_and_validate_manifest(
            str(self.location), str(backup_dir)
        )
        self.assertEqual(loaded["object_count"], 1)

    def test_manifest_rejects_corrupted_ciphertext(self):
        backup_dir = self.location / "backup-corrupt"
        (backup_dir / "objects").mkdir(parents=True)
        payload = b"encrypted-payload"
        name = "b" * 32
        (backup_dir / "objects" / name).write_bytes(payload + b"tamper")
        manifest = {
            "schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
            "backup_type": "encrypted-object-payload-and-metadata",
            "object_count": 1,
            "objects": [{
                "object_name": name,
                "size": len(payload),
                "content_type": "application/octet-stream",
                "metadata": {},
                "ciphertext_sha256": hashlib.sha256(payload).hexdigest(),
                "backup_file": "objects/" + name,
            }],
        }
        (backup_dir / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
        (backup_dir / "COMPLETE").write_text("complete\n", encoding="ascii")
        with self.assertRaises(backup_restore.BackupRestoreError):
            backup_restore.load_and_validate_manifest(
                str(self.location), str(backup_dir)
            )

    def test_manifest_rejects_malformed_json_structures(self):
        backup_dir = self.location / "backup-malformed"
        (backup_dir / "objects").mkdir(parents=True)
        (backup_dir / "COMPLETE").write_text("complete\\n", encoding="ascii")

        manifest_path = backup_dir / "manifest.json"

        malformed_manifests = [
            [],
            {"schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
             "backup_type": "encrypted-object-payload-and-metadata",
             "object_count": "1", "objects": []},
            {"schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
             "backup_type": "encrypted-object-payload-and-metadata",
             "object_count": 1, "objects": ["not-an-object"]},
        ]

        for manifest in malformed_manifests:
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.subTest(manifest=manifest):
                with self.assertRaises(backup_restore.BackupRestoreError):
                    backup_restore.load_and_validate_manifest(
                        str(self.location), str(backup_dir), verify_files=False
                    )

    def test_manifest_rejects_invalid_size_and_checksum(self):
        backup_dir = self.location / "backup-invalid-fields"
        objects_dir = backup_dir / "objects"
        objects_dir.mkdir(parents=True)
        (backup_dir / "COMPLETE").write_text("complete\\n", encoding="ascii")

        name = "c" * 32
        payload = b"encrypted-payload"
        (objects_dir / name).write_bytes(payload)

        base_entry = {
            "object_name": name,
            "size": len(payload),
            "content_type": "application/octet-stream",
            "metadata": {"storage-format": "odoo-vault-aesgcm-stream-v1"},
            "ciphertext_sha256": hashlib.sha256(payload).hexdigest(),
            "backup_file": "objects/" + name,
        }

        invalid_entries = []

        invalid_size = dict(base_entry)
        invalid_size["size"] = "17"
        invalid_entries.append(invalid_size)

        invalid_digest = dict(base_entry)
        invalid_digest["ciphertext_sha256"] = "not-a-sha256"
        invalid_entries.append(invalid_digest)

        manifest_path = backup_dir / "manifest.json"

        for entry in invalid_entries:
            manifest_path.write_text(json.dumps({
                "schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
                "backup_type": "encrypted-object-payload-and-metadata",
                "object_count": 1,
                "objects": [entry],
            }), encoding="utf-8")

            with self.subTest(entry=entry):
                with self.assertRaises(backup_restore.BackupRestoreError):
                    backup_restore.load_and_validate_manifest(
                        str(self.location), str(backup_dir), verify_files=False
                    )

    def test_restore_retry_skips_object_uploaded_before_checkpoint_rollback(self):
        backup_dir = self.location / "backup-retry"
        objects_dir = backup_dir / "objects"
        objects_dir.mkdir(parents=True)

        name = "d" * 32
        payload = b"encrypted-object-payload"
        digest = hashlib.sha256(payload).hexdigest()
        metadata = {
            "storage-format": "odoo-vault-aesgcm-stream-v1",
            "wrapped-key": "vault:v1:wrapped-key",
        }

        (objects_dir / name).write_bytes(payload)
        (backup_dir / "COMPLETE").write_text("complete\\n", encoding="ascii")

        manifest = {
            "schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
            "backup_type": "encrypted-object-payload-and-metadata",
            "object_count": 1,
            "objects": [{
                "object_name": name,
                "size": len(payload),
                "content_type": "application/octet-stream",
                "metadata": metadata,
                "ciphertext_sha256": digest,
                "backup_file": "objects/" + name,
            }],
        }

        (backup_dir / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )

        class FakeMinioClient:
            def __init__(self):
                self.payload = None
                self.metadata = None
                self.content_type = None
                self.put_calls = 0

            def stat_object(self, bucket, object_name):
                if self.payload is None:
                    raise S3Error(
                        response=None,
                        code="NoSuchKey",
                        message="object does not exist",
                        resource="/%s/%s" % (bucket, object_name),
                        request_id="test-request",
                        host_id="test-host",
                        bucket_name=bucket,
                        object_name=object_name,
                    )
                return SimpleNamespace(
                    size=len(self.payload),
                    metadata={
                        "x-amz-meta-" + key: value
                        for key, value in (self.metadata or {}).items()
                    },
                    content_type=self.content_type,
                )

            def put_object(
                self, bucket, object_name, stream, length,
                content_type, metadata, **kwargs
            ):
                self.payload = stream.read()
                self.metadata = metadata
                self.content_type = content_type
                self.put_calls += 1

        client = FakeMinioClient()

        def remote_hash(fake_client, bucket, object_name):
            return len(fake_client.payload), hashlib.sha256(
                fake_client.payload
            ).hexdigest()

        with patch.object(backup_restore.object_storage, "_client", return_value=client):
            with patch.object(
                backup_restore,
                "_hash_remote_object",
                side_effect=lambda bucket_client, bucket, object_name: remote_hash(
                    bucket_client, bucket, object_name
                ),
            ):
                first = backup_restore.restore_batch(
                    str(self.location), str(backup_dir), "target-bucket", 0, 1
                )

                # Simulate the Odoo transaction rolling back its checkpoint.
                # The MinIO upload remains durable.
                second = backup_restore.restore_batch(
                    str(self.location), str(backup_dir), "target-bucket", 0, 1
                )

        self.assertEqual(first["restored"], 1)
        self.assertEqual(first["skipped"], 0)
        self.assertEqual(second["restored"], 0)
        self.assertEqual(second["skipped"], 1)
        self.assertEqual(second["next_index"], 1)
        self.assertEqual(client.put_calls, 1)


    def test_backup_batch_rejects_invalid_listing_size_before_stat(self):
        work_dir = self.location / "backup-invalid-listing.partial"
        (work_dir / "entries").mkdir(parents=True)
        (work_dir / "objects").mkdir()

        name = "a" * 32
        listed = SimpleNamespace(
            object_name=name,
            size=True,
            version_id=None,
        )

        stat_calls = []

        def stat_object(*args, **kwargs):
            stat_calls.append((args, kwargs))
            return SimpleNamespace(size=100)

        client = SimpleNamespace(
            list_objects=lambda *args, **kwargs: iter([listed]),
            stat_object=stat_object,
        )

        with patch.object(
            backup_restore.object_storage,
            "_client",
            return_value=client,
        ):
            with patch.object(
                backup_restore,
                "_download_to_file",
            ) as download_mock:
                with self.assertRaises(backup_restore.BackupRestoreError):
                    backup_restore.backup_batch(
                        str(self.location),
                        str(work_dir),
                        str(self.location / "backup-invalid-listing"),
                        "source-bucket",
                        None,
                        1,
                        0,
                        0,
                    )

        self.assertEqual(stat_calls, [])
        download_mock.assert_not_called()

    def test_backup_batch_rejects_listing_stat_size_mismatch(self):
        work_dir = self.location / "backup-size-mismatch.partial"
        (work_dir / "entries").mkdir(parents=True)
        (work_dir / "objects").mkdir()

        name = "b" * 32
        listed = SimpleNamespace(
            object_name=name,
            size=100,
            version_id=None,
        )

        stat_calls = []

        def stat_object(*args, **kwargs):
            stat_calls.append((args, kwargs))
            return SimpleNamespace(
                size=101,
                metadata={},
                content_type="application/octet-stream",
                etag="test-etag",
                version_id=None,
                last_modified=None,
            )

        client = SimpleNamespace(
            list_objects=lambda *args, **kwargs: iter([listed]),
            stat_object=stat_object,
        )

        with patch.object(
            backup_restore.object_storage,
            "_client",
            return_value=client,
        ):
            with patch.object(
                backup_restore,
                "_download_to_file",
            ) as download_mock:
                with self.assertRaises(backup_restore.BackupRestoreError):
                    backup_restore.backup_batch(
                        str(self.location),
                        str(work_dir),
                        str(self.location / "backup-size-mismatch"),
                        "source-bucket",
                        None,
                        1,
                        0,
                        0,
                    )

        self.assertEqual(len(stat_calls), 1)
        download_mock.assert_not_called()


    def test_windows_reparse_point_is_detected(self):
        fake_stat = SimpleNamespace(
            st_mode=0,
            st_file_attributes=0x400,
        )
        with patch.object(backup_restore.os, "lstat", return_value=fake_stat):
            self.assertTrue(
                backup_restore._is_symlink_or_reparse_point("C:/backup/junction")
            )

    def test_regular_directory_is_not_a_reparse_point(self):
        fake_stat = SimpleNamespace(
            st_mode=0,
            st_file_attributes=0,
        )
        with patch.object(backup_restore.os, "lstat", return_value=fake_stat):
            self.assertFalse(
                backup_restore._is_symlink_or_reparse_point("C:/backup/normal")
            )

    def test_checkpoint_rejects_windows_reparse_point_entry(self):
        work_dir = self.location / "backup-reparse.partial"
        entries_dir = work_dir / "entries"
        objects_dir = work_dir / "objects"
        entries_dir.mkdir(parents=True)
        objects_dir.mkdir()

        entry_file = entries_dir / ("a" * 32 + ".json")
        entry_file.write_text(
            '{"object_name":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}',
            encoding="utf-8",
        )

        fake_stat = SimpleNamespace(
            st_mode=0,
            st_file_attributes=0x400,
        )
        real_lstat = os.lstat

        def lstat_with_reparse_point(path):
            if Path(path).name == entry_file.name:
                return fake_stat
            return real_lstat(path)

        client = SimpleNamespace()

        with patch.object(
            backup_restore.os,
            "lstat",
            side_effect=lstat_with_reparse_point,
        ):
            with patch.object(
                backup_restore.object_storage,
                "_client",
                return_value=client,
            ):
                with self.assertRaisesRegex(
                    backup_restore.BackupRestoreError,
                    "symbolic links or reparse points",
                ):
                    backup_restore.backup_batch(
                        str(self.location),
                        str(work_dir),
                        str(self.location / "backup-reparse"),
                        "source-bucket",
                        None,
                        1,
                        0,
                        0,
                    )

    def test_object_stat_snapshot_rejects_missing_size(self):
        before = SimpleNamespace(
            size=None,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )
        after = SimpleNamespace(
            size=None,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )

        self.assertFalse(
            backup_restore._object_stat_unchanged(before, after)
        )

    def test_object_stat_snapshot_rejects_invalid_size(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )

        for invalid_size in (-1, True, "100", None):
            after = SimpleNamespace(
                size=invalid_size,
                etag="same-etag",
                metadata={},
                content_type="application/octet-stream",
                version_id=None,
                last_modified=None,
            )
            with self.subTest(size=invalid_size):
                self.assertFalse(
                    backup_restore._object_stat_unchanged(before, after)
                )

    def test_object_stat_snapshot_rejects_missing_or_empty_etag(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )

        for invalid_etag in (None, ""):
            after = SimpleNamespace(
                size=100,
                etag=invalid_etag,
                metadata={},
                content_type="application/octet-stream",
                version_id=None,
                last_modified=None,
            )
            with self.subTest(etag=invalid_etag):
                self.assertFalse(
                    backup_restore._object_stat_unchanged(before, after)
                )

    def test_object_stat_snapshot_rejects_listing_size_mismatch(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )
        after = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )

        self.assertFalse(
            backup_restore._object_stat_unchanged(
                before,
                after,
                expected_size=101,
            )
        )


    def test_object_stat_snapshot_detects_metadata_change(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={"X-Amz-Meta-Wrapped-Key": "key-v1"},
            content_type="application/octet-stream",
            version_id="version-1",
            last_modified=None,
        )
        after = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={"X-Amz-Meta-Wrapped-Key": "key-v2"},
            content_type="application/octet-stream",
            version_id="version-1",
            last_modified=None,
        )
        self.assertFalse(
            backup_restore._object_stat_unchanged(before, after, "version-1")
        )

    def test_object_stat_snapshot_detects_content_type_change(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )
        after = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/pdf",
            version_id=None,
            last_modified=None,
        )
        self.assertFalse(backup_restore._object_stat_unchanged(before, after))

    def test_object_stat_snapshot_accepts_unchanged_object(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={"X-Amz-Meta-Wrapped-Key": "key-v1"},
            content_type="application/octet-stream",
            version_id="version-1",
            last_modified=None,
        )
        after = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={"X-Amz-Meta-Wrapped-Key": "key-v1"},
            content_type="application/octet-stream",
            version_id="version-1",
            last_modified=None,
        )
        self.assertTrue(
            backup_restore._object_stat_unchanged(before, after, "version-1")
        )

    def test_object_stat_snapshot_rejects_missing_or_changed_version_id(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id="version-1",
            last_modified=None,
        )

        missing_version = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )

        changed_version = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id="version-2",
            last_modified=None,
        )

        self.assertFalse(
            backup_restore._object_stat_unchanged(
                before, missing_version, "version-1"
            )
        )
        self.assertFalse(
            backup_restore._object_stat_unchanged(
                before, changed_version, "version-1"
            )
        )

    def test_object_stat_snapshot_rejects_new_version_and_missing_last_modified(self):
        before = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified="2026-12-05T08:00:00Z",
        )

        new_version = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id="version-1",
            last_modified="2026-12-05T08:00:00Z",
        )

        missing_timestamp = SimpleNamespace(
            size=100,
            etag="same-etag",
            metadata={},
            content_type="application/octet-stream",
            version_id=None,
            last_modified=None,
        )

        self.assertFalse(
            backup_restore._object_stat_unchanged(before, new_version)
        )
        self.assertFalse(
            backup_restore._object_stat_unchanged(before, missing_timestamp)
        )

    def test_restore_rejects_target_bucket_mismatch_before_preflight(self):
        backup_group = self.env.ref(
            "odoo_secure_object_storage.group_secure_storage_backup_manager"
        )
        backup_group.sudo().write({"users": [(4, self.env.uid)]})

        backup_dir = self.location / "backup-bucket-mismatch"
        (backup_dir / "objects").mkdir(parents=True)
        (backup_dir / "COMPLETE").write_text("complete\\n", encoding="ascii")
        (backup_dir / "manifest.json").write_text(json.dumps({
            "schema_version": backup_restore.MANIFEST_SCHEMA_VERSION,
            "backup_type": "encrypted-object-payload-and-metadata",
            "source_bucket": "odoo-secure-documents",
            "object_count": 0,
            "objects": [],
        }), encoding="utf-8")

        location = self.env["secure.storage.backup.location"].create({
            "name": "Bucket Mismatch Test Location",
            "path": str(self.location),
        })

        previous_bucket = os.environ.get("ODOO_SECURE_MINIO_BUCKET")
        os.environ["ODOO_SECURE_MINIO_BUCKET"] = "odoo-secure-restore-test"
        try:
            restore = self.env["secure.storage.restore"].create({
                "location_id": location.id,
                "backup_path": str(backup_dir),
                "maintenance_confirmed": True,
            })
            self.assertEqual(
                restore.target_bucket,
                "odoo-secure-restore-test",
            )
            with self.assertRaisesRegex(UserError, "Restore target bucket mismatch"):
                restore.action_queue_restore()
            self.assertEqual(restore.state, "draft")
            self.assertEqual(restore.preflight_index, 0)
        finally:
            if previous_bucket is None:
                os.environ.pop("ODOO_SECURE_MINIO_BUCKET", None)
            else:
                os.environ["ODOO_SECURE_MINIO_BUCKET"] = previous_bucket

    def test_draft_restore_prevents_backup_location_path_change(self):
        backup_group = self.env.ref(
            "odoo_secure_object_storage.group_secure_storage_backup_manager"
        )
        backup_group.sudo().write({
            "users": [(4, self.env.uid)],
        })

        new_location = self.root / "approved-new"
        new_location.mkdir()

        location = self.env["secure.storage.backup.location"].create({
            "name": "Test Backup Location",
            "path": str(self.location),
        })

        restore = self.env["secure.storage.restore"].create({
            "location_id": location.id,
            "backup_path": str(self.location / "minio-backup-test"),
            "maintenance_confirmed": False,
        })

        self.assertEqual(restore.state, "draft")

        with self.assertRaises(UserError):
            location.write({"path": str(new_location)})

        self.assertEqual(location.path, str(self.location))

    def test_backup_manager_cannot_modify_last_scheduled_date(self):
        backup_group = self.env.ref(
            "odoo_secure_object_storage.group_secure_storage_backup_manager"
        )
        internal_group = self.env.ref("base.group_user")

        manager = self.env["res.users"].sudo().with_context(
            no_reset_password=True
        ).create({
            "name": "Backup Configuration Test Manager",
            "login": "backup-config-guard-test",
            "groups_id": [
                (6, 0, [internal_group.id, backup_group.id]),
            ],
        })

        config = self.env["secure.storage.backup.config"].sudo().get_config()

        self.assertFalse(config.with_user(manager).env.su)

        with self.assertRaises(UserError):
            config.with_user(manager).write({
                "last_scheduled_date": "2026-12-05",
            })

        with self.assertRaises(UserError):
            self.env["secure.storage.backup.config"].with_user(
                manager
            ).create({
                "name": "Unauthorized Scheduler Date",
                "last_scheduled_date": "2026-12-05",
            })

    def test_superuser_can_modify_last_scheduled_date(self):
        config = self.env["secure.storage.backup.config"].sudo().get_config()

        config.write({
            "last_scheduled_date": "2026-12-05",
        })

        self.assertEqual(
            str(config.last_scheduled_date),
            "2026-12-05",
        )
