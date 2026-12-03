import hashlib
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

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
