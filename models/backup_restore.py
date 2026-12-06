import logging
import os
import shutil
import uuid
from pathlib import Path

from odoo import api, fields, models, _
from odoo.exceptions import UserError, ValidationError

from ..services import backup_restore


_logger = logging.getLogger(__name__)


class SecureStorageBackupLocation(models.Model):
    _name = "secure.storage.backup.location"
    _description = "Secure Storage Backup Location"
    _order = "name"

    name = fields.Char(required=True)
    path = fields.Char(required=True)
    active = fields.Boolean(default=True)

    _sql_constraints = [
        ("backup_location_path_unique", "unique(path)",
         "A backup location with this path already exists."),
    ]

    @api.constrains("path")
    def _check_path(self):
        for record in self:
            try:
                backup_restore.validate_backup_location(
                    record.path, require_write=True
                )
            except backup_restore.BackupRestoreError as exc:
                raise ValidationError(str(exc)) from exc

    def write(self, vals):
        if "path" in vals:
            for record in self:
                if self.env["secure.storage.backup"].search_count([
                    ("location_id", "=", record.id),
                    ("state", "in", ["queued", "running"]),
                ]) or self.env["secure.storage.restore"].search_count([
                    ("location_id", "=", record.id),
                    ("state", "in", ["draft", "preflight", "queued", "running"]),
                ]):
                    raise UserError(_("A location used by an active operation cannot be changed."))
        return super().write(vals)


class SecureStorageBackupConfig(models.Model):
    _name = "secure.storage.backup.config"
    _description = "Secure Storage Backup Configuration"

    name = fields.Char(default="MinIO Backup Configuration", required=True)
    code = fields.Selection([("main", "Main")], default="main", required=True)
    enabled = fields.Boolean(default=False)
    default_location_id = fields.Many2one(
        "secure.storage.backup.location", domain=[("active", "=", True)]
    )
    schedule = fields.Selection(
        [("daily", "Daily"), ("weekly", "Weekly")], default="daily", required=True
    )
    schedule_hour = fields.Integer(default=2, required=True)
    schedule_minute = fields.Integer(default=0, required=True)
    last_scheduled_date = fields.Date(readonly=True)
    retention_count = fields.Integer(default=14, required=True)
    batch_size = fields.Integer(default=25, required=True)

    _sql_constraints = [
        ("backup_config_code_unique", "unique(code)",
         "Only one backup configuration is allowed."),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.su and any(
            "last_scheduled_date" in vals for vals in vals_list
        ):
            raise UserError(_(
                "The last scheduled date is managed automatically "
                "by the backup scheduler."
            ))
        return super().create(vals_list)

    @api.model
    def get_config(self):
        record = self.sudo().search([("code", "=", "main")], limit=1)
        if not record:
            record = self.sudo().create({"name": "MinIO Backup Configuration"})
        return record

    @api.constrains("schedule_hour", "schedule_minute", "retention_count", "batch_size")
    def _check_values(self):
        for record in self:
            if not 0 <= record.schedule_hour <= 23:
                raise ValidationError(_("Schedule hour must be between 0 and 23."))
            if not 0 <= record.schedule_minute <= 59:
                raise ValidationError(_("Schedule minute must be between 0 and 59."))
            if not 1 <= record.retention_count <= 365:
                raise ValidationError(_("Retention count must be between 1 and 365."))
            if not 1 <= record.batch_size <= 500:
                raise ValidationError(_("Batch size must be between 1 and 500."))

    def write(self, vals):
        if "last_scheduled_date" in vals and not self.env.su:
            raise UserError(_(
                "The last scheduled date is managed automatically "
                "by the backup scheduler."
            ))
        return super().write(vals)

class SecureStorageBackup(models.Model):
    _name = "secure.storage.backup"
    _description = "MinIO Object Backup"
    _order = "id desc"

    name = fields.Char(required=True, readonly=True, default=lambda self: _("New Backup"))
    backup_uuid = fields.Char(required=True, readonly=True, copy=False, index=True, default=lambda self: uuid.uuid4().hex)
    location_id = fields.Many2one(
        "secure.storage.backup.location", required=True, ondelete="restrict"
    )
    state = fields.Selection(
        [("queued", "Queued"), ("running", "Running"),
         ("done", "Completed"), ("failed", "Failed"), ("expired", "Expired")],
        default="queued", required=True, index=True, readonly=True,
    )
    work_path = fields.Char(readonly=True)
    backup_path = fields.Char(readonly=True)
    cursor = fields.Char(readonly=True)
    object_count = fields.Integer(readonly=True)
    total_bytes = fields.Integer(readonly=True)
    started_at = fields.Datetime(readonly=True)
    completed_at = fields.Datetime(readonly=True)
    error_message = fields.Text(readonly=True)
    requested_by = fields.Many2one("res.users", readonly=True, default=lambda self: self.env.user)

    def action_start(self):
        if not self.env.user.has_group("odoo_secure_object_storage.group_secure_storage_backup_manager"):
            raise UserError(_("You are not authorized to restart MinIO backups."))
        for record in self:
            if record.state != "failed":
                raise UserError(_("Only failed backup jobs can be restarted. Create a new job for a new backup."))
            # Keep the job UUID and work path. The worker reconciles durable
            # checkpoint files against the database cursor before continuing.
            record.sudo().write({
                "state": "queued",
                "error_message": False,
                "completed_at": False,
            })
        return True

    @api.model
    def action_create_manual(self, location_id):
        if not self.env.user.has_group("odoo_secure_object_storage.group_secure_storage_backup_manager"):
            raise UserError(_("You are not authorized to create MinIO backups."))
        location = self.env["secure.storage.backup.location"].browse(location_id).exists()
        if not location or not location.active:
            raise UserError(_("Select an active approved backup location."))
        backup_restore.validate_backup_location(location.path, require_write=True)
        return self.sudo().create({
            "name": _("MinIO Backup %s") % fields.Datetime.now(),
            "backup_uuid": uuid.uuid4().hex,
            "location_id": location.id,
            "state": "queued",
            "requested_by": self.env.user.id,
        })

    @api.model
    def cron_prune_backups(self):
        config = self.env["secure.storage.backup.config"].sudo().get_config()
        locations = self.env["secure.storage.backup.location"].sudo().search([])
        for location in locations:
            completed = self.sudo().search([
                ("location_id", "=", location.id),
                ("state", "=", "done"),
                ("backup_path", "!=", False),
            ], order="completed_at desc, id desc")
            for job in completed[config.retention_count:]:
                try:
                    # Serialize the pin check and deletion against restore creation.
                    self.env.cr.execute(
                        "SELECT pg_try_advisory_xact_lock(%s)",
                        (7419202603,),
                    )
                    lock_row = self.env.cr.fetchone()
                    if not lock_row or not lock_row[0]:
                        return False

                    # A restore draft or active operation pins its source backup.
                    pinned = self.env["secure.storage.restore"].sudo().search_count([
                        ("backup_path", "=", job.backup_path),
                        ("state", "in", ["draft", "preflight", "queued", "running"]),
                    ])
                    if pinned:
                        continue
                    root = backup_restore.validate_backup_location(location.path)
                    candidate = Path(job.backup_path)
                    backup_restore._reject_symlink_components(candidate)
                    resolved = candidate.resolve(strict=True)
                    if resolved.parent != root or resolved.name != ("minio-backup-" + job.backup_uuid):
                        raise backup_restore.BackupRestoreError("Backup path is outside its managed location.")
                    if not (resolved / "COMPLETE").is_file() or not (resolved / "manifest.json").is_file():
                        raise backup_restore.BackupRestoreError("Refusing to prune an incomplete backup set.")
                    shutil.rmtree(str(resolved))
                    job.write({"state": "expired"})
                    _logger.info("Expired MinIO backup record %s after retention pruning.", job.id)
                except Exception:
                    _logger.exception("Could not prune expired MinIO backup record %s.", job.id)
        return True

    @api.model
    def _process_queued_batch(self):
        # Serialize backup jobs across Odoo workers.
        self.env.cr.execute("SELECT pg_try_advisory_xact_lock(%s)", (7419202603,))
        if not self.env.cr.fetchone()[0]:
            _logger.info("MinIO storage operation skipped: another backup/restore worker holds the lock.")
            return False

        job = self.sudo().search([("state", "in", ["queued", "running"])], order="id", limit=1)
        if not job:
            return False
        config = self.env["secure.storage.backup.config"].sudo().get_config()
        if job.state == "queued":
            work_path, final_path = backup_restore.begin_backup(
                job.location_id.path,
                job.backup_uuid,
                os.getenv("ODOO_SECURE_MINIO_BUCKET", "").strip(),
            )
            job.write({
                "state": "running",
                "work_path": work_path,
                "backup_path": final_path,
                "started_at": fields.Datetime.now(),
            })
        if job.backup_path and os.path.isdir(job.backup_path):
            try:
                _, recovered_manifest = backup_restore.load_and_validate_manifest(
                    job.location_id.path, job.backup_path
                )
                job.write({
                    "state": "done",
                    "object_count": recovered_manifest["object_count"],
                    "total_bytes": recovered_manifest["total_bytes"],
                    "completed_at": fields.Datetime.now(),
                })
                return {"done": True, "recovered": True}
            except backup_restore.BackupRestoreError:
                pass
        result = backup_restore.backup_batch(
            job.location_id.path,
            job.work_path,
            job.backup_path,
            os.getenv("ODOO_SECURE_MINIO_BUCKET", "").strip(),
            job.cursor,
            config.batch_size,
            job.object_count,
            job.total_bytes,
        )
        values = {
            "cursor": result["cursor"],
            "object_count": result["object_count"],
            "total_bytes": result["total_bytes"],
        }
        if result["done"]:
            values.update({
                "state": "done",
                "backup_path": result["final_path"],
                "completed_at": fields.Datetime.now(),
            })
        job.write(values)
        return result

    @api.model
    def cron_schedule_backup(self):
        config = self.env["secure.storage.backup.config"].sudo().get_config()
        self.env.cr.execute(
            "SELECT id FROM secure_storage_backup_config WHERE id = %s FOR UPDATE",
            (config.id,),
        )
        config.invalidate_recordset(["last_scheduled_date"])
        if not config.enabled or not config.default_location_id or not config.default_location_id.active:
            return False
        now = fields.Datetime.context_timestamp(
            config, fields.Datetime.now()
        )
        if now.hour != config.schedule_hour or now.minute < config.schedule_minute:
            return False
        today = fields.Date.context_today(config)
        if config.schedule == "weekly" and now.weekday() != 0:
            return False
        if config.last_scheduled_date == today:
            return False
        active = self.sudo().search_count([("state", "in", ["queued", "running"])])
        if active:
            return False
        self.sudo().create({
            "name": _("Scheduled MinIO Backup %s") % today,
            "backup_uuid": uuid.uuid4().hex,
            "location_id": config.default_location_id.id,
            "state": "queued",
        })
        config.write({"last_scheduled_date": today})
        return True

    @api.model
    def cron_process_backup(self):
        try:
            return self.sudo()._process_queued_batch()
        except Exception as exc:
            job = self.sudo().search([("state", "in", ["queued", "running"])], order="id", limit=1)
            if job:
                job.write({
                    "state": "failed",
                    "error_message": _("Backup failed. Review the Odoo server log for details."),
                    "completed_at": fields.Datetime.now(),
                })
            _logger.exception("MinIO object backup batch failed.")
            return False


class SecureStorageRestore(models.Model):
    _name = "secure.storage.restore"
    _description = "MinIO Object Restore"
    _order = "id desc"

    name = fields.Char(required=True, readonly=True, default=lambda self: _("New Restore"))
    location_id = fields.Many2one(
        "secure.storage.backup.location", required=True, ondelete="restrict"
    )
    backup_path = fields.Char(required=True)
    target_bucket = fields.Char(
        string="Configured Target Bucket",
        readonly=True,
        default=lambda self: os.getenv("ODOO_SECURE_MINIO_BUCKET", "").strip(),
        help="Captured when the restore operation is created. Must match the source bucket recorded in the backup manifest.",
    )
    state = fields.Selection(
        [("draft", "Draft"), ("preflight", "Preflight"), ("queued", "Queued"), ("running", "Running"),
         ("done", "Completed"), ("failed", "Failed"),
         ("conflict", "Conflicts Found")],
        default="draft", required=True, index=True, readonly=True,
    )
    next_index = fields.Integer(default=0, readonly=True)
    preflight_index = fields.Integer(default=0, readonly=True)
    total_objects = fields.Integer(readonly=True)
    restored_count = fields.Integer(readonly=True)
    skipped_count = fields.Integer(readonly=True)
    conflict_count = fields.Integer(readonly=True)
    started_at = fields.Datetime(readonly=True)
    completed_at = fields.Datetime(readonly=True)
    error_message = fields.Text(readonly=True)
    requested_by = fields.Many2one("res.users", readonly=True, default=lambda self: self.env.user)
    maintenance_confirmed = fields.Boolean(
        required=True,
        help="Confirm that application writes to the target bucket are quiesced for this restore window.",
    )

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.user.has_group("odoo_secure_object_storage.group_secure_storage_backup_manager"):
            raise UserError(_("You are not authorized to create restore operations."))
        for vals in vals_list:
            if vals.get("state", "draft") != "draft":
                raise UserError(_("Restore operations must be created in Draft state."))
            location = self.env["secure.storage.backup.location"].browse(vals.get("location_id")).exists()
            if not location or not location.active:
                raise UserError(_("Select an active approved backup location."))
            if not vals.get("backup_path"):
                raise UserError(_("Select a backup directory."))

        self.env.cr.execute(
            "SELECT pg_try_advisory_xact_lock(%s)",
            (7419202603,),
        )
        lock_row = self.env.cr.fetchone()
        if not lock_row or not lock_row[0]:
            raise UserError(_(
                "A backup, restore, or retention operation is running. "
                "Retry creating this restore after it completes."
            ))

        return super().create(vals_list)

    def action_queue_restore(self):
        if not self.env.user.has_group("odoo_secure_object_storage.group_secure_storage_backup_manager"):
            raise UserError(_("You are not authorized to queue restore operations."))
        for record in self:
            if record.state != "draft":
                raise UserError(_("Only a draft restore operation can be queued."))
            if not record.maintenance_confirmed:
                raise UserError(_("Confirm the maintenance window before restoring."))
            try:
                _, manifest = backup_restore.load_and_validate_manifest(
                    record.location_id.path, record.backup_path, verify_files=False
                )
            except backup_restore.BackupRestoreError as exc:
                raise UserError(str(exc)) from exc
            source_bucket = manifest.get("source_bucket")
            configured_bucket = os.getenv("ODOO_SECURE_MINIO_BUCKET", "").strip()
            target_bucket = (record.target_bucket or "").strip()
            if not isinstance(source_bucket, str) or not source_bucket.strip():
                raise UserError(_("The backup manifest does not identify its source bucket."))
            if not target_bucket or target_bucket != configured_bucket:
                raise UserError(_(
                    "The configured MinIO bucket changed after this restore draft was created. "
                    "Create a new restore operation after confirming the target bucket."
                ))
            if target_bucket != source_bucket:
                raise UserError(_(
                    "Restore target bucket mismatch. This backup was created from bucket "
                    "'%(source)s', but this Odoo instance is configured to use "
                    "'%(target)s'. Set ODOO_SECURE_MINIO_BUCKET to '%(source)s' "
                    "and create a new restore operation. No objects have been restored."
                ) % {"source": source_bucket, "target": target_bucket})
            record.sudo().write({
                "target_bucket": source_bucket,
                "total_objects": len(manifest["objects"]),
                "preflight_index": 0,
                "next_index": 0,
                "state": "preflight",
            })
        return True

    @api.model
    def _process_queued_batch(self):
        # Use the shared storage-operation lock to serialize backup,
        # restore, and retention workers.
        self.env.cr.execute("SELECT pg_try_advisory_xact_lock(%s)", (7419202603,))
        if not self.env.cr.fetchone()[0]:
            _logger.info("MinIO storage operation skipped: another backup/restore worker holds the lock.")
            return False
        job = self.sudo().search([("state", "in", ["preflight", "queued", "running"])], order="id", limit=1)
        if not job:
            return False
        config = self.env["secure.storage.backup.config"].sudo().get_config()
        if job.state == "preflight":
            checked = backup_restore.preflight_restore_batch(
                job.location_id.path,
                job.backup_path,
                job.target_bucket,
                job.preflight_index,
                config.batch_size,
            )
            job.write({"preflight_index": checked["next_index"]})
            if checked["done"]:
                job.write({"state": "queued"})
            return checked
        if job.state == "queued":
            job.write({"state": "running", "started_at": fields.Datetime.now()})
        result = backup_restore.restore_batch(
            job.location_id.path,
            job.backup_path,
            job.target_bucket,
            job.next_index,
            config.batch_size,
        )
        values = {
            "next_index": result["next_index"],
            "restored_count": job.restored_count + result["restored"],
            "skipped_count": job.skipped_count + result["skipped"],
            "conflict_count": job.conflict_count + result["conflicts"],
        }
        if result["done"]:
            values.update({
                "state": "conflict" if values["conflict_count"] else "done",
                "completed_at": fields.Datetime.now(),
            })
        job.write(values)
        return result

    @api.model
    def cron_process_restore(self):
        try:
            return self.sudo()._process_queued_batch()
        except Exception:
            job = self.sudo().search([("state", "in", ["preflight", "queued", "running"])], order="id", limit=1)
            if job:
                job.write({
                    "state": "failed",
                    "error_message": _("Restore failed. Review the Odoo server log for details."),
                    "completed_at": fields.Datetime.now(),
                })
            _logger.exception("MinIO object restore batch failed.")
            return False
