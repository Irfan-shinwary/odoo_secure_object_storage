from odoo import fields, models, _
from odoo.exceptions import UserError


class SecureStorageManualBackupWizard(models.TransientModel):
    _name = "secure.storage.manual.backup.wizard"
    _description = "Create Manual MinIO Backup"

    location_id = fields.Many2one(
        "secure.storage.backup.location",
        string="Backup Location",
        required=True,
        domain=[("active", "=", True)],
    )

    def action_create_backup(self):
        self.ensure_one()
        backup = self.env["secure.storage.backup"].action_create_manual(
            self.location_id.id
        )
        return {
            "type": "ir.actions.act_window",
            "name": _("MinIO Backup"),
            "res_model": "secure.storage.backup",
            "view_mode": "form",
            "res_id": backup.id,
            "target": "current",
        }
