from odoo import fields, models, _
from odoo.exceptions import UserError


class SecureStorageBackupCreateWizard(models.TransientModel):
    _name = "secure.storage.backup.create.wizard"
    _description = "Create MinIO Backup"

    location_id = fields.Many2one(
        "secure.storage.backup.location",
        string="Approved Backup Location",
        required=True,
        domain=[("active", "=", True)],
    )

    def action_create_backup(self):
        self.ensure_one()
        if not self.location_id.active:
            raise UserError(_("The selected backup location is inactive."))
        job = self.env["secure.storage.backup"].sudo().action_create_manual(
            self.location_id.id
        )
        return {
            "type": "ir.actions.act_window",
            "name": _("MinIO Backup"),
            "res_model": "secure.storage.backup",
            "view_mode": "form",
            "res_id": job.id,
            "target": "current",
        }
