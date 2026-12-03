"""HTTP-level tests for secure native Odoo attachment upload/download."""

import hashlib
import hmac
import io
import os
import time
from unittest.mock import patch

from odoo import http
from odoo.tests import HttpCase, tagged, new_test_user

from odoo.addons.odoo_secure_object_storage.services import (
    key_provider,
    object_storage,
    streaming_file,
)


class FakeMinioResponse:
    def __init__(self, payload, metadata):
        self._stream = io.BytesIO(payload)
        self.headers = {
            "x-amz-meta-" + str(key).lower(): str(value)
            for key, value in (metadata or {}).items()
        }
        self.closed = False
        self.released = False

    def read(self, size=-1):
        return self._stream.read(size)

    def close(self):
        self.closed = True
        self._stream.close()

    def release_conn(self):
        self.released = True


class FakeMinio:
    """Small in-memory MinIO double that consumes the supplied stream."""

    def __init__(self):
        self.objects = {}
        self.metadata = {}
        self.download_responses = []

    def bucket_exists(self, bucket):
        return True

    def put_object(
        self,
        bucket,
        object_name,
        data,
        length,
        part_size=None,
        content_type=None,
        metadata=None,
    ):
        payload = bytearray()
        remaining = length

        while remaining:
            chunk = data.read(min(10 * 1024 * 1024, remaining))

            if not chunk:
                raise AssertionError(
                    "Encrypted upload ended before its declared length."
                )

            payload.extend(chunk)
            remaining -= len(chunk)

        self.objects[object_name] = bytes(payload)
        self.metadata[object_name] = dict(metadata or {})

    def get_object(self, bucket, object_name):
        response = FakeMinioResponse(
            self.objects[object_name],
            self.metadata.get(object_name),
        )
        self.download_responses.append(response)
        return response

    def remove_object(self, bucket, object_name):
        self.objects.pop(object_name, None)
        self.metadata.pop(object_name, None)


@tagged("-at_install", "post_install")
class TestSecureAttachmentHTTP(HttpCase):
    """Exercise the real Odoo HTTP routes with secure storage enabled."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        cls.bucket = "test-secure-attachment-http"
        cls.fake_minio = FakeMinio()
        cls.wrapped_keys = {}

        cls._patchers = [
            patch.object(
                key_provider,
                "wrap_data_key",
                side_effect=lambda key: cls._wrap_key(key),
            ),
            patch.object(
                key_provider,
                "unwrap_data_key",
                side_effect=lambda wrapped: cls.wrapped_keys[wrapped],
            ),
            patch.object(
                object_storage,
                "_client",
                return_value=cls.fake_minio,
            ),
            patch.object(
                object_storage,
                "_bucket",
                return_value=cls.bucket,
            ),
            patch(
                "odoo.addons.odoo_secure_object_storage.models.ir_attachment._client",
                return_value=(cls.fake_minio, cls.bucket),
            ),
            patch(
                "odoo.addons.odoo_secure_object_storage.models.ir_attachment._storage_enabled",
                return_value=True,
            ),
            patch(
                "odoo.addons.odoo_secure_object_storage.controllers.binary._secure_storage_enabled",
                return_value=True,
            ),
            patch.dict(
                os.environ,
                {"ODOO_SECURE_MINIO_BUCKET": cls.bucket},
            ),
        ]

        for patcher in cls._patchers:
            patcher.start()
            cls.addClassCleanup(patcher.stop)

    @classmethod
    def _wrap_key(cls, key):
        import base64

        wrapped = "http-test-vault:" + base64.b64encode(key).decode("ascii")
        cls.wrapped_keys[wrapped] = bytes(key)
        return wrapped

    def setUp(self):
        super().setUp()
        self.authenticate("admin", "admin")

    def _csrf_token(self):
        """Generate a CSRF token for the authenticated HttpCase session."""
        max_ts = int(time.time() + http.CSRF_TOKEN_SALT)

        secret = self.env["ir.config_parameter"].sudo().get_param(
            "database.secret"
        )

        message = f"{self.session.sid}{max_ts}".encode("utf-8")

        digest = hmac.new(
            secret.encode("ascii"),
            message,
            hashlib.sha1,
        ).hexdigest()

        return f"{digest}o{max_ts}"

    def _authenticated_url_open(self, url, data=None, files=None):
        """Open an HTTP route using the exact authenticated test session.

        Remove stale session cookies and explicitly supply the active
        HttpCase session and test cursor key.
        """
        for cookie in list(self.opener.cookies):
            if cookie.name == "session_id":
                self.opener.cookies.clear(
                    cookie.domain,
                    cookie.path,
                    cookie.name,
                )

        headers = {
            "Cookie": (
                "session_id=%s; test_request_key=%s"
                % (self.session.sid, self.http_request_key)
            ),
        }

        response = self.url_open(
            url,
            data=data,
            files=files,
            headers=headers,
            allow_redirects=False,
        )

        self.assertEqual(
            response.history,
            [],
            "The HTTP test unexpectedly followed a redirect: %s -> %s"
            % (url, response.url),
        )

        self.assertEqual(
            response.url.split("?", 1)[0],
            self.base_url() + url.split("?", 1)[0],
            "The request did not reach the requested Odoo route. "
            "status=%s location=%s body=%s"
            % (
                response.status_code,
                response.headers.get("Location"),
                (
                    response.text[:1000]
                    if response.headers.get("Content-Type", "").startswith("text/")
                    else ""
                ),
            ),
        )

        return response

    def _upload_attachment_over_http(self, payload, filename):
        partner_id = self.env.user.partner_id.id

        response = self._authenticated_url_open(
            "/web/binary/upload_attachment",
            data={
                "csrf_token": self._csrf_token(),
                "model": "res.partner",
                "id": str(partner_id),
            },
            files={
                "ufile": (
                    filename,
                    payload,
                    "application/octet-stream",
                ),
            },
        )

        self.assertEqual(
            response.status_code,
            200,
            "HTTP upload did not return success. "
            "status=%s url=%s location=%s "
            "response_headers=%s body=%s"
            % (
                response.status_code,
                response.url,
                response.headers.get("Location"),
                dict(response.headers),
                response.text[:2000],
            ),
        )

        self.assertTrue(
            response.headers.get("Content-Type", "").startswith(
                ("application/json", "text/html")
            ),
            "Unexpected HTTP upload response: %s" % response.headers,
        )

        try:
            result = response.json()
        except ValueError:
            self.fail(
                "HTTP upload response was not JSON. "
                "status=%s content_type=%s body=%s"
                % (
                    response.status_code,
                    response.headers.get("Content-Type"),
                    response.text[:2000],
                )
            )

        self.assertEqual(len(result), 1, result)
        self.assertNotIn("error", result[0], result[0])

        return result[0]["id"]

    def test_native_http_upload_uses_secure_streaming_storage(self):
        payload = (b"secure-http-upload-" * 275252) + b"end"

        attachment_id = self._upload_attachment_over_http(
            payload,
            "http-streamed-upload.txt",
        )

        attachment = self.env["ir.attachment"].sudo().browse(attachment_id)

        self.assertTrue(attachment.exists())
        self.assertEqual(attachment.file_size, len(payload))
        self.assertTrue(
            attachment.store_fname.startswith("secure-minio://")
        )

        object_key = attachment.store_fname.rsplit("/", 1)[-1]

        self.assertIn(object_key, self.fake_minio.objects)
        self.assertNotIn(
            payload,
            self.fake_minio.objects[object_key],
            "Plaintext must not be stored in the MinIO object.",
        )

    def test_http_upload_preserves_attachment_target_access_checks(self):
        uploader = new_test_user(
            self.env,
            login="secure_http_uploader",
            groups="base.group_user",
        )

        protected_user = self.env.ref("base.user_admin")

        self.authenticate(uploader.login, "secure_http_uploader")

        response = self._authenticated_url_open(
            "/web/binary/upload_attachment",
            data={
                "csrf_token": self._csrf_token(),
                "model": "res.users",
                "id": str(protected_user.id),
            },
            files={
                "ufile": (
                    "unauthorized-upload.txt",
                    b"must not be attached",
                    "text/plain",
                ),
            },
        )

        self.assertEqual(response.status_code, 200, response.text)

        try:
            result = response.json()
        except ValueError:
            self.fail(
                "Denied HTTP upload response was not JSON. "
                "status=%s content_type=%s body=%s"
                % (
                    response.status_code,
                    response.headers.get("Content-Type"),
                    response.text[:2000],
                )
            )

        self.assertEqual(len(result), 1)
        self.assertIn("error", result[0])

        self.assertFalse(
            self.env["ir.attachment"].sudo().search([
                ("name", "=", "unauthorized-upload.txt"),
                ("res_model", "=", "res.users"),
                ("res_id", "=", protected_user.id),
            ]),
            "A denied upload must not leave an attachment record.",
        )

    def test_http_upload_rolls_back_when_cleanup_fails(self):
        """A cleanup failure must abort the request and remove uploaded data."""
        filename = "http-cleanup-failure.txt"
        payload = b"payload for HTTP cleanup failure rollback"

        attachment_model = type(self.env["ir.attachment"])

        original_post_add_create = attachment_model._post_add_create
        original_unlink = attachment_model.unlink

        objects_before = set(self.fake_minio.objects)
        metadata_before = set(self.fake_minio.metadata)

        def fail_post_add_create(records, **kwargs):
            if any(record.name == filename for record in records):
                raise RuntimeError("Simulated post-create callback failure.")

            return original_post_add_create(records, **kwargs)

        def fail_unlink(records):
            if any(record.name == filename for record in records):
                raise RuntimeError("Simulated attachment cleanup failure.")

            return original_unlink(records)

        with (
            patch.object(
                attachment_model,
                "_post_add_create",
                new=fail_post_add_create,
            ),
            patch.object(
                attachment_model,
                "unlink",
                new=fail_unlink,
            ),
        ):
            response = self._authenticated_url_open(
                "/web/binary/upload_attachment",
                data={
                    "csrf_token": self._csrf_token(),
                    "model": "res.partner",
                    "id": str(self.env.user.partner_id.id),
                },
                files={
                    "ufile": (
                        filename,
                        payload,
                        "application/octet-stream",
                    ),
                },
            )

        self.assertEqual(
            response.status_code,
            500,
            "A cleanup failure must propagate and abort the HTTP request. "
            "Response: %s" % response.text[:2000],
        )

        remaining = self.env["ir.attachment"].sudo().search([
            ("name", "=", filename),
        ])

        self.assertFalse(
            remaining,
            "The failed HTTP request must not leave an attachment record.",
        )

        self.assertEqual(
            set(self.fake_minio.objects),
            objects_before,
            "The uploaded encrypted object must be removed after rollback.",
        )

        self.assertEqual(
            set(self.fake_minio.metadata),
            metadata_before,
            "Metadata for the rolled-back object must also be removed.",
        )
    def test_partial_upload_cleanup_retries_after_rollback(self):
        """Rollback retries object deletion after immediate cleanup fails."""
        filename = "http-partial-upload-retry.txt"
        payload = b"payload for partial MinIO upload retry"

        original_remove = object_storage.remove_object
        remove_attempts = []

        def fail_after_partial_write(
            stream,
            plaintext_size,
            chunk_size,
            object_name=None,
            metadata=None,
        ):
            self.fake_minio.objects[object_name] = b"partial-ciphertext"
            self.fake_minio.metadata[object_name] = dict(metadata or {})
            raise ConnectionError("Simulated partial MinIO upload failure.")

        def fail_first_remove(object_name):
            remove_attempts.append(object_name)

            if len(remove_attempts) == 1:
                raise RuntimeError("Simulated first deletion failure.")

            return original_remove(object_name)

        with (
            patch.object(
                object_storage,
                "put_encrypted_stream",
                side_effect=fail_after_partial_write,
            ),
            patch.object(
                object_storage,
                "remove_object",
                side_effect=fail_first_remove,
            ),
        ):
            response = self._authenticated_url_open(
                "/web/binary/upload_attachment",
                data={
                    "csrf_token": self._csrf_token(),
                    "model": "res.partner",
                    "id": str(self.env.user.partner_id.id),
                },
                files={
                    "ufile": (
                        filename,
                        payload,
                        "application/octet-stream",
                    ),
                },
            )

        self.assertEqual(
            response.status_code,
            500,
            "Cleanup failure must abort the HTTP request. "
            "Response: %s" % response.text[:2000],
        )

        self.assertEqual(
            len(remove_attempts),
            2,
            "Expected immediate cleanup and one rollback retry.",
        )
        self.assertEqual(remove_attempts[0], remove_attempts[1])

        self.assertFalse(
            self.env["ir.attachment"].sudo().search([
                ("name", "=", filename),
            ]),
            "The failed request must not leave an attachment record.",
        )

        self.assertNotIn(
            remove_attempts[0],
            self.fake_minio.objects,
            "Rollback retry did not remove the partial object.",
        )
        self.assertNotIn(
            remove_attempts[0],
            self.fake_minio.metadata,
            "Rollback retry did not remove partial object metadata.",
        )

    def test_partial_upload_remains_orphaned_when_both_cleanups_fail(self):
        """A persistent MinIO deletion failure leaves an orphan for reconciliation."""
        filename = "http-partial-upload-orphan.txt"
        payload = b"payload for persistent MinIO cleanup failure"

        remove_attempts = []

        def fail_after_partial_write(
            stream,
            plaintext_size,
            chunk_size,
            object_name=None,
            metadata=None,
        ):
            self.fake_minio.objects[object_name] = b"partial-ciphertext"
            self.fake_minio.metadata[object_name] = dict(metadata or {})
            raise ConnectionError("Simulated partial MinIO upload failure.")

        def fail_remove(object_name):
            remove_attempts.append(object_name)
            raise RuntimeError("Simulated persistent MinIO deletion failure.")

        with (
            patch.object(
                object_storage,
                "put_encrypted_stream",
                side_effect=fail_after_partial_write,
            ),
            patch.object(
                object_storage,
                "remove_object",
                side_effect=fail_remove,
            ),
        ):
            response = self._authenticated_url_open(
                "/web/binary/upload_attachment",
                data={
                    "csrf_token": self._csrf_token(),
                    "model": "res.partner",
                    "id": str(self.env.user.partner_id.id),
                },
                files={
                    "ufile": (
                        filename,
                        payload,
                        "application/octet-stream",
                    ),
                },
            )

        self.assertEqual(
            response.status_code,
            500,
            "Persistent cleanup failure must abort the HTTP request. "
            "Response: %s" % response.text[:2000],
        )

        self.assertEqual(
            len(remove_attempts),
            2,
            "Expected immediate cleanup and one rollback retry.",
        )
        object_key = remove_attempts[0]
        self.assertEqual(remove_attempts[1], object_key)

        self.assertFalse(
            self.env["ir.attachment"].sudo().search([
                ("name", "=", filename),
            ]),
            "The failed request must roll back its attachment record.",
        )

        self.assertIn(
            object_key,
            self.fake_minio.objects,
            "The test should retain the object when both deletion attempts fail.",
        )
        self.assertIn(
            object_key,
            self.fake_minio.metadata,
            "The test should retain metadata for the orphaned object.",
        )


    def test_native_http_download_returns_verified_content_and_closes_minio(self):
        payload = (b"secure-http-download-" * 275252) + b"end"

        attachment_id = self._upload_attachment_over_http(
            payload,
            "http-streamed-download.bin",
        )

        attachment = self.env["ir.attachment"].sudo().browse(attachment_id)

        self.assertTrue(attachment.exists())
        self.assertTrue(
            attachment.store_fname.startswith("secure-minio://")
        )

        created_paths = []
        real_decrypt = streaming_file.decrypt_attachment_to_tempfile

        def capture_tempfile(*args, **kwargs):
            result = real_decrypt(*args, **kwargs)
            created_paths.append(result[0])
            return result

        with patch.object(
            streaming_file,
            "decrypt_attachment_to_tempfile",
            side_effect=capture_tempfile,
        ):
            response = self._authenticated_url_open(
                "/web/content/%s?download=true" % attachment.id,
            )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.content, payload)

        self.assertTrue(
            created_paths,
            "The secure download path was not invoked.",
        )

        self.assertFalse(
            os.path.exists(created_paths[0]),
            "The temporary plaintext file must be removed when the HTTP response closes.",
        )

        self.assertTrue(self.fake_minio.download_responses)

        minio_response = self.fake_minio.download_responses[-1]

        self.assertTrue(minio_response.closed)
        self.assertTrue(minio_response.released)
