"""Exercise the administrator form with real CSRF checks and a temporary CSV."""

import csv
import os
import re
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from flask import Flask
from flask_wtf import CSRFProtect

# Keep the shared login app consistent across test import orders. The isolated
# admin test app below always runs with CSRF protection enabled.
with patch.dict(
    os.environ, SECRET_KEY="test-secret", PASSWORD_PEPPER="test-pepper",
    FORCE_HTTPS="False", WTF_CSRF_ENABLED="False",
):
    import app_start_login_register as auth
    from app_usermanagement_interface import usermanagement_routes


class TestUserManagement(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = directory / "users.csv"
        self.enterContext(patch.multiple(
            auth, CSV_FILE=str(self.path), TXT_FILE=str(directory / "audit.txt"),
            session_store={}, coupon_store=[], reset_password_tokens=[],
        ))
        self.admin = "owner@example.com"
        self.target = "dev+qa@my-team.example"
        self.original = [
            [self.admin, "hash-1", "admin", "1"],
            [self.target, "hash-2", "user", "0"],
            ["devqa@myteam.example", "hash-3", "user", "1"],
        ]
        with self.path.open("w", newline="") as file:
            csv.writer(file).writerows(self.original)

        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY="form-secret")
        CSRFProtect(self.app)
        self.app.register_blueprint(usermanagement_routes)
        self.client = self.app.test_client()
        auth.store_session("owner", self.admin, "admin", time.time() + 60)
        self.client.set_cookie("logged_in", "owner")
        page = self.client.get("/usermanagement")
        self.assertEqual(page.status_code, 200)
        self.assertIn(self.target.encode(), page.data)
        self.assertNotIn(b"hash-2", page.data)
        self.csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)[1].decode()

    def post(self, url, **fields):
        return self.client.post(url, data={"csrf_token": self.csrf, **fields})

    def rows(self):
        with self.path.open(newline="") as file:
            return list(csv.reader(file))

    def test_require_admin_post_and_csrf(self):
        for url in ("/remove_users", "/change_rank"):
            self.assertEqual(self.client.get(url).status_code, 405)
            self.assertEqual(self.client.get(url + "/" + self.target).status_code, 404)
            self.assertEqual(self.client.post(url, data={"users": self.target}).status_code, 400)
        auth.store_session("owner", self.target, "user", time.time() + 60)
        self.assertEqual(self.client.get("/usermanagement").status_code, 403)
        self.assertEqual(self.post("/remove_users", users=self.target).status_code, 403)
        self.assertEqual(self.post("/change_rank", users=self.target, role="admin").status_code, 403)
        self.assertEqual(self.rows(), self.original)

    def test_role_assignment_is_exact_and_repeatable(self):
        for _ in range(2):
            result = self.post("/change_rank", users=[self.target, self.target], role="admin")
            self.assertEqual(result.status_code, 303)
            self.assertEqual(result.location, "/usermanagement")
            self.assertEqual(self.rows(), [
                self.original[0], [self.target, "hash-2", "admin", "0"], self.original[2],
            ])
        self.assertEqual(self.post("/change_rank", users=self.target, role="user").status_code, 303)
        self.assertEqual(self.rows(), self.original)

    def test_removal_preserves_new_registrations(self):
        newcomer = ["new@example.com", "hash-4", "user", "0"]
        with self.path.open("a", newline="") as file:
            csv.writer(file).writerow(newcomer)
        result = self.post("/remove_users", users=[self.target, self.original[2][0]])
        self.assertEqual(result.status_code, 303)
        self.assertEqual(self.rows(), [self.original[0], newcomer])

    def test_invalid_batches_leave_every_account_unchanged(self):
        for users, expected in [([], 400), ([self.admin], 400), ([self.target, "unknown"], 409)]:
            self.assertEqual(self.post("/remove_users", users=users).status_code, expected)
            self.assertEqual(self.post("/change_rank", users=users, role="admin").status_code, expected)
        for role in ["invalid", ["user", "admin"]]:
            self.assertEqual(self.post("/change_rank", users=self.target, role=role).status_code, 400)
        self.assertEqual(self.rows(), self.original)

    def test_only_changed_accounts_lose_credentials(self):
        for url, fields in [("/change_rank", {"role": "admin"}), ("/remove_users", {})]:
            expiry = time.time() + 60
            auth.store_session("target", self.target, "user", expiry)
            auth.coupon_store.append({"email": self.target, "expiry": expiry})
            auth.reset_password_tokens.append({"email": self.target, "expiry": expiry})
            self.assertEqual(self.post(url, users=self.target, **fields).status_code, 303)
            self.assertIsNone(auth.get_session("target"))
            self.assertEqual(auth.coupon_store, [])
            self.assertEqual(auth.reset_password_tokens, [])
            self.assertEqual(auth.get_session_email("owner"), self.admin)

    def test_reassigning_current_role_preserves_session(self):
        auth.store_session("target", self.target, "user", time.time() + 60)
        response = self.post("/change_rank", users=self.target, role="user")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(auth.get_session_email("target"), self.target)

    def test_admin_role_must_still_exist_in_storage(self):
        self.original[0][2] = "user"
        with self.path.open("w", newline="") as file:
            csv.writer(file).writerows(self.original)
        self.assertEqual(self.client.get("/usermanagement").status_code, 403)
        self.assertEqual(self.post("/remove_users", users=self.target).status_code, 403)
        self.assertEqual(self.rows(), self.original)

    def test_malformed_or_ambiguous_rows_block_bulk_edits(self):
        for row in [["incomplete"], self.original[1]]:
            with self.path.open("w", newline="") as file:
                csv.writer(file).writerows([*self.original, row])
            before = self.path.read_bytes()
            with self.assertLogs(self.app.logger, level="ERROR"):
                response = self.post("/remove_users", users=self.target)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(self.path.read_bytes(), before)

    def test_write_failure_preserves_accounts(self):
        auth.store_session("target", self.target, "user", time.time() + 60)
        with self.assertLogs(self.app.logger, level="ERROR"), patch.object(Path, "replace", side_effect=OSError):
            response = self.post("/remove_users", users=self.target)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.rows(), self.original)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(auth.get_session_email("target"), self.target)
