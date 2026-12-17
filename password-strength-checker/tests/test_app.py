"""Unit and integration tests for PassGuard Password Strength Checker."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from password_engine import analyze_password, generate_passphrase, generate_secure_password


class PassGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_passguard.db")
        self.app = create_app(db_path=self.db_path)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_weak_and_leetspeak_passwords_penalized(self) -> None:
        res_common = analyze_password("password")
        self.assertLess(res_common.score, 30)
        self.assertIn("common_pattern", res_common.issue_tags)

        res_leet = analyze_password("P@ssw0rd123")
        self.assertLess(res_leet.score, 35)
        self.assertIn("common_pattern", res_leet.issue_tags)

        res_seq = analyze_password("qwerty2025")
        self.assertIn("sequential_pattern", res_seq.issue_tags)
        self.assertIn("date_pattern", res_seq.issue_tags)

    def test_strong_password_and_generators(self) -> None:
        pwd = generate_secure_password(length=18)
        self.assertEqual(len(pwd), 18)
        res = analyze_password(pwd)
        self.assertGreaterEqual(res.score, 75)
        self.assertIn(res.rating, ("Strong", "Very Strong"))

        phrase = generate_passphrase(word_count=5)
        self.assertGreaterEqual(len(phrase.split("-")), 5)
        res_phrase = analyze_password(phrase)
        self.assertGreaterEqual(res_phrase.score, 68)

    def test_user_registration_uses_salted_hash_and_never_plaintext(self) -> None:
        secret_pw = "My$ecurePass99!"
        resp = self.client.post(
            "/register",
            data={"username": "gaurav_patil", "email": "gaurav@example.com", "password": secret_pw},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"gaurav_patil", resp.data)

        conn = sqlite3.connect(self.db_path)
        row = conn.execute("SELECT username, password_hash FROM users").fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "gaurav_patil")
        self.assertNotEqual(row[1], secret_pw)
        self.assertTrue(row[1].startswith("pbkdf2:sha256:"))

    def test_api_analyze_and_backend_inspector(self) -> None:
        resp = self.client.post(
            "/api/analyze",
            json={"password": "V9!kP#7mQ2$zR8@x", "save_audit": True},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIsNotNone(data["audit_id"])
        self.assertGreaterEqual(data["score"], 80)

        for route in ("/", "/dashboard", "/backend-data", "/resources"):
            page = self.client.get(route)
            self.assertEqual(page.status_code, 200)

        backend = self.client.get("/backend-data")
        self.assertNotIn(b"V9!kP#7mQ2$zR8@x", backend.data)


if __name__ == "__main__":
    unittest.main()
