"""Authentication must bootstrap and submit a CSRF token before login."""

import unittest
from tempfile import TemporaryDirectory

import app as application
from social_defense import _connection, initialize_database
from werkzeug.security import generate_password_hash


class AuthenticationCsrfTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.original_data_dir = application.app.config["DATA_DIR"]
        application.app.config.update(TESTING=True, DATA_DIR=self.temporary.name)
        with application.app.app_context():
            initialize_database()
            with _connection() as connection:
                connection.execute(
                    "INSERT INTO social_users VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        "csrf-login-user", "CSRF Login", "csrf-login@example.test",
                        generate_password_hash("SecurePassword123"), 1, None, None,
                        "2026-10-10T00:00:00+00:00", "user",
                    ),
                )
        self.client = application.app.test_client()

    def tearDown(self):
        application.app.config["DATA_DIR"] = self.original_data_dir
        self.temporary.cleanup()

    def test_login_succeeds_with_bootstrapped_token_from_a_partial_session(self):
        with self.client.session_transaction() as session:
            session["csrf_token"] = "partial-session-token"
        token_response = self.client.get("/api/csrf-token")
        self.assertEqual(token_response.status_code, 200)
        token = token_response.get_json()["csrf_token"]
        self.assertEqual(token, "partial-session-token")
        response = self.client.post(
            "/signin",
            json={"email": "csrf-login@example.test", "password": "SecurePassword123"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            self.assertEqual(session["user_id"], "csrf-login-user")
            self.assertNotEqual(session["csrf_token"], token)

    def test_login_page_uses_versioned_auth_script(self):
        page = self.client.get("/login")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'/static/js/auth.js?v=', page.data)


if __name__ == "__main__":
    unittest.main()
