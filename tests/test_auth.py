import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import jwt
from flask import Flask, g, jsonify
from werkzeug.security import generate_password_hash

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from auth import AUDIENCE, ISSUER, AttemptLimiter, configure_auth, read_secret

PASSWORD = "test-only-password"
CONFIG = {
    "YUNET_USERNAME": "operator",
    "YUNET_PASSWORD_HASH": generate_password_hash(PASSWORD),
    "YUNET_SESSION_KEY": "s" * 48,
    "YUNET_JWT_KEY": "j" * 48,
    "YUNET_COOKIE_SECURE": "1",
}


def build_app():
    app = Flask(__name__)
    app.config["TESTING"] = True
    configure_auth(app)

    @app.get("/")
    def home():
        return "viewer"

    @app.get("/video")
    def video():
        return jsonify(expiry=g.auth_expiry)

    @app.post("/predict")
    def run():
        return jsonify(count=0)

    @app.get("/healthz")
    def health():
        return jsonify(status="ok")

    @app.get("/readyz")
    def ready():
        return jsonify(status="ready")

    @app.get("/future")
    def future():
        return "protected by default"

    return app


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, CONFIG, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.app = build_app()
        self.client = self.app.test_client()

    def login(self):
        self.client.get("/login")
        with self.client.session_transaction() as session:
            csrf = session["csrf"]
        return self.client.post("/login", data={
            "username": "operator", "password": PASSWORD, "csrf": csrf})

    def token(self):
        response = self.client.post("/auth/token", json={
            "username": "operator", "password": PASSWORD})
        self.assertEqual(response.status_code, 200)
        return response.json["access_token"]

    def test_unauthenticated_routes_and_health(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        for path in ("/video", "/future"):
            self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.client.post("/predict").status_code, 401)
        for path in ("/healthz", "/readyz"):
            self.assertEqual(self.client.get(path).status_code, 200)

    def test_browser_login_cookie_and_logout(self):
        reply = self.login()
        self.assertEqual(reply.status_code, 303)
        cookie = reply.headers["Set-Cookie"]
        for flag in ("HttpOnly", "Secure", "SameSite=Lax"):
            self.assertIn(flag, cookie)
        self.assertEqual(self.client.get("/video").status_code, 200)
        self.assertEqual(self.client.post("/predict").status_code, 401)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        with self.client.session_transaction() as session:
            csrf = session["csrf"]
        self.assertEqual(self.client.post("/logout", data={"csrf": csrf}).status_code, 303)
        self.assertEqual(self.client.get("/video").status_code, 401)

    def test_csrf_and_wrong_password(self):
        self.assertEqual(self.client.post("/login").status_code, 400)
        self.client.get("/login")
        with self.client.session_transaction() as session:
            csrf = session["csrf"]
        response = self.client.post("/login", data={
            "username": "operator", "password": "wrong", "csrf": csrf})
        self.assertEqual(response.status_code, 401)

    def test_jwt_valid_and_tampered(self):
        token = self.token()
        self.assertEqual(self.client.get("/video", headers={"Authorization": "Bearer " + token}).status_code, 200)
        self.assertEqual(self.client.post("/predict", headers={"Authorization": "Bearer " + token}).status_code, 200)
        parts = token.split(".")
        parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        self.assertEqual(self.client.get("/video", headers={"Authorization": "Bearer " + ".".join(parts)}).status_code, 401)

    def test_jwt_expiry_audience_and_issuer(self):
        token = self.token()
        claims = jwt.decode(token, CONFIG["YUNET_JWT_KEY"], algorithms=["HS256"],
                            audience=AUDIENCE, issuer=ISSUER)
        for changes in ({"exp": int(time.time()) - 1}, {"aud": "wrong"}, {"iss": "wrong"}):
            invalid = jwt.encode(dict(claims, **changes), CONFIG["YUNET_JWT_KEY"], algorithm="HS256")
            self.assertEqual(self.client.get("/video", headers={"Authorization": "Bearer " + invalid}).status_code, 401)

    def test_cookie_expiry_and_no_invalid_bearer_fallback(self):
        self.login()
        self.assertEqual(self.client.get("/video", headers={"Authorization": "Bearer invalid"}).status_code, 401)
        with self.client.session_transaction() as session:
            session["exp"] = int(time.time()) - 1
        self.assertEqual(self.client.get("/video").status_code, 401)

    def test_rate_limit(self):
        for _ in range(5):
            self.assertEqual(self.client.post("/auth/token", json={"username": "operator", "password": "bad"}).status_code, 401)
        response = self.client.post("/auth/token", json={"username": "operator", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)
        self.assertIn("Retry-After", response.headers)

    def test_headers_and_wrong_content_type(self):
        response = self.client.get("/login")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.client.post("/auth/token", data="bad").status_code, 415)

    def test_missing_or_duplicate_secrets(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                configure_auth(Flask("missing"))
        with patch.dict(os.environ, {"YUNET_JWT_KEY": CONFIG["YUNET_SESSION_KEY"]}):
            with self.assertRaises(RuntimeError):
                configure_auth(Flask("duplicate"))

    def test_secret_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secret"
            path.write_text("value\n")
            with patch.dict(os.environ, {"TEST_SECRET_FILE": str(path)}):
                self.assertEqual(read_secret("TEST_SECRET"), "value")
                with patch.dict(os.environ, {"TEST_SECRET": "another"}):
                    with self.assertRaises(RuntimeError):
                        read_secret("TEST_SECRET")

    def test_password_change_invalidates_token(self):
        token = self.token()
        with patch.dict(os.environ, {"YUNET_PASSWORD_HASH": generate_password_hash("new-password")}):
            new_client = build_app().test_client()
            self.assertEqual(new_client.get("/video", headers={"Authorization": "Bearer " + token}).status_code, 401)


if __name__ == "__main__":
    unittest.main()
