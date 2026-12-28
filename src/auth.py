"""Authentication shared by the viewer and API; no GPU dependencies."""
import hashlib
import hmac
import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path

import jwt
from flask import (g, jsonify, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

ISSUER = "yunet"
AUDIENCE = "yunet-api"
TOKEN_TTL = 900
SESSION_TTL = 3600

LOGIN_HTML = """
<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>YuNet sign in</title>
<h1>YuNet sign in</h1>
{% if error %}<p role="alert">{{ error }}</p>{% endif %}
<form method="post" action="{{ url_for('login') }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<label>Username <input name="username" autocomplete="username" required></label><br>
<label>Password <input type="password" name="password" autocomplete="current-password" required></label><br>
<button type="submit">Sign in</button>
</form></html>
"""


def read_secret(name):
    """Read a required value from an environment variable OR a mounted file."""
    value = os.environ.get(name)
    path = os.environ.get(name + "_FILE")
    if value is not None and path:
        raise RuntimeError(f"Set only {name} or {name}_FILE")
    if path:
        value = Path(path).read_text(encoding="utf-8").rstrip("\r\n")
    if not value:
        raise RuntimeError(f"Missing required configuration: {name}")
    return value


def csrf_token():
    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def valid_csrf():
    expected = session.get("csrf", "")
    supplied = request.form.get("csrf", "")
    return bool(expected and supplied and hmac.compare_digest(
        expected.encode(), supplied.encode()))


class AttemptLimiter:
    """Bounded, thread-safe process-local login throttle (single worker)."""
    def __init__(self, per_ip=5, total=60, window=60):
        self.per_ip, self.total, self.window = per_ip, total, window
        self.attempts = deque()
        self.lock = threading.Lock()

    def allow(self, address):
        now = time.monotonic()
        with self.lock:
            while self.attempts and self.attempts[0][0] <= now - self.window:
                self.attempts.popleft()
            if len(self.attempts) >= self.total:
                return False
            if sum(ip == address for _, ip in self.attempts) >= self.per_ip:
                return False
            self.attempts.append((now, address))
            return True


def configure_auth(app):
    """Install deny-by-default route protection and operator authentication."""
    username = read_secret("YUNET_USERNAME")
    password_hash = read_secret("YUNET_PASSWORD_HASH")
    session_key = read_secret("YUNET_SESSION_KEY")
    jwt_key = read_secret("YUNET_JWT_KEY")
    if not password_hash.startswith(("scrypt:", "pbkdf2:")):
        raise RuntimeError("YUNET_PASSWORD_HASH must be a Werkzeug password hash")
    if min(len(session_key), len(jwt_key)) < 32 or session_key == jwt_key:
        raise RuntimeError("Use separate random session and JWT keys (32+ characters)")

    cookie_secure = os.environ.get("YUNET_COOKIE_SECURE", "1")
    if cookie_secure not in ("0", "1"):
        raise RuntimeError("YUNET_COOKIE_SECURE must be 0 or 1")
    app.config.update(
        SECRET_KEY=session_key, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=cookie_secure == "1", SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME="yunet_session", SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=SESSION_TTL, MAX_CONTENT_LENGTH=8 * 1024 * 1024,
    )
    # Enable only when a single trusted reverse proxy is the sole ingress.
    if os.environ.get("YUNET_TRUST_PROXY") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    limiter = AttemptLimiter()
    # Changing the configured username/password also invalidates old credentials.
    version = hmac.new(jwt_key.encode(), (username + "\0" + password_hash).encode(),
                       hashlib.sha256).hexdigest()

    def credentials_ok(user, password):
        if not isinstance(user, str) or not isinstance(password, str):
            return False
        if len(user) > 256 or len(password) > 1024:
            return False
        same_user = hmac.compare_digest(user.encode(), username.encode())
        same_password = check_password_hash(password_hash, password)
        return same_user and same_password

    def throttle():
        if not limiter.allow(request.remote_addr or "unknown"):
            return jsonify(error="Too many authentication attempts"), 429, {"Retry-After": "60"}
        return None

    def browser_expiry():
        exp = session.get("exp")
        if (session.get("sub") == username and session.get("ver") == version
                and isinstance(exp, int) and exp > time.time()):
            return exp
        return None

    def bearer_expiry():
        header = request.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token or len(token) > 8192:
            return None
        try:
            claims = jwt.decode(token, jwt_key, algorithms=["HS256"],
                                audience=AUDIENCE, issuer=ISSUER,
                                options={"require": ["sub", "exp", "iat", "iss", "aud", "ver"]})
            if claims["sub"] == username and claims["ver"] == version:
                return claims["exp"]
        except jwt.InvalidTokenError:
            pass
        return None

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if browser_expiry():
                return redirect(url_for("home"))
            return render_template_string(LOGIN_HTML, csrf=csrf_token(), error=None)
        if not valid_csrf():
            return "Invalid CSRF token", 400
        limited = throttle()
        if limited:
            return limited
        if not credentials_ok(request.form.get("username"), request.form.get("password")):
            return render_template_string(LOGIN_HTML, csrf=csrf_token(),
                                          error="Invalid credentials"), 401
        session.clear()
        session.permanent = True
        session.update(sub=username, ver=version, exp=int(time.time()) + SESSION_TTL)
        csrf_token()
        return redirect(url_for("home"), code=303)

    @app.post("/logout")
    def logout():
        if not valid_csrf():
            return "Invalid CSRF token", 400
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.post("/auth/token")
    def issue_token():
        limited = throttle()
        if limited:
            return limited
        if not request.is_json:
            return jsonify(error="Expected application/json"), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not credentials_ok(data.get("username"), data.get("password")):
            return jsonify(error="Invalid credentials"), 401
        now = int(time.time())
        token = jwt.encode({"sub": username, "iss": ISSUER, "aud": AUDIENCE,
                            "iat": now, "exp": now + TOKEN_TTL, "ver": version},
                           jwt_key, algorithm="HS256")
        return jsonify(access_token=token, token_type="Bearer", expires_in=TOKEN_TTL)

    @app.before_request
    def require_auth():
        if request.endpoint in {"login", "issue_token", "health", "ready"}:
            return None
        # Explicit Authorization headers never fall back to browser cookies.
        if request.endpoint == "logout":
            g.auth_expiry = browser_expiry()
        elif "Authorization" in request.headers or request.endpoint == "run":
            # Legacy /predict is bearer-only (avoids cookie-based CSRF).
            g.auth_expiry = bearer_expiry()
        else:
            g.auth_expiry = browser_expiry()
        if g.auth_expiry:
            return None
        if request.endpoint == "home" and "Authorization" not in request.headers:
            return redirect(url_for("login"))
        return jsonify(error="Authentication required"), 401, {"WWW-Authenticate": "Bearer"}

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        return response
