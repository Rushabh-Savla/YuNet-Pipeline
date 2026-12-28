"""Run from repository root after installing requirements; never overwrite secrets."""
import getpass
import os
import secrets
from pathlib import Path

from werkzeug.security import generate_password_hash

directory = Path("secrets")
directory.mkdir(mode=0o700, exist_ok=True)
names = ("username", "password_hash", "session_key", "jwt_key", "rtsp_url")
if any((directory / name).exists() for name in names):
    raise SystemExit("Existing secrets found; refusing to overwrite. Rotate manually.")
username = input("Operator username: ").strip()
password = getpass.getpass("Operator password (12+ characters): ")
if not username or len(password) < 12:
    raise SystemExit("Username and a password of at least 12 characters are required.")
if password != getpass.getpass("Confirm password: "):
    raise SystemExit("Passwords do not match.")
rtsp = getpass.getpass("Camera RTSP URL: ").strip()
if not rtsp.startswith(("rtsp://", "rtsps://")):
    raise SystemExit("Expected an RTSP or RTSPS URL.")
values = (username, generate_password_hash(password), secrets.token_urlsafe(48),
          secrets.token_urlsafe(48), rtsp)
for name, value in zip(names, values):
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as file:
        file.write(value)
print("Created credential files in secrets/. Do not commit or share them.")
