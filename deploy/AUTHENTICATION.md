# Authentication and HTTPS deployment

## Trust boundaries and request flow

There are two independent authentication boundaries: the camera authenticates
the RTSP client using the camera URL; Flask authenticates viewer/API clients.
A viewer never needs the camera credentials.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as Caddy HTTPS
    participant F as Flask auth
    participant V as YuNet MJPEG
    B->>P: GET /
    P->>F: Request without session
    F-->>B: Redirect to /login
    B->>F: GET /login via HTTPS
    F-->>B: Login form + signed CSRF session
    B->>F: POST credentials + CSRF via HTTPS
    F->>F: Rate limit, verify stored password hash
    F-->>B: Signed session cookie; redirect /
    B->>F: GET /video + cookie via HTTPS
    F->>F: Verify session and expiration
    F->>V: Open bounded MJPEG stream
    V-->>B: Latest JPEG frames until expiry
```

API clients send JSON credentials to `POST /auth/token` over HTTPS; the
service verifies the same password hash and issues an HS256 JWT. The client
sends `Authorization: Bearer TOKEN` for subsequent requests. Signature,
issuer, audience, subject, issue time, expiry, and credential version are
validated. An invalid Authorization header cannot fall back to a cookie.

| Route | Authentication |
| --- | --- |
| GET /login, POST /login | Public; login POST requires CSRF |
| POST /auth/token | Password-protected JSON token exchange |
| GET / | Session or JWT; unauthenticated browser redirects to login |
| GET /video | Session or JWT; 401 if missing or invalid |
| POST /logout | Session + CSRF; clears browser cookie |
| GET /healthz | Public minimal liveness status |
| GET /readyz | Public minimal readiness; 503 before first JPEG or if older than 10 seconds |
| POST /predict (legacy app only) | Bearer JWT required |
| Any newly added route | Protected by default |

## Credentials and token lifecycle

- Single configured operator account; not a multi-user identity store or RBAC
  system. For enterprise multi-user deployment, integrate an identity provider.
- Password is stored as a salted Werkzeug scrypt hash, not plaintext.
- Separate random session and JWT signing keys; each is at least 32 characters.
- Values can be provided via `YUNET_USERNAME`, `YUNET_PASSWORD_HASH`,
  `YUNET_SESSION_KEY`, `YUNET_JWT_KEY`, and `YUNET_RTSP_URL`, or their
  corresponding `_FILE` variables. Never specify both for a single value.
- Session cookie: signed (not encrypted), HttpOnly, SameSite=Lax, Secure by default;
  expires after 60 minutes, does not contain passwords or camera credentials.
- JWT: 15-minute lifetime, no refresh token. Clients reauthenticate when expired.
  Keep tokens in process memory or a credential manager; do not put them into URLs.
- Logout deletes the browser cookie; it does not revoke already-copied cookies
  or JWTs. Active streams terminate at authentication expiration. Credential or
  key rotation plus worker restart invalidates existing sessions/tokens.
- Five sign-in/token attempts per IP per minute, plus 60 total per minute.
  In-memory throttle is bounded and thread-safe, resets on restart, and is
  intended for the single-worker deployment. It may throttle legitimate clients
  during an attack; use shared limiting/SSO for multi-instance deployments.
- Login and logout have CSRF checks. Legacy prediction requires a bearer token.
- Flask responses have no-store, frame protection and a restrictive CSP.
- Camera URL is never explicitly printed by Python. OpenCV/FFmpeg native
  diagnostics can still contain URLs: restrict access to logs and review the
  deployed backend's diagnostic settings. Prefer RTSPS if supported by the camera.

## Deploy to an NVIDIA GPU host

Prerequisites: Docker Engine with Compose, NVIDIA Container Toolkit, a
compatible NVIDIA driver, available camera network, and downloaded ONNX weights.
The original Dockerfile remains the TensorRT builder; Dockerfile.app is the
inference service image.

From the repository root, prepare secrets:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-auth.txt
python deploy/init-secrets.py
cp .env.example .env
```

Set `YUNET_DOMAIN` in .env to the DNS hostname pointing at your host. Caddy can
obtain HTTPS certificates for a publicly resolvable domain when the required
ports are reachable; restrict access by network/VPN whenever possible. For
local testing, leave localhost and explicitly trust Caddy's local CA certificate
on your client machine. Never disable TLS verification.

```bash
docker compose config --quiet
docker compose up --build -d
docker compose ps
docker compose logs -f yunet
```

Open https://YOUR_HOSTNAME and sign in. Only the reverse proxy publishes host
ports; the inference app is accessible on the Compose network. ProxyFix trusts
one hop, so no other client should have direct network access to the backend.
Keep `YUNET_TRUST_PROXY` unset when running without the proxy.

The Gunicorn configuration uses one worker with 16 threads and disables
preloading to avoid sharing CUDA state across forked workers. A bounded
semaphore permits at most eight concurrent MJPEG responses, leaving capacity
for other requests. Do not increase the worker count without redesigning the
shared pipeline and throttle. Normal shutdown stops the background reader and
detector; stuck native camera calls may require process-level termination.

## API example

Request the token using a trusted HTTPS client with a JSON body containing
`username` and `password`; supply the password from a secure prompt or secret
manager, not the shell history. A successful response contains
`access_token`, `token_type` and `expires_in`.

Example using Python prompts (requires a trusted certificate):

```python
import getpass
import json
import urllib.request

base = "https://YOUR_HOSTNAME"
body = json.dumps({
    "username": input("Operator: "),
    "password": getpass.getpass("Password: "),
}).encode()
req = urllib.request.Request(base + "/auth/token", data=body,
                             headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=10) as res:
    token = json.load(res)["access_token"]
req = urllib.request.Request(base + "/video",
                             headers={"Authorization": "Bearer " + token})
with urllib.request.urlopen(req, timeout=10) as res:
    print(res.status, res.headers.get("Content-Type"))
```

## Verify and rotate

```bash
python -m unittest discover -s tests -v
docker compose config --quiet
```

On the GPU host, confirm an anonymous /video request returns HTTP 401, / redirects
to login, valid login renders the stream, and /readyz transitions to 200 when
frames arrive. Test reconnects, expired tokens, and concurrent clients under load.
The legacy image upload app is still non-runnable for the pre-existing model,
template and helper signature issues; it is not included in Compose.

If the RTSP credentials previously committed to this public repository were real,
rotate them immediately. Removing the current source value does not remove
historical Git commits. Do not reuse leaked credentials. To rotate current
operator secrets, replace the files securely and recreate the app container:
`docker compose up -d --force-recreate yunet`. Changing only the RTSP secret
does not invalidate viewer tokens.

This configuration is a baseline, not a production security certification.
The GPU model, driver compatibility, network, TLS issuance and camera stream
must be validated on the deployment host before it is exposed.
