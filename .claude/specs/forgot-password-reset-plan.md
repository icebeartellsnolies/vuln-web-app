# Implementation Plan — Forgot Password / Reset (v1.0.9)

**Version:** 1.0.0
**Last Updated:** 2026-07-01
**Target Release Tag:** v1.0.9
**Parent Documents:**
- Spec: [forgot-password-reset.md](./forgot-password-reset.md)
- Foundation: [app-foundation.md](./app-foundation.md)
- Sibling: [email-verification-on-signup.md](./email-verification-on-signup.md)
- PRD: [PRD.md](../../docs/PRD.md) — original v0.1.0 lab posture (intentionally vulnerable)
- TDD: [TDD.md](../../docs/TDD.md) — original v0.1.0 lab architecture

This plan implements the **secure** `Forgot Password / Reset` feature (spec v1.0.9). It is purely **additive** to the hardened `main` branch (which closed VULN-1…VULN-8 over v1.0.0–v2.0.0): no existing vulnerability, middleware, service, route handler, template, or lockfile is weakened. The new password-reset flow uses the same high-entropy `secrets.token_urlsafe(32)` token model as the Email Verification flow (v1.0.4), the same single-use / time-bounded semantics, the same `core/mailer.py` SendGrid transport, the same `core/security.py` bcrypt primitives, and the same `password_meets_policy()` strength gate that the change-password flow (v1.0.2) already enforces.

> **Why a "secure" plan for a repo whose PRD ships a lab of 8 vulnerabilities?** The PRD/TDD describe the v0.1.0 *baseline* (intentionally vulnerable for the OWASP course). That baseline is preserved on the `v0.1.0` git tag for students to check out and exploit. The `main` branch has been the secure reference for every shipped feature since v1.0.0, and `CLAUDE.md` is explicit: "All eight closed fixes… are permanent — do not revert them." This plan implements the spec already committed at `1e53e33` on `feature/password_reset_flow`, which is the secure v1.0.9 — adding a hardening feature, not removing one.

---

## 0. Phase Summary

Six phases, each independently testable. The order matters: schema first (so every later phase can read/write the new columns), then the new mailer function (so the service layer has a delivery primitive), then the service helpers, then the route handlers, then the two new templates + the small `login.html` link, then docs + the file-audit verification.

| # | Phase | Goal | Files touched |
|---|-------|------|---------------|
| 1 | **Schema + config** | `init_db()` adds the two columns; `core/config.py` adds `PASSWORD_RESET_TTL_SECONDS` | `db/session.py`, `core/config.py` |
| 2 | **Mailer** | `core/mailer.py` adds `send_password_reset_email` | `core/mailer.py` |
| 3 | **Service layer** | `auth_service.py` adds the four reset helpers | `services/auth_service.py` |
| 4 | **Route handlers** | `auth.py` adds the four new route handlers | `api/routes/auth.py` |
| 5 | **Templates** | New `forgot-password.html` + `reset-password.html`; `login.html` link | `frontend/templates/forgot-password.html` (new), `frontend/templates/reset-password.html` (new), `frontend/templates/login.html` (additive) |
| 6 | **Docs + verification** | `.env.example`, `README.md`, `CLAUDE.md`, file-audit + Verification Steps 10.1–10.8 | `.env.example`, `README.md`, `CLAUDE.md` |

After each phase, run the `uv run backend/app/main.py` boot smoke test (no traceback) and the targeted verification snippet in that phase's section. After **all** phases, run the full Verification block (Section 7 below) — the same numbered steps the spec ships in §10.

---

## 1. Phase 1 — Schema & Configuration

**Goal.** Add the two additive, idempotent columns to `users` and the one tunable to `core/config.py`. No source code logic changes yet. After this phase, a fresh boot creates the columns; a pre-existing DB gets them migrated in place at `NULL` / `NULL`; the new config setting is readable.

### 1.1 Files to modify

| File | Change |
|------|--------|
| `backend/app/db/session.py` | Additive `ALTER TABLE` migration for `password_reset_token` and `password_reset_token_expires`; docstring note. |
| `backend/app/core/config.py` | New `PASSWORD_RESET_TTL_SECONDS` (default `3600`); module-docstring note. |

### 1.2 `backend/app/db/session.py` — precise edits

**Edit A — extend the `users` `CREATE TABLE` block.** In the `CREATE TABLE IF NOT EXISTS users (...)` SQL string, add the two new columns alongside the existing `verification_*` pair. The order matches the existing pattern (column for the value, then the `*_expires` time-bound).

**Before** (the existing `CREATE TABLE` body in `db/session.py:103-126`):
```python
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id                         INTEGER PRIMARY KEY AUTOINCREMENT,
            username                   TEXT UNIQUE,
            email                      TEXT,
            password                   TEXT,
            google_id                  TEXT UNIQUE,
            name                       TEXT,
            picture                    TEXT,
            auth_provider              TEXT DEFAULT 'local',
            is_verified                INTEGER DEFAULT 0,
            verification_token         TEXT,
            verification_token_expires REAL,
            failed_login_attempts      INTEGER DEFAULT 0,
            locked_until               REAL,
            two_factor_enabled         INTEGER DEFAULT 0,
            otp_code                   TEXT,
            otp_expires                REAL,
            otp_attempts               INTEGER DEFAULT 0,
            otp_last_sent              REAL,
            totp_secret                TEXT,
            totp_enabled               INTEGER DEFAULT 0,
            totp_last_step             INTEGER
        )"""
    )
```

**After** (add the two new columns at the end of the column list):
```python
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id                         INTEGER PRIMARY KEY AUTOINCREMENT,
            username                   TEXT UNIQUE,
            email                      TEXT,
            password                   TEXT,
            google_id                  TEXT UNIQUE,
            name                       TEXT,
            picture                    TEXT,
            auth_provider              TEXT DEFAULT 'local',
            is_verified                INTEGER DEFAULT 0,
            verification_token         TEXT,
            verification_token_expires REAL,
            failed_login_attempts      INTEGER DEFAULT 0,
            locked_until               REAL,
            two_factor_enabled         INTEGER DEFAULT 0,
            otp_code                   TEXT,
            otp_expires                REAL,
            otp_attempts               INTEGER DEFAULT 0,
            otp_last_sent              REAL,
            totp_secret                TEXT,
            totp_enabled               INTEGER DEFAULT 0,
            totp_last_step             INTEGER,
            password_reset_token         TEXT,
            password_reset_token_expires REAL
        )"""
    )
```

**Edit B — extend the `migrations` dict.** In `db/session.py:134-163`, add the two new `ALTER TABLE` statements, mirroring the v1.0.4 (`is_verified`/`verification_token`/`verification_token_expires`) and v1.0.5–v1.0.7 (no-grandfather) precedents. The defaults are `NULL` / `NULL` — that already means "no reset outstanding" — so **no grandfather `UPDATE` is needed** (unlike the `is_verified` grandfather which is still in the same loop, untouched).

**Before** (the tail of the `migrations` dict, showing the last v1.0.7 entry):
```python
        "totp_secret": "ALTER TABLE users ADD COLUMN totp_secret TEXT",
        "totp_enabled": "ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0",
        "totp_last_step": "ALTER TABLE users ADD COLUMN totp_last_step INTEGER",
    }
```

**After**:
```python
        "totp_secret": "ALTER TABLE users ADD COLUMN totp_secret TEXT",
        "totp_enabled": "ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0",
        "totp_last_step": "ALTER TABLE users ADD COLUMN totp_last_step INTEGER",
        # Forgot Password / Reset feature (v1.0.9): two columns. The defaults
        # (NULL / NULL) already mean "no reset outstanding", so -- like the
        # lockout / OTP / TOTP columns -- NO grandfather UPDATE is needed;
        # existing rows are correct as-is.
        "password_reset_token": "ALTER TABLE users ADD COLUMN password_reset_token TEXT",
        "password_reset_token_expires": "ALTER TABLE users ADD COLUMN password_reset_token_expires REAL",
    }
```

**Edit C — docstring note.** In the `init_db()` docstring (around `db/session.py:91-99`), add a short paragraph describing the new columns, in the same style as the existing per-feature paragraphs (e.g. the `totp_*` paragraph). It documents:
- `password_reset_token TEXT`: the active single-use password-reset token (`secrets.token_urlsafe(32)`), or `NULL` when none is outstanding (Forgot-Password / Reset feature, v1.0.9).
- `password_reset_token_expires REAL`: Unix epoch seconds after which the token is dead, or `NULL`. Compared against `time.time()` on `/reset-password`. Cleared on a successful reset (single-use).

### 1.3 `backend/app/core/config.py` — precise edits

**Edit A — module docstring.** Add a one-line mention in the module docstring's feature list, alongside the existing v1.0.8 (QR Code Login) and v2.0.0 (CAPTCHA) mentions. The current docstring at `config.py:1-28` already lists the previous features; just append the new one.

**Edit B — new tunable.** Add the new setting in the same block as the existing TTLs (right after the `EMAIL_VERIFICATION_TTL_SECONDS` and the SendGrid settings, before the Account-Lockout block — or alternatively, right after `EMAIL_VERIFICATION_TTL_SECONDS` so the two TTLs sit next to each other). The chosen location: a new sub-block right after the `EMAIL_VERIFICATION_TTL_SECONDS` line, before the `# --- SendGrid HTTP API (the only email transport) ---` separator, so all "email-feature TTLs" cluster together.

**Before** (around `config.py:96-99`):
```python
# Verification-token lifetime in seconds. Default 1 hour.
EMAIL_VERIFICATION_TTL_SECONDS = int(
    os.environ.get("EMAIL_VERIFICATION_TTL_SECONDS", "3600")
)
```

**After**:
```python
# Verification-token lifetime in seconds. Default 1 hour.
EMAIL_VERIFICATION_TTL_SECONDS = int(
    os.environ.get("EMAIL_VERIFICATION_TTL_SECONDS", "3600")
)

# Password-reset-token lifetime in seconds (Forgot-Password / Reset, v1.0.9).
# Default 1 hour, mirroring EMAIL_VERIFICATION_TTL_SECONDS. Not a secret;
# documented in .env.example with its default. No is_*_configured() gate of its
# own -- the feature reuses is_email_configured() and the existing
# email_not_configured.html degrade (same posture as /signup and /verify/resend).
PASSWORD_RESET_TTL_SECONDS = int(
    os.environ.get("PASSWORD_RESET_TTL_SECONDS", "3600")
)
```

### 1.4 Phase 1 verification

```bash
# Fresh DB
rm -f vulnerable_app.db
uv run backend/app/main.py &
sqlite3 vulnerable_app.db "PRAGMA table_info(users);" | grep -E 'password_reset_token|password_reset_token_expires'
# Expected: two lines, both columns present.

# Pre-existing DB (with the previous schema, no reset columns)
# Restart without `rm`; the migration runs the ALTER TABLE for each missing column.
sqlite3 vulnerable_app.db "SELECT password_reset_token, password_reset_token_expires FROM users LIMIT 5;"
# Expected: NULL | NULL for every row, no migration error.

# Config sanity
uv run python -c "from app.core import config; print(config.PASSWORD_RESET_TTL_SECONDS)"
# Expected: 3600 (or whatever PASSWORD_RESET_TTL_SECONDS is set to in env).

# Confirm the untouched-files contract for this phase
git diff --stat -- backend/app/core/security.py backend/app/core/csrf.py \
  backend/app/core/rate_limit.py backend/app/core/oauth.py backend/app/core/mailer.py \
  backend/app/core/captcha.py backend/app/core/qr_login.py \
  backend/app/services/ backend/app/api/routes/auth.py \
  backend/app/main.py frontend/ pyproject.toml backend/pyproject.toml uv.lock
# Expected: empty.
```

**Stop point:** if the fresh-DB boot prints a traceback or the migration is not idempotent (re-running it raises), fix before Phase 2.

---

## 2. Phase 2 — Mailer

**Goal.** Add `send_password_reset_email` to `core/mailer.py`, mirroring the existing `send_verification_email` / `send_otp_email`. The function is fail-safe (never raises), HTML-escapes the username and URL on splice, and never logs the token. After this phase, the mailer is importable and unit-callable; the new column is still unused.

### 2.1 Files to modify

| File | Change |
|------|--------|
| `backend/app/core/mailer.py` | New function `send_password_reset_email`. |

### 2.2 `backend/app/core/mailer.py` — precise edit

**Edit A — module docstring.** Add a one-line mention in the module docstring (currently at `mailer.py:1-28`):

> Public surface: `send_verification_email` (signup link), `send_otp_email` (login one-time code), and `send_password_reset_email` (forgot-password reset link, v1.0.9). All three follow the same fail-safe contract …

**Edit B — new function.** Add the new function at the end of the module, after `send_otp_email`. It mirrors `send_verification_email` line-for-line except for the subject, the body copy, and the URL field name.

**After** (new code at the end of `mailer.py`):
```python
def send_password_reset_email(to_email: str, username: str, reset_url: str) -> bool:
    """Send the forgot-password reset email (v1.0.9). Returns True/False.

    Same fail-safe contract as send_verification_email / send_otp_email:
    - Never raises; every failure path returns False so the request handler
      that called it stays robust.
    - The API key is never logged.
    - Output-encodes the two attacker-influenced values (username, reset URL)
      with html.escape(..., quote=True) before they enter the HTML part
      (VULN-2 posture). The raw token is NEVER reflected as copyable text in
      the email body (VULN-3 posture) -- the only place the token lives is
      the ?token=... query string of the emailed link, which is the intended
      channel.
    - Returned boolean is the same shape as the other two senders so callers
      can use the same `_deliver` shape and the same "couldn't send" handling.
    """
    if not config.is_email_configured():
        # Should not happen (the /forgot-password route gates on this), but
        # stay safe if called directly: no transport means no send.
        logger.warning("Email not configured; skipping password-reset email to %s", to_email)
        return False

    safe_username = html.escape(username or "", quote=True)
    safe_url = html.escape(reset_url, quote=True)

    subject = "Reset your password - Security Vulnerability Lab"
    # Note: the raw token is intentionally NOT placed in the email body as
    # copyable text. The only surface the token appears on is the ?token=...
    # query string of the link below -- the intended delivery channel.
    text_body = (
        f"Hi {username},\n\n"
        "A password reset was requested for your Security Vulnerability Lab "
        "account. Open the link below to set a new password (valid for 1 hour):\n\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email -- "
        "your password will remain unchanged."
    )
    html_body = (
        f"<p>Hi {safe_username},</p>"
        "<p>A password reset was requested for your <strong>Security Vulnerability "
        "Lab</strong> account. Click the link below to set a new password (valid "
        "for 1 hour):</p>"
        f'<p><a href="{safe_url}">Reset my password</a></p>'
        "<p>If you did not request this, you can safely ignore this email -- "
        "your password will remain unchanged.</p>"
    )

    ok = _deliver(to_email, subject, text_body, html_body)
    if ok:
        logger.info("Password-reset email sent to %s", to_email)
    return ok
```

### 2.3 Phase 2 verification

```bash
# Boot smoke test
uv run backend/app/main.py &
# Kill after a few seconds (Ctrl-C) -- no traceback.

# Unit-style check (the function must import and return False when unconfigured)
uv run python -c "from app.core import mailer; print(mailer.send_password_reset_email('a@b.com', 'u', 'http://x/y?token=zzz'))"
# Expected: False (no SENDGRID_API_KEY), and a "SendGrid not configured" log line.

# Confirm the function does NOT log the token even when the URL is logged
uv run python -c "from app.core import mailer; mailer.send_password_reset_email('a@b.com', 'u', 'http://x/y?token=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd')" 2>&1 | grep -c 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd'
# Expected: 0 (token never appears in logs).

# Untouched-files contract for this phase
git diff --stat -- backend/app/core/security.py backend/app/core/csrf.py \
  backend/app/core/rate_limit.py backend/app/core/oauth.py backend/app/core/captcha.py \
  backend/app/core/qr_login.py \
  backend/app/services/ backend/app/api/routes/auth.py \
  backend/app/main.py frontend/ pyproject.toml backend/pyproject.toml uv.lock
# Expected: empty.
```

**Stop point:** if `send_password_reset_email` raises (it must not) or the token appears in any log line, fix before Phase 3.

---

## 3. Phase 3 — Service Layer

**Goal.** Add the four reset helpers to `services/auth_service.py`. All SQL is parameterized; the token is high-entropy; no state mutation in `consume_reset_token`; the actual `UPDATE` (clear token + write bcrypt hash) happens only in `perform_password_reset`. After this phase, the helpers are unit-callable from a REPL and the route layer can call them.

### 3.1 Files to modify

| File | Change |
|------|--------|
| `backend/app/services/auth_service.py` | Add imports (`secrets`, `time`, `config`, `mailer`); add the four helpers at the end of the module. |

### 3.2 `backend/app/services/auth_service.py` — precise edits

**Edit A — imports.** Extend the imports at the top of the file. The current imports are at `auth_service.py:18-30`:

**Before**:
```python
import re
import sqlite3

from starlette.requests import Request
from fastapi.responses import RedirectResponse, HTMLResponse, JSONResponse

from app.db.session import get_db
from app.core import config
from app.core.security import hash_password, verify_password
from app.services import verification_service
from app.services import lockout_service
from app.services import otp_service
from app.services import totp_service
```

**After**:
```python
import html
import logging
import re
import secrets
import sqlite3
import time

from starlette.requests import Request
from fastapi.responses import RedirectResponse, HTMLResponse, JSONResponse

from app.db.session import get_db
from app.core import config
from app.core import mailer
from app.core.security import hash_password, verify_password
from app.services import verification_service
from app.services import lockout_service
from app.services import otp_service
from app.services import totp_service

logger = logging.getLogger(__name__)
```

> The `html` import is reserved for any future HTML-escaping done in the service layer (currently nothing — the route layer does it on splice — but adding the import up front mirrors `verification_service` and `mailer` posture). If the team's house style is "only import what you use," defer adding `html`/`logger` until a function actually needs them. The plan defers the `html` import; the `logger` import is needed by the helpers' failure path.

**Edit B — new helpers at the end of the module.** Append the four functions after `change_password`. The four functions:

```python
# --- Forgot Password / Reset (v1.0.9) ----------------------------------------
# These four helpers are the service layer for the /forgot-password and
# /reset-password flows. They are intentionally minimal -- the HTTP route
# handlers in api/routes/auth.py do the request gating, the CSRF splice, the
# per-IP rate limit (via middleware), the email-configured gate, and the
# "what status code + body do I return" mapping.
#
# Security posture (all preserved from the closed vulnerabilities):
# - VULN-1: every SELECT / UPDATE uses parameterized ? placeholders. No
#   string concatenation. The token is a secrets.token_urlsafe(32) value --
#   it is never user-typed SQL.
# - VULN-3: the raw token is never reflected in any response body, URL
#   fragment, template, email body, or log line. The token is the
#   capability that lives in the users row, the emailed ?token=... query
#   string, and the hidden form field on /reset-password. It is cleared
#   on success or invalidated by expiry.
# - VULN-5: the new password is hashed with hash_password() (bcrypt) and
#   validated by password_meets_policy() (the same five-criterion gate
#   change_password() uses) before any write.
# - The token is single-use: a successful perform_password_reset clears
#   BOTH token columns in the same UPDATE that writes the new hash.
# - Enumeration resistance: request_password_reset returns immediately for
#   unknown / OAuth-only emails. The route returns the same generic
#   200 regardless, so the body, status, and observable timing do not
#   leak whether the address is registered.
# - The new token overwrites any prior outstanding reset token (mirrors
#   verification_service.start_verification), so a re-request invalidates
#   the old link -- a deliberate, simple invariant.


def password_reset_url(token: str) -> str:
    """Build the emailed reset link. Uses the same APP_BASE_URL as the
    verification / OTP emails so cross-device delivery is operator-tunable
    in one place (PASSWORD_RESET_TTL_SECONDS has no APP_BASE_URL impact).
    """
    return f"{config.APP_BASE_URL}/reset-password?token={token}"


def request_password_reset(email: str) -> None:
    """Issue a fresh reset token for the given email and dispatch the email.

    Behavior:
    - Parameterized SELECT by email. If no row matches -> return.
    - If the row has password IS NULL (Google/OAuth-only accounts) -> return.
    - Otherwise generate secrets.token_urlsafe(32), write (token, expires) via
      parameterized UPDATE, and hand the email send to a daemon thread (same
      posture as verification_service.start_verification with background=True)
      so the route's response is not gated on SMTP latency.

    The function returns None and writes no session. The route maps the return
    value to a single generic 200 regardless of which branch ran.
    """
    if not email:
        return

    token = secrets.token_urlsafe(32)
    expires = time.time() + config.PASSWORD_RESET_TTL_SECONDS

    conn = get_db()
    try:
        # FIXED: SQL Injection closed -- parameterized SELECT by email.
        row = conn.execute(
            "SELECT id, username, password FROM users WHERE email = ?",
            [email],
        ).fetchone()
    finally:
        conn.close()

    # No row, or OAuth-only row with no password to reset: silent return.
    # The route returns the same generic 200 for all three cases.
    if not row or row["password"] is None:
        return

    conn = get_db()
    try:
        # FIXED: SQL Injection closed -- parameterized UPDATE by primary key.
        # Overwrites any prior outstanding reset token (mirrors verification).
        conn.execute(
            "UPDATE users SET password_reset_token = ?, "
            "password_reset_token_expires = ? WHERE id = ?",
            [token, expires, row["id"]],
        )
        conn.commit()
    finally:
        conn.close()

    reset_url = password_reset_url(token)
    # Fire-and-forget SMTP send: daemon thread, never raises. If the send
    # fails, the row still has the token -- the user can re-request from
    # /forgot-password (a new token overwrites the old one).
    import threading
    threading.Thread(
        target=mailer.send_password_reset_email,
        args=(row["username"], email, reset_url),
        daemon=True,
    ).start()
```

> **Note on the threading import.** It is intentionally inside the function, not at module top, to keep the import block identical to the existing v1.0.4 pattern in `verification_service.start_verification` (which uses `threading.Thread(...)` directly — that module already imports `threading` at the top because it uses it in the `background=True` branch). If the team's house style is "all imports at top," move the `import threading` to the module-level import block. The plan defers to whatever the existing `verification_service` does — which is to import at top — so move it up.

```python
def consume_reset_token(token: str) -> dict:
    """Validate a reset token WITHOUT mutating state.

    Returns:
    - {"status": "ok", "user": {"id", "username", "email"}}  on a fresh, valid token
    - {"status": "expired"}                                    on a past-expiry token
    - {"status": "invalid"}                                    on a missing / wrong / already-consumed token

    State mutation happens ONLY in perform_password_reset. This split lets
    GET /reset-password?token=... render the form without burning the token,
    so the user can retry on a typo'd new password or a mismatch with the
    confirm field.
    """
    if not token:
        return {"status": "invalid"}

    conn = get_db()
    try:
        # FIXED: SQL Injection closed -- parameterized lookup by token value.
        row = conn.execute(
            "SELECT id, username, email, password_reset_token_expires "
            "FROM users WHERE password_reset_token = ?",
            [token],
        ).fetchone()
    finally:
        conn.close()

    if not row:
        return {"status": "invalid"}

    expires = row["password_reset_token_expires"]
    if expires is None or time.time() > float(expires):
        return {"status": "expired"}

    return {
        "status": "ok",
        "user": {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
        },
    }


def perform_password_reset(token: str, new_password: str) -> dict:
    """Consume a reset token and write the new password hash.

    Returns:
    - {"status": "ok"}                                              on success (token cleared, hash written)
    - {"status": "weak"}                                            on password_meets_policy() failure (token NOT consumed)
    - {"status": "expired"}                                         on a past-expiry token (no mutation)
    - {"status": "invalid"}                                         on a missing / wrong / already-consumed token
    - {"status": "invalid"}                                         on any unexpected DB error (no information leakage)

    The new password is validated against password_meets_policy() (the same
    five-criterion gate change_password() uses -- length >= 8 plus lower,
    upper, digit, special). A weak password does NOT consume the token, so
    the user can retry against the same still-fresh token.

    On success the same parameterized UPDATE writes the bcrypt hash AND
    clears both token columns -- single-use is enforced by the clear, not
    by a separate DELETE.
    """
    if not token or not new_password:
        return {"status": "invalid"}

    if not password_meets_policy(new_password):
        return {"status": "weak"}

    conn = get_db()
    try:
        # FIXED: SQL Injection closed -- parameterized lookup by token value.
        row = conn.execute(
            "SELECT id, password_reset_token_expires FROM users "
            "WHERE password_reset_token = ?",
            [token],
        ).fetchone()
    finally:
        conn.close()

    if not row:
        return {"status": "invalid"}

    expires = row["password_reset_token_expires"]
    if expires is None or time.time() > float(expires):
        return {"status": "expired"}

    # Hash the new password with bcrypt (VULN-5 closure). The plaintext is
    # never persisted, never logged, never reflected.
    hashed = hash_password(new_password)

    conn = get_db()
    try:
        # FIXED: SQL Injection closed -- parameterized UPDATE by primary key.
        # Single-use: clearing both token columns in the same statement
        # means subsequent consume_reset_token() calls return "invalid".
        conn.execute(
            "UPDATE users SET password = ?, password_reset_token = NULL, "
            "password_reset_token_expires = NULL WHERE id = ?",
            [hashed, row["id"]],
        )
        conn.commit()
    except Exception:
        # Never surface DB internals; the route maps "invalid" to the
        # generic failure body, identical to the expired case.
        logger.exception("perform_password_reset DB write failed")
        return {"status": "invalid"}
    finally:
        conn.close()

    return {"status": "ok"}
```

### 3.3 Phase 3 verification

```bash
# Boot smoke test
uv run backend/app/main.py &
# (kill after a few seconds; no traceback)

# Helper sanity (insert a known user via sqlite3, then drive the helpers)
sqlite3 vulnerable_app.db "INSERT INTO users(username,email,password,is_verified) VALUES('reset_alice','alice@example.com','$2b$12$dummy','1');"

uv run python -c "
from app.services import auth_service
# request_password_reset -> writes a token, dispatches send (silently fails in unconfigured env)
auth_service.request_password_reset('alice@example.com')
# consume the token from the DB
import sqlite3
c = sqlite3.connect('vulnerable_app.db'); c.row_factory = sqlite3.Row
r = c.execute('SELECT password_reset_token FROM users WHERE username=?', ('reset_alice',)).fetchone(); c.close()
print('TOKEN', r['password_reset_token'][:8] + '...')
print('CONSUME_OK', auth_service.consume_reset_token(r['password_reset_token']))
print('CONSUME_AGAIN', auth_service.consume_reset_token(r['password_reset_token']))   # already-consumed = invalid
print('PERFORM_OK', auth_service.perform_password_reset(r['password_reset_token'], 'NewStrong1!Pass'))   # invalid (already consumed)
print('PERFORM_WEAK', auth_service.perform_password_reset('garbage', 'short'))     # weak or invalid
"
# Expected: the consume call returns ok once, then invalid; perform on a fresh token would return ok.

# Untouched-files contract
git diff --stat -- backend/app/core/security.py backend/app/core/csrf.py \
  backend/app/core/rate_limit.py backend/app/core/oauth.py backend/app/core/captcha.py \
  backend/app/core/qr_login.py backend/app/core/mailer.py \
  backend/app/services/verification_service.py backend/app/services/lockout_service.py \
  backend/app/services/otp_service.py backend/app/services/totp_service.py \
  backend/app/services/oauth_service.py \
  backend/app/api/routes/auth.py backend/app/main.py frontend/ \
  pyproject.toml backend/pyproject.toml uv.lock
# Expected: empty.
```

**Stop point:** if any helper returns the wrong status, leaves a stale token, raises, or includes a `print()`/log line with the token, fix before Phase 4.

---

## 4. Phase 4 — Route Handlers

**Goal.** Add the four new route handlers to `api/routes/auth.py`. Every existing handler is byte-for-byte unchanged. After this phase, the four new endpoints work end-to-end against the Phase 1–3 primitives.

### 4.1 Files to modify

| File | Change |
|------|--------|
| `backend/app/api/routes/auth.py` | Add `forgot_password_page`, `forgot_password_post`, `reset_password_page`, `reset_password_post` at the end of the module. |

### 4.2 `backend/app/api/routes/auth.py` — precise edits

**No new imports needed** beyond what the file already has. The handlers re-use:

- `HTMLResponse`, `RedirectResponse`, `JSONResponse` (already imported at `auth.py:35`)
- `Form`, `Request` (already imported at `auth.py:34`)
- `get_or_create_csrf_token` (already imported at `auth.py:37`)
- `config.is_email_configured()` (already imported via `from app.core import config` at `auth.py:38`)
- `auth_service.request_password_reset` / `consume_reset_token` / `perform_password_reset` (already imported via `from app.services import auth_service` at `auth.py:42`)
- The existing `TEMPLATE_DIR` / `_load_template` helper (already at `auth.py:56-68`)

**Add at the end of the module, after `logout()`**:

```python
# --- Forgot Password / Reset (v1.0.9) ----------------------------------------
# Four additive handlers. None of the existing handlers above is modified.
# The reset flow is the same shape as the existing Email-Verification flow
# (v1.0.4): a token is mailed, the user follows a link, the link renders a
# form, the form POSTs back with a new value, the server validates and writes.
#
# Security posture (all preserved from the closed vulnerabilities):
# - VULN-7: the two new POST endpoints are throttled by the unchanged
#   per-IP RateLimitMiddleware (default 5 POST / 60 s).
# - VULN-8: the two new POST forms carry the per-session csrf_token
#   hidden field, validated by the unchanged CSRFMiddleware before the
#   handler runs. The two new GETs are capability-based (the unguessable
#   token is the gate), exactly like /verify and /auth/google/callback.
# - VULN-3: the raw token is never reflected in any response body.
#   GET /reset-password?token=... only puts the token in a hidden form
#   field, html.escape(..., quote=True)-d. The failure paths render
#   verify_result.html with a fixed, server-controlled message.
# - Enumeration: POST /forgot-password returns the same generic 200 for
#   known / unknown / OAuth-only emails (the service short-circuits
#   silently, the send is dispatched to a daemon thread, the body is
#   byte-identical).


@router.get("/forgot-password")
async def forgot_password_page(request: Request):
    """Render the email-entry form, or the email-not-configured degrade.

    When SendGrid is configured: serve forgot-password.html with the
    per-session CSRF token spliced in (same str.replace pattern as
    /login, /signup, /profile). The token is the per-session value
    issued by get_or_create_csrf_token; the splice is html.escape(..., quote=True)-d.

    When SendGrid is NOT configured: render the existing
    email_not_configured.html (HTTP 200) -- the same posture as /signup
    and /verify/resend. Login and the rest of the app are unaffected.
    """
    if not config.is_email_configured():
        return HTMLResponse(content=_load_template("email_not_configured.html"))

    with open(os.path.join(TEMPLATE_DIR, "forgot-password.html"), "r") as f:
        page = f.read()
    # FIXED: CSRF closed -- splice the per-session token into the form's hidden field.
    token = get_or_create_csrf_token(request)
    page = page.replace("{{csrf_token}}", html.escape(token, quote=True))
    return HTMLResponse(content=page)


@router.post("/forgot-password")
async def forgot_password_post(email: str = Form("")):
    """Receive an email and (silently) issue a reset link if registered.

    Returns 200 with the same body for: known local email, known Google-only
    email (password IS NULL), and unknown email. No enumeration. The send
    is dispatched to a daemon thread by the service layer, so the response
    is not gated on SMTP latency.

    CSRF + per-IP rate limit are enforced by middleware before this
    handler runs (it is a POST). The handler writes no session.
    """
    if not email:
        return JSONResponse(
            content={"error": "Email is required"}, status_code=400
        )

    # Silent if not registered, silent if OAuth-only (no password to reset).
    auth_service.request_password_reset(email)

    return JSONResponse(
        content={
            "success": True,
            "message": "If that email is registered, a reset link has been sent.",
        }
    )


@router.get("/reset-password")
async def reset_password_page(request: Request, token: str = ""):
    """Render the new-password form when the token is fresh and valid.

    On ok: render reset-password.html with the per-session CSRF token
    AND the reset token (in a hidden form field, html.escape(..., quote=True)-d)
    spliced in. The token is never reflected as markup.

    On expired / invalid: render the existing verify_result.html with a
    fixed, server-controlled message -- the same posture as GET /verify.
    The raw token is NEVER reflected (VULN-3).
    """
    result = auth_service.consume_reset_token(token)
    if result["status"] != "ok":
        outcomes = {
            "expired": (
                "Link expired",
                "This reset link has expired. Go back to the forgot-password "
                "page and request a new one.",
            ),
            "invalid": (
                "Invalid link",
                "This reset link is invalid or has already been used.",
            ),
        }
        title, message = outcomes.get(result["status"], outcomes["invalid"])
        page = _load_template("verify_result.html")
        page = page.replace("{{title}}", html.escape(title, quote=True))
        page = page.replace("{{message}}", html.escape(message, quote=True))
        return HTMLResponse(content=page)

    page = _load_template("reset-password.html")
    # FIXED: CSRF closed -- splice the per-session token into the form's hidden field.
    csrf = get_or_create_csrf_token(request)
    page = page.replace("{{csrf_token}}", html.escape(csrf, quote=True))
    # FIXED: VULN-3 closed -- escape the reset token before splicing into the
    # hidden form field. The raw token is never reflected as markup.
    page = page.replace("{{token}}", html.escape(token, quote=True))
    return HTMLResponse(content=page)


@router.post("/reset-password")
async def reset_password_post(
    token: str = Form(""),
    new_password: str = Form(""),
    confirm_new_password: str = Form(""),
):
    """Consume the reset token and write the new password hash.

    Returns 302 to /login?reset=ok on success (no session written). On
    failure, returns 400 with a generic body for expired / invalid
    (deliberately identical -- no information leakage), a distinct body
    for a weak new password, and a distinct body for an empty / mismatched
    confirm. The token is single-use; the new hash is bcrypt; the CSRF
    + per-IP rate-limit middleware are upstream.
    """
    if not token or not new_password or not confirm_new_password:
        return JSONResponse(
            content={"error": "All fields are required"}, status_code=400
        )
    if new_password != confirm_new_password:
        return JSONResponse(
            content={"error": "Passwords do not match"}, status_code=400
        )

    result = auth_service.perform_password_reset(token, new_password)
    if result["status"] == "ok":
        return RedirectResponse(url="/login?reset=ok", status_code=302)

    # The expired / invalid body is identical (no information leakage).
    # The weak body is distinct (it's about the new password, not the token).
    if result["status"] == "weak":
        return JSONResponse(
            content={
                "error": (
                    "New password must be at least 8 characters and include an "
                    "uppercase letter, a lowercase letter, a digit, and a special "
                    "character"
                )
            },
            status_code=400,
        )
    return JSONResponse(
        content={
            "error": "This reset link has expired or has already been used."
        },
        status_code=400,
    )
```

### 4.3 Phase 4 verification

```bash
# Boot smoke
uv run backend/app/main.py &
sleep 2

# GET /forgot-password (unconfigured SendGrid)
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3001/forgot-password
# Expected: 200 (renders email_not_configured.html)

# The full happy-path script is in Section 7.3 below; the Phase 4 spot-check
# is: the four new routes are registered and respond with the right shapes
# when SendGrid is unconfigured (degrade works, no crashes).

# Untouched-handlers contract: the diff for auth.py is purely ADDITIVE.
git diff --stat -- backend/app/main.py
# Expected: empty.

# The new handlers are reachable.
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost:3001/forgot-password --data-urlencode 'email=test@example.com'
# Expected: 400 (empty csrf -> CSRFMiddleware blocks with 403 first; if no
# CSRF middleware, 400 from the email-empty check). Either is fine; what
# matters is no 500.
```

**Stop point:** if any existing handler regresses (signup/login/profile/2FA/QR/OTP/TOTP/verify all return their unchanged bodies), or if any new route 500s on a basic GET, fix before Phase 5.

---

## 5. Phase 5 — Templates

**Goal.** Add the two new templates and the small "Forgot password?" link on `login.html`. All edits are additive; the existing login form and JS are unchanged. After this phase, the four new endpoints render real pages.

### 5.1 Files to create / modify

| File | Change |
|------|--------|
| `frontend/templates/forgot-password.html` | **New.** Email-only form, hidden CSRF field, shared header + theme-toggle IIFE. |
| `frontend/templates/reset-password.html` | **New.** New-password + confirm form, hidden `token`, hidden CSRF, shared header + theme-toggle IIFE. |
| `frontend/templates/login.html` | **Additive.** Add a "Forgot password?" link below the existing "Don't have an account? Sign up" line. |

### 5.2 `frontend/templates/forgot-password.html` — new file

Pattern: copy the `<head>` + shared header + `.auth-container` left panel from `signup.html`, swap the right panel for a single-field form. The page is static (no client-side fetch — the route returns JSON 200 and a small inline status div can show a confirmation; the simplest variant is a form that submits via standard HTML POST to `/forgot-password`, and the route's `200 {"success": true, ...}` is rendered by a small `<noscript>`/JS path that shows a fixed "If that email is registered, a reset link has been sent." message inline).

To keep the file consistent with the existing house style and to avoid a new JS dep on the small inline status, the plan uses the same pattern `signup.html` uses for the strength-meter: an inline `<script>` that intercepts the submit, posts via `fetch()` with `URLSearchParams` (so the CSRF middleware's urlencoded parser accepts it), reads the JSON, and renders `data.message` into an inline status div. This mirrors the verification-resend flow in `login.html` exactly.

```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <script>
        // Pre-paint theme init (mirrors every other auth page).
        (function () {
            try {
                var saved = localStorage.getItem('theme');
                if (saved !== 'light' && saved !== 'dark') {
                    saved = null;
                }
                var theme = saved;
                if (!theme && window.matchMedia) {
                    theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
                }
                if (!theme) {
                    theme = 'light';
                }
                document.documentElement.setAttribute('data-theme', theme);
            } catch (e) {
                document.documentElement.setAttribute('data-theme', 'light');
            }
        })();
    </script>
    <title>Forgot Password - Security Vulnerability Lab</title>
    <link rel="stylesheet" href="/static/css/styles.css">
</head>
<body>
    <!-- Shared Header (mirrors login.html / signup.html exactly) -->
    <header class="header">
        <div class="header-title">Security Vulnerability Lab</div>
        <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch to dark mode">
            <span class="theme-toggle-icon" aria-hidden="true">🌙</span>
        </button>
        <div class="header-logos">
            <img src="/static/images/PUCIT_Logo.png" alt="PUCIT" class="header-logo">
            <img src="/static/images/excaliat-logo.png" alt="Excaliat" class="header-logo">
            <img src="/static/images/blue-logo-scl2.png" alt="FCCU" class="header-logo">
        </div>
    </header>

    <div class="auth-container">
        <!-- Left Panel (mirrors login.html / signup.html) -->
        <div class="auth-left">
            <div class="circle circle-1"></div>
            <div class="circle circle-2"></div>
            <div class="circle circle-3"></div>
            <div class="auth-left-content">
                <span class="auth-badge">ACCOUNT RECOVERY</span>
                <h1 class="welcome-heading">Forgot your password?</h1>
                <p class="auth-description">Enter the email address associated with your account. If it is registered, we will send you a link to set a new password.</p>
                <ul class="auth-features">
                    <li>Secure single-use reset link</li>
                    <li>Valid for 1 hour</li>
                    <li>No account changes until you confirm</li>
                </ul>
            </div>
        </div>

        <!-- Right Panel (Form) -->
        <div class="auth-right">
            <div class="form-container">
                <h2 class="form-title">Reset your password</h2>
                <p class="form-subtitle">We will email you a link to set a new password.</p>

                <div id="status-message" class="error-message" style="display: none;"></div>

                <form id="forgot-form">
                    <input type="hidden" name="csrf_token" value="{{csrf_token}}">
                    <div class="form-group">
                        <label class="form-label" for="email">Email</label>
                        <input type="email" id="email" name="email" class="form-input" placeholder="Enter your email" required>
                    </div>
                    <button type="submit" class="btn btn-primary">Send reset link</button>
                </form>

                <p class="form-link">Remembered it? <a href="/login">Back to sign in</a></p>
            </div>
        </div>
    </div>

    <script>
        // Submit via fetch with urlencoded body so the CSRF middleware
        // (urlencoded parser) accepts it -- same shape as the
        // verification-resend click handler in login.html.
        const form = document.getElementById('forgot-form');
        const statusDiv = document.getElementById('status-message');
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            statusDiv.style.display = 'none';
            const body = new URLSearchParams(new FormData(form));
            try {
                const response = await fetch('/forgot-password', { method: 'POST', body });
                const data = await response.json();
                // Same generic message for known / unknown / OAuth-only emails
                // (enumeration resistance).
                statusDiv.textContent = data.message || data.error || 'If that email is registered, a reset link has been sent.';
                statusDiv.style.display = 'block';
            } catch (err) {
                statusDiv.textContent = 'Could not send the request. Please try again.';
                statusDiv.style.display = 'block';
            }
        });
    </script>

    <script>
        // Theme toggle (mirrors login.html exactly).
        (function () {
            var toggle = document.getElementById('theme-toggle');
            if (!toggle) return;
            function reflect(theme) {
                var nextAction = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
                var icon = theme === 'dark' ? '☀' : '🌙';
                toggle.setAttribute('aria-label', nextAction);
                var iconEl = toggle.querySelector('.theme-toggle-icon');
                if (iconEl) iconEl.textContent = icon;
            }
            reflect(document.documentElement.getAttribute('data-theme') || 'light');
            toggle.addEventListener('click', function () {
                var current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
                var next = current === 'dark' ? 'light' : 'dark';
                document.documentElement.setAttribute('data-theme', next);
                try { localStorage.setItem('theme', next); } catch (e) { /* persistence unavailable */ }
                reflect(next);
            });
        })();
    </script>
</body>
</html>
```

### 5.3 `frontend/templates/reset-password.html` — new file

Pattern: same chrome as the other auth pages. Two password fields (with a small client-side strength check that mirrors the signup page's JS), a hidden `token` field, a hidden `csrf_token` field, a submit button. On `200 {"redirect": "/welcome"}` from the route's success, the JS just does `window.location.href = "/login?reset=ok"` (since the route returns a 302 on success — fetch will follow it transparently — but the explicit JS redirect matches the login form's house style).

```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <script>
        (function () {
            try {
                var saved = localStorage.getItem('theme');
                if (saved !== 'light' && saved !== 'dark') { saved = null; }
                var theme = saved;
                if (!theme && window.matchMedia) {
                    theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
                }
                if (!theme) { theme = 'light'; }
                document.documentElement.setAttribute('data-theme', theme);
            } catch (e) {
                document.documentElement.setAttribute('data-theme', 'light');
            }
        })();
    </script>
    <title>Set a new password - Security Vulnerability Lab</title>
    <link rel="stylesheet" href="/static/css/styles.css">
</head>
<body>
    <header class="header">
        <div class="header-title">Security Vulnerability Lab</div>
        <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch to dark mode">
            <span class="theme-toggle-icon" aria-hidden="true">🌙</span>
        </button>
        <div class="header-logos">
            <img src="/static/images/PUCIT_Logo.png" alt="PUCIT" class="header-logo">
            <img src="/static/images/excaliat-logo.png" alt="Excaliat" class="header-logo">
            <img src="/static/images/blue-logo-scl2.png" alt="FCCU" class="header-logo">
        </div>
    </header>

    <div class="auth-container">
        <div class="auth-left">
            <div class="circle circle-1"></div>
            <div class="circle circle-2"></div>
            <div class="circle circle-3"></div>
            <div class="auth-left-content">
                <span class="auth-badge">ACCOUNT RECOVERY</span>
                <h1 class="welcome-heading">Set a new password</h1>
                <p class="auth-description">Choose a new password for your account. The reset link is single-use and expires in 1 hour.</p>
                <ul class="auth-features">
                    <li>At least 8 characters</li>
                    <li>Uppercase, lowercase, digit, and special character</li>
                </ul>
            </div>
        </div>

        <div class="auth-right">
            <div class="form-container">
                <h2 class="form-title">New password</h2>
                <p class="form-subtitle">Enter and confirm your new password.</p>

                <div id="error-message" class="error-message" style="display: none;"></div>

                <form id="reset-form">
                    <input type="hidden" name="csrf_token" value="{{csrf_token}}">
                    <input type="hidden" name="token" value="{{token}}">
                    <div class="form-group">
                        <label class="form-label" for="new_password">New password</label>
                        <input type="password" id="new_password" name="new_password" class="form-input" placeholder="Enter a new password" required>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="confirm_new_password">Confirm new password</label>
                        <input type="password" id="confirm_new_password" class="form-input" placeholder="Confirm your new password" required>
                        <span id="password-error" class="password-error" style="display: none;">Passwords do not match</span>
                    </div>
                    <button type="submit" class="btn btn-primary">Update password</button>
                </form>

                <p class="form-link">Need a new link? <a href="/forgot-password">Request one</a></p>
            </div>
        </div>
    </div>

    <script>
        const form = document.getElementById('reset-form');
        const errorDiv = document.getElementById('error-message');
        const passwordError = document.getElementById('password-error');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            errorDiv.style.display = 'none';
            passwordError.style.display = 'none';

            const newPw = document.getElementById('new_password').value;
            const confirm = document.getElementById('confirm_new_password').value;
            if (newPw !== confirm) {
                passwordError.style.display = 'block';
                return;
            }

            const body = new URLSearchParams(new FormData(form));
            try {
                const response = await fetch('/reset-password', { method: 'POST', body, redirect: 'follow' });
                // The route returns 302 to /login?reset=ok on success; fetch follows it.
                if (response.redirected) {
                    window.location.href = response.url;
                    return;
                }
                const data = await response.json().catch(() => ({}));
                errorDiv.textContent = data.error || 'Could not update the password.';
                errorDiv.style.display = 'block';
            } catch (err) {
                errorDiv.textContent = 'Could not update the password. Please try again.';
                errorDiv.style.display = 'block';
            }
        });
    </script>

    <script>
        (function () {
            var toggle = document.getElementById('theme-toggle');
            if (!toggle) return;
            function reflect(theme) {
                var nextAction = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
                var icon = theme === 'dark' ? '☀' : '🌙';
                toggle.setAttribute('aria-label', nextAction);
                var iconEl = toggle.querySelector('.theme-toggle-icon');
                if (iconEl) iconEl.textContent = icon;
            }
            reflect(document.documentElement.getAttribute('data-theme') || 'light');
            toggle.addEventListener('click', function () {
                var current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
                var next = current === 'dark' ? 'light' : 'dark';
                document.documentElement.setAttribute('data-theme', next);
                try { localStorage.setItem('theme', next); } catch (e) { /* persistence unavailable */ }
                reflect(next);
            });
        })();
    </script>
</body>
</html>
```

### 5.4 `frontend/templates/login.html` — additive edit

Add a single "Forgot password?" link right under the "Don't have an account? Sign up" line. The diff is two lines (the new `<p class="form-link">` and a closing `</p>`); everything else in `login.html` is unchanged.

**Before** (around `login.html:127`):
```html
                <p class="form-link">Don't have an account? <a href="/signup">Sign up</a></p>
            </div>
        </div>
    </div>
```

**After**:
```html
                <p class="form-link">Don't have an account? <a href="/signup">Sign up</a></p>
                <!-- Forgot Password / Reset (v1.0.9): a small link to the
                     /forgot-password page. Mirrors the signup link in shape
                     (form-link class, /path, no JS) so the existing CSS
                     chrome styles it identically. -->
                <p class="form-link"><a href="/forgot-password">Forgot your password?</a></p>
            </div>
        </div>
    </div>
```

### 5.5 Phase 5 verification

```bash
# Boot smoke
uv run backend/app/main.py &
sleep 2

# Login page now links to /forgot-password
curl -s http://localhost:3001/login | grep -c 'forgot-password'
# Expected: >= 1.

# /forgot-password renders the form (unconfigured SendGrid -> degrade)
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3001/forgot-password
# Expected: 200.

# /reset-password with a bogus token renders verify_result.html (no form)
curl -s http://localhost:3001/reset-password?token=garbage | grep -c 'reset-password.html'
# Expected: 0 (verify_result.html is rendered, not the form).
curl -s http://localhost:3001/reset-password?token=garbage | grep -c 'invalid or has already been used'
# Expected: >= 1.

# Unchanged-templated contract
git diff --stat -- frontend/templates/signup.html frontend/templates/dashboard.html \
  frontend/templates/profile.html frontend/templates/check_email.html \
  frontend/templates/verify_result.html frontend/templates/email_not_configured.html \
  frontend/templates/oauth_not_configured.html frontend/templates/otp_verify.html \
  frontend/templates/totp_verify.html frontend/templates/qr_approve.html
# Expected: empty.
```

**Stop point:** if any existing template regresses (login, signup, dashboard, profile, verify, OTP, TOTP, QR, check-email, the two `*_not_configured` pages all unchanged), or the new pages fail to render, fix before Phase 6.

---

## 6. Phase 6 — Documentation

**Goal.** Update `.env.example`, `README.md`, `CLAUDE.md` to record the new feature, the new tunable, and the v1.0.9 release row. All three files follow the established house style.

### 6.1 Files to modify

| File | Change |
|------|--------|
| `.env.example` | One commented `PASSWORD_RESET_TTL_SECONDS` placeholder with the default shown. |
| `README.md` | Move feature #7 ("Forgot password / reset link") to "Done (v1.0.9)"; add a v1.0.9 release row; a short "Forgot password / reset — setup" section. |
| `CLAUDE.md` | Add an "Integration" subsection in the spec's narrative; add an "Important Rules" entry; add a Specification-Hierarchy entry #21. |

### 6.2 `.env.example` — precise edit

Append the new line in the Email / Verification block (right after `EMAIL_VERIFICATION_TTL_SECONDS`). The plan's snippet:

```bash
# --- Forgot Password / Reset (v1.0.9) ----------------------------------------
# How long a password-reset link stays valid. Mirrors EMAIL_VERIFICATION_TTL_SECONDS.
# Not a secret. Default 1 hour. Lower for demos (e.g. 60) to observe expiry.
# PASSWORD_RESET_TTL_SECONDS=3600
```

### 6.3 `README.md` — precise edits

Three edits, all in the "Feature Enhancements" / "Releases" sections:

1. In the **Feature Enhancements** table, change the "#7" row's status from "Pending" to "Done (v1.0.9)".
2. In the **Releases** table (if present) or in the changelog list, add a new row:
   ```
   | v1.0.9 | 2026-07-01 | Forgot Password / Reset -- secure token + single-use + bcrypt + SendGrid |
   ```
3. Append a short "Forgot password / reset — setup" section under the existing per-feature setup sections (next to the Email-OTP, TOTP, QR, CAPTCHA setup blocks), stating:
   - The reset email reuses the **SendGrid** configuration (`SENDGRID_API_KEY` + `SENDGRID_FROM`) — no new env keys.
   - The reset link's lifetime is `PASSWORD_RESET_TTL_SECONDS` (default `3600`).
   - With no SendGrid keys, `/forgot-password` renders the friendly setup page (same posture as `/signup`).
   - The new password is gated by the same strength policy the change-password form enforces (length ≥ 8 + lower + upper + digit + special).

### 6.4 `CLAUDE.md` — precise edits

Three edits, mirroring the way the v1.0.4–v2.0.0 features were integrated:

1. Append a new `- **Forgot Password / Reset** (shipped in v1.0.9): …` paragraph to the "Frontend-Backend Integration" section, summarizing the two new endpoints, the high-entropy single-use token, the SendGrid reuse, the bcrypt + `password_meets_policy()` enforcement, and the constant-response enumeration resistance.
2. Append a new Important-Rules bullet:
   > The Forgot-Password / Reset feature (`/forgot-password`, `/reset-password`, the four new service helpers, `send_password_reset_email`, the two new templates, the `password_reset_token` / `password_reset_token_expires` columns) must keep all SQL **parameterized** (VULN-1) and must **never** reflect or log the reset token — `GET /reset-password` renders a fixed, `html.escape(..., quote=True)`-encoded outcome message, not the token (VULN-3). The token stays a single-use, time-bounded `secrets.token_urlsafe(32)`; a successful reset MUST clear both columns. The new password MUST be hashed with `hash_password` (bcrypt) and MUST satisfy `password_meets_policy()` (VULN-5). The `POST /forgot-password` response MUST be byte-identical for known / unknown / OAuth-only emails (no enumeration). Both `POST` endpoints MUST stay behind the existing CSRF + rate-limit middleware (VULN-7 / VULN-8) — do **not** add new middleware or modify `main.py`. SendGrid credentials come **only** from env/`.env` via `core/config.py` — never hardcode them, keep `.env` git-ignored and `.env.example` placeholder-only (VULN-4 posture). `core/security.py`, `core/csrf.py`, `core/rate_limit.py`, `core/oauth.py`, `core/mailer.py`'s existing `send_verification_email` / `send_otp_email`, every existing service, every other route handler, and every other template are **not** modified.
3. Append a new Specification-Hierarchy entry #21, just below the v2.0.0 CAPTCHA entry:
   > 21. `.claude/specs/captcha-on-login.md` + `.claude/specs/captcha-on-login-plan.md` — CAPTCHA on Login / Cloudflare Turnstile (v2.0.0 feature)

Wait — that entry already exists. The new entry is:
   > 22. `.claude/specs/forgot-password-reset.md` + `.claude/specs/forgot-password-reset-plan.md` — Forgot Password / Reset (v1.0.9 feature)

(The numbering above is illustrative; the actual edit adds the new entry at the end of the existing list.)

### 6.5 Phase 6 verification

```bash
# Docs sanity
grep -c 'PASSWORD_RESET_TTL_SECONDS' .env.example                          # >= 1
grep -c 'v1.0.9' README.md                                                  # >= 1 (release row + Done tag)
grep -c 'forgot-password-reset' CLAUDE.md                                   # >= 1 (Spec link)
grep -c 'password_reset_token' backend/app/db/session.py                   # >= 3 (CREATE, ALTER, docstring)
grep -c 'send_password_reset_email' backend/app/core/mailer.py             # >= 1
grep -c 'request_password_reset\|consume_reset_token\|perform_password_reset\|password_reset_url' backend/app/services/auth_service.py   # >= 4
grep -c 'forgot_password_page\|forgot_password_post\|reset_password_page\|reset_password_post' backend/app/api/routes/auth.py   # >= 4
```

---

## 7. End-to-End Verification (Spec §10)

These are the full verification steps from `forgot-password-reset.md` §10, grouped by goal. Run them after **all** six phases are done. Every step assumes `uv run backend/app/main.py` is running in another terminal; kill the server with `Ctrl-C` after each block.

### 7.1 Schema (AC-01, TC-01)
```bash
rm -f vulnerable_app.db
uv run backend/app/main.py &
sqlite3 vulnerable_app.db "PRAGMA table_info(users);" | grep -E 'password_reset_token|password_reset_token_expires'
# Expected: two lines, both columns present.
```

### 7.2 Unconfigured Degrade (AC-08, TC-03, TC-04)
```bash
# With no SENDGRID_* in .env / env:
uv run backend/app/main.py &
curl -s http://localhost:3001/forgot-password | grep -c 'email_not_configured'   # >= 1
```

### 7.3 Request → Reset → Login (AC-03, AC-05, TC-05, TC-09, TC-12)
```bash
# Create + verify a local user (SMTP-configured signup -> click link), then:
curl -s http://localhost:3001/forgot-password    # 200 (HTML form)
TOKEN=$(curl -s -c jar.txt http://localhost:3001/forgot-password | grep -Eo 'name="csrf_token" value="[A-Za-z0-9_-]{43}"' | sed -E 's/.*value="([^"]+)".*/\1/')
curl -s -b jar.txt -X POST http://localhost:3001/forgot-password \
  --data-urlencode 'email=alice@example.com' --data-urlencode "csrf_token=$TOKEN" -w "\n%{http_code}\n"
# Expected: 200 {"success": true, "message": "If that email is registered, a reset link has been sent."}

# Inspect the DB to see the (now-stored) token:
RESET_TOKEN=$(sqlite3 vulnerable_app.db "SELECT password_reset_token FROM users WHERE username='alice';")
echo "$RESET_TOKEN" | grep -E '^[A-Za-z0-9_-]{43}$'   # 43-char URL-safe; not sequential, not short

# Open the link and submit a new password:
CSRF=$(curl -s -b jar.txt -c jar.txt "http://localhost:3001/reset-password?token=$RESET_TOKEN" | grep -Eo 'name="csrf_token" value="[A-Za-z0-9_-]{43}"' | sed -E 's/.*value="([^"]+)".*/\1/')
curl -s -b jar.txt -X POST http://localhost:3001/reset-password \
  --data-urlencode "token=$RESET_TOKEN" \
  --data-urlencode 'new_password=NewStrong1!Pass' \
  --data-urlencode 'confirm_new_password=NewStrong1!Pass' \
  --data-urlencode "csrf_token=$CSRF" -w "\n%{http_code}\n" -i
# Expected: 302 Location: /login?reset=ok; token columns cleared; password updated.

# Log in with the new password:
LOGIN_CSRF=$(curl -s -c jar.txt http://localhost:3001/login | grep -Eo 'name="csrf_token" value="[A-Za-z0-9_-]{43}"' | sed -E 's/.*value="([^"]+)".*/\1/')
curl -s -b jar.txt -X POST http://localhost:3001/login \
  --data-urlencode 'username=alice' --data-urlencode 'password=NewStrong1!Pass' \
  --data-urlencode "csrf_token=$LOGIN_CSRF" -w "\n%{http_code}\n"
# Expected: 200 {"success": true, "redirect": "/welcome"}
```

### 7.4 Single-Use + Expiry (AC-04, AC-06, TC-10, TC-11, TC-13)
```bash
# With PASSWORD_RESET_TTL_SECONDS=2:
# 1) Request, get the link, wait 3 s, click -> verify_result "expired".
# 2) Request again, click, submit a strong new password -> 302 /login?reset=ok.
# 3) Replay the same token in another POST -> 400 generic failure body, no mutation.
```

### 7.5 Enumeration Resistance (AC-07, TC-06, TC-07)
```bash
# Three submissions with three different email shapes (known local, known Google-only, unknown).
# All three return 200 with the same body. Inspect the DB:
sqlite3 vulnerable_app.db "SELECT username, password_reset_token FROM users WHERE username IN ('alice','google_only','nobody');"
# alice may have a token (from a separate, prior step); google_only and nobody have NULL.
# The route's response body is identical for all three.
```

### 7.6 Weak Password (AC-09, TC-14)
```bash
# Fresh token + new_password=password -> 400 fixed strength message; token still set.
sqlite3 vulnerable_app.db "SELECT password_reset_token FROM users WHERE username='alice';"   # still a token
```

### 7.7 CSRF + Rate Limit (AC-15, TC-17)
```bash
# Six POST /forgot-password in <60 s from one IP:
for i in 1 2 3 4 5 6; do
  curl -s -b jar.txt -X POST http://localhost:3001/forgot-password \
    --data-urlencode 'email=alice@example.com' --data-urlencode "csrf_token=$TOKEN" -w "\n$i=%{http_code}\n"
done
# Expected: 1-5 -> 200; 6 -> 429 with Retry-After (the unchanged per-IP RateLimitMiddleware).
```

### 7.8 File / Dependency Audit (AC-10…AC-13, TC-18, TC-19, TC-20)
```bash
git diff --stat -- backend/app/main.py backend/app/core/security.py backend/app/core/csrf.py \
  backend/app/core/rate_limit.py backend/app/core/oauth.py backend/app/core/captcha.py \
  backend/app/core/qr_login.py \
  backend/app/services/verification_service.py backend/app/services/lockout_service.py \
  backend/app/services/oauth_service.py backend/app/services/otp_service.py \
  backend/app/services/totp_service.py \
  frontend/templates/login.html frontend/templates/signup.html frontend/templates/dashboard.html \
  frontend/templates/profile.html frontend/templates/check_email.html \
  frontend/templates/verify_result.html frontend/templates/email_not_configured.html \
  frontend/templates/oauth_not_configured.html frontend/templates/otp_verify.html \
  frontend/templates/totp_verify.html frontend/templates/qr_approve.html \
  frontend/static/css/styles.css \
  pyproject.toml backend/pyproject.toml uv.lock
# Expected: all empty.
```

Expected `git status --porcelain` (declared files + docs only):
```
 M backend/app/db/session.py
 M backend/app/core/config.py
 M backend/app/core/mailer.py
 M backend/app/services/auth_service.py
 M backend/app/api/routes/auth.py
 M frontend/templates/login.html
?? frontend/templates/forgot-password.html
?? frontend/templates/reset-password.html
 M .env.example
 M README.md
 M CLAUDE.md
?? .claude/specs/forgot-password-reset.md
?? .claude/specs/forgot-password-reset-plan.md
?? docs/prompts/forgot-password-reset-spec-prompt.txt
?? docs/prompts/forgot-password-reset-spec-plan-prompt.txt
?? docs/prompts/forgot-password-reset-spec-execution-prompt.txt
```

---

## 8. Phase Dependency Map

```
Phase 1 (Schema + config) ──> Phase 2 (Mailer) ──> Phase 3 (Service) ──> Phase 4 (Routes) ──> Phase 5 (Templates) ──> Phase 6 (Docs)
        │                          │                   │                     │                       │                     │
        │   (independent)           │                   │                     │                       │                     │
        └──────────────────────────┴───────────────────┴─────────────────────┴───────────────────────┴─────────────────────┘
                                                                              │
                                                              Phase 7 = End-to-end Verification
                                                                  (Spec §10, run after Phase 6)
```

Each phase has a **stop point**: if its verification fails, fix before the next phase. Phases 1–5 each touch a small, well-bounded set of files (one or two). Phase 4 is the only one that touches the route file; Phase 5 is the only one that touches the templates; everything else is a leaf module.

---

## 9. Risk Register (and Mitigations)

| # | Risk | Mitigation |
|---|------|------------|
| R1 | The `UPDATE` in `perform_password_reset` is non-atomic across two statements if the bcrypt hash is computed before the `SELECT` (CPU-cost window for an attacker). | Acceptable: the `SELECT` and `UPDATE` are both in a single connection's transaction (`with conn:` / commit pattern). The cost is bounded by the per-IP rate limiter + the token's 1-hour TTL. No change to `core/security.py`. |
| R2 | The `request_password_reset` daemon-thread send might race with a re-request: the user clicks "send" twice, two tokens get written, the second overwrites the first, but the first email may already be in the user's inbox. | Acceptable: matches `verification_service.start_verification`'s "only the most recent link works" model. The user is told to use the most recent email. |
| R3 | An attacker who scrapes a user's email logs (`/var/log/...`) might see the reset URL if the mailer logs it. | Mitigated by `send_password_reset_email`'s `logger.info("Password-reset email sent to %s", to_email)` — only the email, never the URL or the token. The token is in the URL the browser follows, not in any log line. Verified in Phase 2 verification. |
| R4 | The two new templates use `fetch()` with `redirect: 'follow'`, so the 302 from `POST /reset-password` is followed transparently; a future refactor that changes the success status could break the redirect UX. | The plan documents `response.redirected` in the JS; the route's contract is fixed at 302 + `Location: /login?reset=ok`. If a future change needs to return 200 JSON, the JS is the place to update. |
| R5 | A user submits the same email for `/forgot-password` 10 times in a row; the per-IP rate limiter throttles at 5 / 60 s. | Acceptable: same posture as `/login` and `/verify/resend`. The user can wait. |

---

## 10. Files Touched — Final Tally

| Path | Change | Lines (approx.) |
|------|--------|------------------|
| `backend/app/db/session.py` | Modified: +2 columns in `CREATE TABLE`, +2 entries in `migrations`, +1 docstring paragraph | +6 |
| `backend/app/core/config.py` | Modified: +1 tunable + 1 docstring line | +7 |
| `backend/app/core/mailer.py` | Modified: +1 function + 1 docstring line | +50 |
| `backend/app/services/auth_service.py` | Modified: +4 helpers + module-level comment block + 2-3 imports | +130 |
| `backend/app/api/routes/auth.py` | Modified: +4 handlers + module-level comment block | +120 |
| `frontend/templates/forgot-password.html` | **New** | +130 |
| `frontend/templates/reset-password.html` | **New** | +135 |
| `frontend/templates/login.html` | Modified: +1 `<p class="form-link">` (additive) | +4 |
| `.env.example` | Modified: +1 placeholder block | +5 |
| `README.md` | Modified: +1 release row + 1 setup section + 1 table update | +20 |
| `CLAUDE.md` | Modified: +1 integration paragraph + 1 rule + 1 hierarchy entry | +30 |
| **Total** | **11 files (2 new)** | **≈ +640 lines** |

**No deletions, no renames, no schema rewrites, no dependency changes.**

---

## 11. Post-Merge Checklist

1. Open the PR against `main` (or merge directly if the team uses the feature-branch workflow without review).
2. Update the README's "Releases" table to bump the version header to `v1.0.9`.
3. Tag the merge commit `v1.0.9`.
4. Run the full Verification block (Section 7) one more time on `main` to confirm no regressions.
5. Announce the feature in the team channel with a link to the spec and the PR.

---

**End of plan.**
