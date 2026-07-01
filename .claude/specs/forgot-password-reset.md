# Software Specification Document — Forgot Password / Reset

**Version:** 1.0.0
**Last Updated:** 2026-07-01
**Target Release Tag:** v1.0.9
**Parent Documents:** [PRD.md](../../docs/PRD.md), [TDD.md](../../docs/TDD.md), [app-foundation.md](./app-foundation.md), [email-verification-on-signup.md](./email-verification-on-signup.md)
**Tracking Issue:** [Forgot Password / Reset — README "Feature Enhancements" #7](https://github.com/arifpucit/vuln-web-app/issues)

---

## 1. Overview / Purpose

This document specifies the **Forgot Password / Reset** enhancement. It is item #7 ("Forgot password / reset link") in the README's "Feature Enhancements" table. A user who has forgotten their password submits the email address associated with their account at **`/forgot-password`**; the application emails a single-use, time-limited reset link; the user opens the link at **`/reset-password?token=...`** and sets a new password.

**Posture — secure baseline, like every shipped feature since v0.1.0.** The project's eight original OWASP Top 10 vulnerabilities (VULN-1…VULN-8) are closed and stay closed. Unlike the **v0.1.0 baseline**, which deliberately shipped a vulnerable login/signup/search/cookies surface as a teaching artefact, this feature is **secure on first ship**: high-entropy token, single-use, time-bounded, parameterised SQL, no token reflection, no enumeration, no new dependency. The earlier lab posture lives on the `v0.1.0` tag for students to check out; the `main` branch is a hardened reference, and new features add hardening, never remove it (see `CLAUDE.md` "Project Context" and the "permanent fixes" rule).

The feature is built entirely on the project's existing primitives, with **no new third-party dependency**:

- **The reset token reuses the verification-token model** from `services/verification_service.py` — same `secrets.token_urlsafe(32)` (256-bit), same single-use semantics (cleared on success), same `time.time()`-based expiry column. Only the column names change (`password_reset_token` / `password_reset_token_expires`) so the verification flow is unaffected.
- **The email is delivered through the existing `core/mailer.py` SendGrid transport** (stdlib `urllib`, no new dependency — same posture as verification and OTP emails).
- **The new password is hashed with the existing `core/security.py` bcrypt** primitives (`hash_password` / `verify_password`, cost 12, VULN-5 closure kept) and run through the existing `auth_service.password_meets_policy()` strength gate (length ≥ 8 + lower + upper + digit + special) — the same gate the change-password flow already enforces.
- **The reset request and the reset submit are both `POST`s**, so the existing synchronizer-token `CSRFMiddleware` (VULN-8) and per-IP `RateLimitMiddleware` (VULN-7) cover them — **no new middleware**.

**Enumeration posture (deliberate, consistent with `login()`).** The `/forgot-password` response, the email-send outcome, and the response time do **not** reveal whether the submitted email is registered — a request for an unknown email and a request for a known email return the same body, the same `200`, and the same wall-clock shape. The reset-submit page at `/reset-password?token=...` reveals nothing about which account the token belongs to, and the JSON response is identical for "valid/expired/wrong token" so a probe of the form leaks nothing. The only enumeration signal is the email itself (the legitimate owner already knows their own address).

**No automatic login after reset (deliberate).** On a successful reset, the user is **not** logged in. They are 302-redirected to `/login` with a fixed `?reset=ok` query string, and a server-controlled banner ("Your password has been reset. Please sign in.") is rendered. This mirrors the project's "block-login-until-verified" posture for unverified accounts and the existing `/profile/password` flow (which also does not log the user in further): the reset proves control of the email **at the moment of the click**, but a brand-new session on a possibly-shared browser is a separate decision. Existing sessions are **not** invalidated by the reset (out of scope; documented as future hardening).

**Composes with every existing control.** The reset link is delivered over the same SendGrid path; the password is hashed with the same bcrypt primitive; the page renders under the same CSRF middleware; the new password is gated by the same `password_meets_policy()`; and the `login()` gate (lockout, is_verified, TOTP-precedence, Email-OTP) is re-applied on the next login as usual — so a user who reset their password and then signs in still has to pass all the unchanged checks, including 2FA, with no bypass.

**This feature does not change any of the eight closed vulnerabilities.** After this change, all eight remain closed, the app gains a **small additive schema change** (two new columns on `users`), and no existing service, middleware, template, or route is weakened.

The implementation touches:

- Existing service: `backend/app/services/auth_service.py` (add `request_password_reset`, `perform_password_reset`; new `password_meets_policy` already lives here).
- Existing route file: `backend/app/api/routes/auth.py` (add `forgot_password_page`, `forgot_password_post`, `reset_password_page`, `reset_password_post`).
- Existing security module: `backend/app/core/security.py` — **no change** (the existing `hash_password` / `verify_password` are reused as-is). The spec's mention of `security.py` is to record the *contract* (VULN-5 stays closed), not to add code there.
- Existing mailer: `backend/app/core/mailer.py` — add one new function, `send_password_reset_email`, mirroring the existing `send_verification_email` / `send_otp_email` shape (SendGrid, HTML-escape username, escape the URL, never log the token).
- Existing schema: `backend/app/db/session.py` (additive idempotent migration, two columns; defaults that mean "no reset outstanding").
- Existing config: `backend/app/core/config.py` (one new tunable — the reset-token TTL — with documented default; no new `is_*_configured()` gate; the gate is reused from `is_email_configured()`).
- Two new templates: `frontend/templates/forgot-password.html`, `frontend/templates/reset-password.html`.
- `.env.example`, `README.md`, `CLAUDE.md` (documentation).

**No other file is touched.** In particular, `backend/app/main.py` (middleware wiring / `SECRET_KEY` / `RATE_LIMIT_*` / port), `backend/app/core/csrf.py`, `backend/app/core/rate_limit.py`, `backend/app/core/oauth.py`, the OAuth/OTP/TOTP/QR/verification/lockout services, the `auth_service.login` / `signup` / `change_password` paths, the existing email templates, the CAPTCHA path, and the dependency manifests remain byte-for-byte unchanged. No dependency is added.

---

## 2. Scope & Non-Goals

### 2.1 In Scope

- **Schema (additive, idempotent — seventh DB-schema change).** Add two columns to `users` in `init_db()`:
  - `password_reset_token TEXT` — the active single-use password-reset token (`secrets.token_urlsafe(32)`), or `NULL` when none is outstanding.
  - `password_reset_token_expires REAL` — Unix epoch seconds (`time.time()`-based) after which the token is dead, or `NULL`. Compared against `time.time()` on `/reset-password`.
  - The migration adds any missing column with `ALTER TABLE users ADD COLUMN ...`, never dropping a row, exactly like the v1.0.3 / v1.0.4 / v1.0.5 / v1.0.6 / v1.0.7 / v1.0.8 migrations. **No grandfather `UPDATE` is needed:** the column defaults (`NULL` / `NULL`) already place every existing row in the "no reset outstanding" state.
- **Reset configuration (`core/config.py`).** Read one setting from the environment / `.env` with a safe default (no secret involved):
  - `PASSWORD_RESET_TTL_SECONDS` (default `3600`, i.e. **1 hour**) — how long a reset link stays valid. Mirrors `EMAIL_VERIFICATION_TTL_SECONDS` for symmetry.
  - No new `is_*_configured()` gate: the feature reuses `is_email_configured()` — with no SendGrid configured, both `/forgot-password` and `POST /forgot-password` render the existing `email_not_configured.html` degrade, exactly like `/signup` and `/verify/resend`.
- **Reset service helpers (in `auth_service.py`).** Four pure-ish helpers, all parameterized SQL, modeled on `verification_service.start_verification` / `verify_email_token`:
  - `request_password_reset(email: str) -> None` — look up the user by `email` (parameterized `SELECT`); if found and not a Google/OAuth-only row with `password IS NULL` (which the unchanged `login()` already fails closed on, and which has no password to reset), generate a fresh `secrets.token_urlsafe(32)`, write `(token, expires)` via parameterized `UPDATE`, and call `mailer.send_password_reset_email(email, username, reset_url)`. If the user is not found, **do nothing** and return — the route returns the same generic `200` regardless, and the call is bounded to one bcrypt-free `SELECT` so timing is dominated by the SMTP/no-op path and is not a useful oracle. The new token overwrites any prior outstanding reset token (mirrors the verification flow).
  - `consume_reset_token(token: str) -> dict` — look up the user by `password_reset_token = ?` (parameterized); if no row, return `{"status": "invalid"}`; if the row exists but the token is past expiry, return `{"status": "expired"}`; if the row exists and the token is fresh, **do not** mutate state here (the actual consume-and-update happens in `perform_password_reset` so the helper can also be used by `GET /reset-password` to render the form without burning the token). Returns `{"status": "ok", "user": {"id", "username", "email"}}`.
  - `perform_password_reset(token: str, new_password: str) -> dict` — re-fetch the row by token (parameterized), re-check expiry, validate `password_meets_policy(new_password)`, then in a single connection: (a) `UPDATE users SET password = ?, password_reset_token = NULL, password_reset_token_expires = NULL WHERE id = ?` with the bcrypt hash, (b) commit. On success return `{"status": "ok"}`. If the token is missing / wrong / expired / already-consumed, return `{"status": "invalid" | "expired"}` with **no** information about which case applied. The function **never** reflects or logs the raw token; **never** reflects or logs the new password.
  - `password_reset_url(token: str) -> str` — builds the emailed link `{APP_BASE_URL}/reset-password?token={token}` (the `APP_BASE_URL` is the same one used by `verification_service` and `mailer`).
  - All `UPDATE` / `SELECT` use `?` placeholders. No string concatenation. `lockout_service.reset(user_id)` is **not** called here — a password reset is not a login attempt and the existing counter is the right state to leave alone (documented choice).
- **Login route additions (`api/routes/auth.py` — additive only, no existing handler changes).**
  - `GET /forgot-password` (`forgot_password_page`) — gate on `config.is_email_configured()` (render `email_not_configured.html` when false; HTTP 200, same as `/signup` and `/verify/resend`). When configured, render `forgot-password.html` with the per-session `csrf_token` spliced in (same `get_or_create_csrf_token` + `str.replace("{{csrf_token}}", html.escape(token, quote=True))` pattern as `login_page` / `signup_page`).
  - `POST /forgot-password` (`forgot_password_post`) — read `email` via `Form("")`, validate it is non-empty (else return `400 {"error": "Email is required"}`); call `auth_service.request_password_reset(email)`; return `200 {"success": true, "message": "If that email is registered, a reset link has been sent."}` regardless of whether the email exists, with a `background=True` send so the response is not gated on SMTP latency. The hidden `csrf_token` is consumed by `CSRFMiddleware` before this handler runs; the per-IP `RateLimitMiddleware` (default 5 POST / 60 s) covers this endpoint exactly like `/login` and `/verify/resend`. No session is written.
  - `GET /reset-password?token=...` (`reset_password_page`) — read `token` from the query string; call `auth_service.consume_reset_token(token)`; on `"ok"` render `reset-password.html` with the per-session `csrf_token` spliced in (the form carries the token in a hidden field, the same way the email-verification GET uses the token as a capability); on `"expired"` or `"invalid"` render the existing `verify_result.html` with a fixed, server-controlled message ("This reset link has expired. Request a new one." / "This reset link is invalid or has already been used.") — same posture as `GET /verify`. The token is **never** reflected in the page body as markup; it lives only in the hidden form field, `html.escape(..., quote=True)`-d on splice.
  - `POST /reset-password` (`reset_password_post`) — read `token` (from the form, not the URL) and `new_password` and `confirm_new_password`; validate both non-empty and equal (else `400 {"error": "..."}`); call `auth_service.perform_password_reset(token, new_password)`; on `"ok"` 302-redirect to `/login?reset=ok` (no session is written by the reset); on `"expired"` / `"invalid"` return `400 {"error": "This reset link has expired or has already been used."}` (deliberately identical body for the two failure cases — no information leakage); on weak password return `400 {"error": "New password must be at least 8 characters and include an uppercase letter, a lowercase letter, a digit, and a special character"}` (the same fixed string the change-password flow uses). The hidden `csrf_token` and the per-IP rate limit apply via middleware; the consumed token makes the operation single-use.
- **Mailer (`core/mailer.py`, additive).** Add one new function, `send_password_reset_email(to_email, username, reset_url) -> bool`:
  - Same fail-safe contract as `send_verification_email` / `send_otp_email`: never raises; returns `False` on any send error or when unconfigured. The caller (a daemon thread, like the verification flow) treats `False` as "couldn't send" — the row still has the token persisted, so the user can re-trigger the send from `/forgot-password`.
  - The HTML part splices the username and the reset URL with `html.escape(..., quote=True)` (VULN-2 posture, same as the other senders).
  - The raw token is **never** reflected in the email body (VULN-3 posture): the email contains a clickable link to `{APP_BASE_URL}/reset-password?token=...`, but no copy-paste-friendly token text in the body — and no token is logged.
  - The subject and bodies are short, server-controlled strings; the reset URL is the only user-facing surface that includes the token.
- **Templates — two new files, additive only.**
  - `frontend/templates/forgot-password.html` — single-field form (`<input type="email" name="email" required>`), submit button, "Back to sign in" link to `/login`. Carries the same shared header, theme-toggle IIFE, and split-screen chrome as `login.html` / `signup.html`. Submits as a standard HTML form POST (no JS intercept — the route returns JSON 200 and the page just shows the confirmation message; this matches the project's "no client-side fetch" pattern for the form pages that don't need a redirect-after-success dance). Splice `{{csrf_token}}` into the hidden field. Output-encoding discipline: any reflected value (e.g. an inline error) goes through `html.escape(..., quote=True)` in the route handler.
  - `frontend/templates/reset-password.html` — two-field form (`new_password`, `confirm_new_password`) plus a hidden `token` field, CSRF hidden field, submit button, "Request a new link" link to `/forgot-password`. Carries the same shared header + theme-toggle. Output-encoded the same way.
- **Docs.** Update `.env.example` (one commented `PASSWORD_RESET_TTL_SECONDS` line, default shown), `README.md` (move feature #7 to "Done (v1.0.9)"; add a v1.0.9 release row; short "Forgot password / reset — setup" section; note that the reset email uses the same SendGrid configuration as verification/OTP, and that with no SendGrid configured `/forgot-password` renders the friendly setup page), and `CLAUDE.md` (integration subsection, Important-Rules entry, Specification-Hierarchy entry).

### 2.2 Out of Scope (Intentionally)

- **No automatic login after reset.** The success path 302-redirects to `/login?reset=ok`; the user signs in with their new password. Existing sessions are **not** invalidated; a new device gets a fresh session, a device that already has a session keeps it. (Session-invalidation on password change is a documented future hardening.)
- **No "remember me" / persistent session change.** Out of scope; not requested.
- **No reset by username.** The form takes **email**, not username — matching the user's recollection and avoiding a username-enumeration side channel. The reset URL is keyed by token, not user id.
- **No admin-initiated reset, no "force logout all devices" on reset.** Out of scope.
- **No reset for OAuth-only Google accounts.** They have `password = NULL`, and `login()` already fails closed on those. `request_password_reset` skips the send when `password IS NULL` and returns silently — the email "if registered" is still true (the row exists), but no link is mailed; the generic `200` is preserved (NFR-04).
- **No CAPTCHA / proof-of-work on `/forgot-password`.** The endpoint is already throttled by `RateLimitMiddleware` (5 POST / 60 s per IP) and the response is constant (NFR-04). Adding a CAPTCHA here is a documented future hardening (it would mirror the v2.0.0 login CAPTCHA).
- **No reset-token rotation on resend.** Each `request_password_reset` call overwrites any prior token (mirrors the verification flow's "only the most recent link works"). The old link becomes "invalid" (`consume_reset_token` returns no row). This is a deliberate, simple invariant.
- **No rate-limit on the **consume** path beyond the per-IP middleware.** A correct, fresh, unused token is sufficient — no further proof of possession is required (the user already proved control of the email by clicking the link).
- **No change to `signup()`, `login()`, `change_password()`, `password_meets_policy()`, `verify_email_token()`, the OAuth callback, the OTP/TOTP screens, the QR login, the CAPTCHA path, the lockout counters, or any other existing handler.** This feature is additive only.
- **No new dependency.** `pyproject.toml`, `backend/pyproject.toml`, and `uv.lock` are unchanged. SendGrid delivery uses the existing `core/mailer.py` SendGrid transport.
- **No `is_*_configured()` gate of its own.** The feature reuses `is_email_configured()` (the same SendGrid key + sender) and the existing `email_not_configured.html` template.

### 2.3 Explicit Preservation Note — All Eight Closed Vulnerabilities Stay Closed

- **VULN-1 (SQL Injection):** every `SELECT` / `UPDATE` added or modified in `auth_service.py` and `db/session.py` uses `?` placeholders with a separate parameter list. No string concatenation. The new columns are reached only by token (a `secrets.token_urlsafe(32)` value, never user-typed SQL).
- **VULN-2 (Stored XSS):** no new value is rendered into any template. The only values spliced into the reset pages are the per-session CSRF token (already `html.escape(..., quote=True)`-d) and the reset token (also `html.escape(..., quote=True)`-d) — both server-controlled, both already covered by the existing pattern. The reset email's HTML part uses the same output-encoding discipline as `send_verification_email` (VULN-2 posture).
- **VULN-3 (Reflected XSS):** the reset token is **never** reflected in any page body, response body, URL, or log line. `GET /reset-password?token=...` renders the form with the token in a hidden field, not in markup. The failure page (`verify_result.html`) renders a fixed, server-controlled message — exactly the `verify_email_token` posture. The email's HTML part does not embed the token in a copy-paste-friendly form; the only way the token leaves the server is as the `?token=...` query string in the emailed link, and that link is the *intended* channel (it is the capability).
- **VULN-4 (Session Hijacking):** `main.py` is not modified; the session secret is untouched. No new session is written by the reset; the existing `csrf_token` in the session is reused, not regenerated. The reset writes the bcrypt hash via the unchanged `hash_password`.
- **VULN-5 (Weak Password Storage):** the new password is hashed with `hash_password()` (bcrypt, cost 12) before it touches the DB. The plaintext is never persisted, never logged, never reflected. The `password_meets_policy()` gate is the same five-criterion strength check that `change_password` already enforces. `core/security.py` is **not** modified — its public surface is sufficient.
- **VULN-6 (Exposed Database):** no new route exposes the database; no `/download/db`-style endpoint is added.
- **VULN-7 (No Rate Limiting):** `RateLimitMiddleware` stays registered and unchanged. `POST /forgot-password` and `POST /reset-password` are both `POST`s and are throttled by the same per-IP sliding window (default 5 / 60 s) that covers `/login` and `/verify/resend`. The feature is **protected by**, not **a replacement for**, the limiter.
- **VULN-8 (CSRF):** the two new POST endpoints carry the per-session `csrf_token` hidden field; `CSRFMiddleware` (registered in `main.py`, **not** modified) validates them with `secrets.compare_digest` before the handler runs. The GET `/reset-password?token=...` is a GET (the unguessable token is the capability, exactly like `GET /verify` and `GET /auth/google/callback`) and is therefore correctly ignored by both `CSRFMiddleware` and `RateLimitMiddleware`.

### 2.4 Explicit Non-Goals / Minimal Touch

- This feature does **not** modify `auth_service.login`, `signup`, or `change_password`; `verification_service`; `lockout_service`; `otp_service`; `totp_service`; `oauth_service`; `core/security.py`; `core/csrf.py`; `core/rate_limit.py`; `core/oauth.py`; `core/captcha.py`; `core/qr_login.py`; `main.py`; the existing `email_not_configured.html` / `verify_result.html` templates; or any other existing template.
- The **only** edits to existing backend files are: the additive migration in `db/session.py`; one new tunable in `core/config.py` (and the docstring note); one new function in `core/mailer.py`; and four new route handlers + two helpers in `api/routes/auth.py` / `services/auth_service.py`.
- This feature persists **no in-memory state**. The token lives on the `users` row (DB) and the signed session cookie (CSRF); there is no in-memory map, no extra cookie, no JWT, no refresh token.

---

## 3. Affected Files

The change MUST touch only the following files (beyond this spec/plan pair and the prompt docs).

| Path | Change Type | Purpose |
|------|-------------|---------|
| `backend/app/db/session.py` | Modified | Additive idempotent migration (2 columns); no grandfather needed |
| `backend/app/core/config.py` | Modified | `PASSWORD_RESET_TTL_SECONDS` (default 3600); docstring note |
| `backend/app/core/mailer.py` | Modified | New `send_password_reset_email(to_email, username, reset_url)` — SendGrid, fail-safe, escaped splice |
| `backend/app/services/auth_service.py` | Modified | `request_password_reset(email)`, `consume_reset_token(token)`, `perform_password_reset(token, new_password)`, `password_reset_url(token)`; all parameterized SQL |
| `backend/app/api/routes/auth.py` | Modified | `GET/POST /forgot-password`, `GET/POST /reset-password`; splice `{{csrf_token}}` on the two GETs; reuse `email_not_configured.html` and `verify_result.html` |
| `frontend/templates/forgot-password.html` | **New** | Email-only form; CSRF hidden field; shared header + theme toggle |
| `frontend/templates/reset-password.html` | **New** | New-password + confirm form; hidden `token`; CSRF hidden field; shared header + theme toggle |
| `.env.example` | Modified | Commented `PASSWORD_RESET_TTL_SECONDS` placeholder (default shown) |
| `README.md` | Modified | Feature #7 → Done (v1.0.9); release row; short "Forgot password / reset — setup" section |
| `CLAUDE.md` | Modified | Integration subsection, Important-Rules entry, hierarchy entry |

Files that MUST NOT be modified by this change:

- `backend/app/main.py` — middleware wiring / `SECRET_KEY` / `RATE_LIMIT_*` / port (VULN-4 / VULN-7 / VULN-8 closures). The reset logic is service-layer; no middleware is added.
- `backend/app/core/security.py` — bcrypt (VULN-5 closure). Reused as-is.
- `backend/app/core/csrf.py`, `core/rate_limit.py`, `core/oauth.py`, `core/captcha.py`, `core/qr_login.py` — closures and unrelated modules stay byte-for-byte unchanged.
- `backend/app/services/verification_service.py`, `lockout_service.py`, `otp_service.py`, `totp_service.py`, `oauth_service.py` — unrelated; `auth_service.login` / `signup` / `change_password` are not modified.
- `backend/app/api/routes/auth.py` — every existing handler is unchanged. The four new handlers are **additive** (no signature or body change to any existing handler).
- All existing templates (`login.html`, `signup.html`, `dashboard.html`, `profile.html`, `check_email.html`, `verify_result.html`, `email_not_configured.html`, `oauth_not_configured.html`, `otp_verify.html`, `totp_verify.html`, `qr_approve.html`).
- `frontend/static/css/styles.css` — no change; the two new templates reuse the existing `.auth-container` / `.auth-left` / `.auth-right` / `.form-container` rules.
- `pyproject.toml`, `backend/pyproject.toml`, `uv.lock` — no dependency change.

---

## 4. Functional Requirements

### FR-01: Additive, Idempotent Schema Migration
- `init_db()` MUST add `password_reset_token TEXT` and `password_reset_token_expires REAL` to a fresh `CREATE TABLE users`, and MUST add either that is missing from a pre-existing DB via `ALTER TABLE users ADD COLUMN ...`. No row is dropped or rewritten.
- No grandfather `UPDATE` is run: the defaults (`NULL` / `NULL`) already place every existing row in the "no reset outstanding" state.

### FR-02: Reset Configuration
- `config.PASSWORD_RESET_TTL_SECONDS` MUST be read from the environment as an `int`, defaulting to `3600`.
- It is NOT a secret; it is documented in `.env.example` with its default. No `is_*_configured()` gate is added (the feature reuses `is_email_configured()`).

### FR-03: Reset Service Helpers (`auth_service.py`)
- `request_password_reset(email)` MUST perform a parameterized `SELECT id, username, password FROM users WHERE email = ?`; if a row is found and `password IS NOT NULL` (i.e. the row has a password that can be reset), it MUST generate `secrets.token_urlsafe(32)`, write `password_reset_token = ?, password_reset_token_expires = ?` via a parameterized `UPDATE` keyed on `id`, and call `mailer.send_password_reset_email(...)` with the email, the username, and the constructed reset URL. If no row is found OR the row has `password IS NULL`, it MUST return without sending and without raising.
- `consume_reset_token(token)` MUST perform a parameterized `SELECT id, username, email, password_reset_token_expires FROM users WHERE password_reset_token = ?`; if no row → `{"status": "invalid"}`; if `password_reset_token_expires` is `NULL` or `<= time.time()` → `{"status": "expired"}`; else `{"status": "ok", "user": {"id", "username", "email"}}`. The function MUST NOT mutate state.
- `perform_password_reset(token, new_password)` MUST: re-fetch the row by token (parameterized), re-check expiry (return `{"status": "expired"}` if stale), validate `password_meets_policy(new_password)` (return `{"status": "weak"}` on failure), and on a valid token + strong password: `UPDATE users SET password = ?, password_reset_token = NULL, password_reset_token_expires = NULL WHERE id = ?` with `hash_password(new_password)` as the value. Return `{"status": "ok"}` on success, `{"status": "expired" | "invalid" | "weak"}` otherwise.
- `password_reset_url(token)` MUST return `f"{config.APP_BASE_URL}/reset-password?token={token}"`.
- All four helpers MUST use parameterized `?` placeholders. No string concatenation. They MUST NOT log the raw token, the new password, the new hash, or the `SENDGRID_API_KEY`.
- The new token MUST overwrite any prior outstanding token (mirrors `verification_service.start_verification`).

### FR-04: Forgot-Password Page and Submit
- `GET /forgot-password` MUST, when `config.is_email_configured()` is true, render `forgot-password.html` with the per-session `csrf_token` spliced in via `html.escape(..., quote=True)`. When false, it MUST render the existing `email_not_configured.html` (HTTP 200), the same way `/signup` and `/verify/resend` do.
- `POST /forgot-password` MUST read `email` via `Form("")`; if empty, return `400 {"error": "Email is required"}`; else call `auth_service.request_password_reset(email)` (sending is dispatched to a daemon thread — `background=True` — so the response is not gated on SMTP latency) and return `200 {"success": true, "message": "If that email is registered, a reset link has been sent."}` regardless of whether the email exists.
- The response time, body, and status code MUST be identical for "email exists, sent", "email does not exist", and "email exists, OAuth-only (`password IS NULL`), no send" — no enumeration side channel.
- The hidden `csrf_token` is validated by `CSRFMiddleware` before this handler runs; the per-IP rate limit is enforced by `RateLimitMiddleware` exactly as on `/login` and `/verify/resend`. The handler writes no session.

### FR-05: Reset-Password Page and Submit
- `GET /reset-password?token=...` MUST call `auth_service.consume_reset_token(token)`; on `"ok"` render `reset-password.html` with the per-session `csrf_token` and the token (in a hidden form field, `html.escape(..., quote=True)`-d) spliced in; on `"expired"` / `"invalid"` render `verify_result.html` with a fixed, server-controlled message ("This reset link has expired. Request a new one." / "This reset link is invalid or has already been used.") — same posture as `GET /verify`. The raw token is never reflected in the page body as markup.
- `POST /reset-password` MUST read `token` (from the form) and `new_password` and `confirm_new_password`; if either field is empty or the two passwords do not match, return `400 {"error": "..."}` (fixed string). It MUST then call `auth_service.perform_password_reset(token, new_password)`. On `"ok"` it MUST return `302 /login?reset=ok` (no session written; the next request to `/login?reset=ok` renders the success banner). On `"expired"` / `"invalid"` it MUST return `400 {"error": "This reset link has expired or has already been used."}` with the **same** body for both cases (no information leakage). On `"weak"` it MUST return `400 {"error": "New password must be at least 8 characters and include an uppercase letter, a lowercase letter, a digit, and a special character"}` (the same fixed string the change-password flow uses).
- The hidden `csrf_token` is validated by `CSRFMiddleware` before this handler runs; the per-IP rate limit is enforced by `RateLimitMiddleware` exactly as on `/login`. The single-use semantics are enforced by `perform_password_reset` (which clears `password_reset_token` on success) and by `consume_reset_token` (which returns `"invalid"` for an already-cleared token).

### FR-06: Mailer (`core/mailer.py`)
- `send_password_reset_email(to_email, username, reset_url) -> bool` MUST follow the same fail-safe contract as `send_verification_email` / `send_otp_email`: never raises; returns `False` on any send error or when unconfigured; succeeds via SendGrid (`core.mailer._deliver`).
- The HTML part MUST splice `username` and `reset_url` with `html.escape(..., quote=True)` (VULN-2 posture). The raw token MUST NOT appear in the email body as copyable text (VULN-3 posture) — the only place the token lives is in the `?token=...` query string of the emailed link, which is the intended channel.
- The function MUST NOT log the raw token, the new password, the new hash, or `SENDGRID_API_KEY`.

### FR-07: Reset Is Single-Use, Time-Bounded, High-Entropy
- A successful `perform_password_reset` MUST clear `password_reset_token` and `password_reset_token_expires` in the same `UPDATE` that writes the new password hash. Subsequent calls with the same token MUST return `{"status": "invalid"}` (no row matches the cleared token).
- A token past `password_reset_token_expires` MUST be rejected with `{"status": "expired"}`; no row mutation.
- The token MUST be `secrets.token_urlsafe(32)` (256-bit, URL-safe Base64, 43 characters). No sequential / short / guessable tokens.

### FR-08: Constant Response Shape (No Enumeration)
- The `POST /forgot-password` response (status, body, and observable timing) MUST be identical regardless of whether the email is registered, unverified, OAuth-only, or absent. The implementation is allowed to short-circuit on `password IS NULL` (no send), but the call must return within the same shape and bound the timing so it is not a useful oracle.
- The `POST /reset-password` failure response (status, body) MUST be identical for `expired` and `invalid` (the only "what's the problem" the user can see). The `weak` body is distinct (it's about the *new* password, not the token), and that is the only distinguishing failure shape.
- The `GET /reset-password?token=...` failure page reuses `verify_result.html` with the same fixed outcome messages as `GET /verify` — no token, no account name, no email reflected.

### FR-09: Parameterized SQL Everywhere (VULN-1 Preserved)
- Every SQL statement added or modified by this feature MUST use `?` placeholders with a separate parameter list. String concatenation into SQL is forbidden.

### FR-10: Rate Limiting Unchanged (VULN-7 Preserved)
- `RateLimitMiddleware`, its registration in `main.py`, and the `RATE_LIMIT_*` env handling MUST remain byte-for-byte unchanged. `POST /forgot-password` and `POST /reset-password` are covered by the existing per-IP window.

### FR-11: CSRF Unchanged (VULN-8 Preserved)
- `CSRFMiddleware`, its registration in `main.py`, and the per-session token issuance MUST remain byte-for-byte unchanged. The two new POST forms carry the same `csrf_token` hidden field, and the two new GETs splice the per-session token via `get_or_create_csrf_token(request)`.

### FR-12: Email Configuration Gate Reused
- When `config.is_email_configured()` is false, `GET /forgot-password` and `POST /forgot-password` MUST render the existing `email_not_configured.html` (HTTP 200) and MUST NOT write a token to any row or call the mailer. (Mirrors the `/signup` and `/verify/resend` gate.)

### FR-13: No New Dependency, No Other Schema
- Only `password_reset_token` and `password_reset_token_expires` are added to `users`. No other column. No entry is added to `pyproject.toml`, `backend/pyproject.toml`, or `uv.lock`. SendGrid delivery reuses the existing `core/mailer.py` transport.

### FR-14: Untouched Functions / Files
- `signup()`, `login()`, `change_password()`, `password_meets_policy()` (existing — reused, not modified) in `auth_service.py`; `start_verification()`, `verify_email_token()`, `resend_for_credentials()`; `lockout_service`; `otp_service`; `totp_service`; `oauth_service`; every route handler in `auth.py` other than the four new ones; `core/security.py`; `core/csrf.py`; `core/rate_limit.py`; `core/oauth.py`; `core/captcha.py`; `core/qr_login.py`; `main.py`; every existing template; `styles.css`; and the dependency manifests MUST remain unchanged.

### FR-15: Frontend Surfaces the Reset via the Existing CSS
- No CSS change. The two new templates reuse the existing `.auth-container` / `.auth-left` / `.auth-right` / `.form-container` rules. The shared header (with the theme toggle) is present on both new pages, matching `login.html` / `signup.html`.

---

## 5. Non-Functional Requirements

### NFR-01: Surgical Scope
Exactly the files in §3 change (plus the spec/plan/prompt docs). No `main.py`, no `core/csrf.py`, no `core/rate_limit.py`, no `core/security.py`, no `core/oauth.py`, no `core/captcha.py`, no `core/qr_login.py`, no other service, no other template, no `styles.css`, no lockfile.

### NFR-02: Configuration, Not Hardcoded Magic Numbers
The reset TTL comes from `core/config.py` (env/`.env`) with a documented default, mirroring `EMAIL_VERIFICATION_TTL_SECONDS`. Demos can set `PASSWORD_RESET_TTL_SECONDS=60` to observe expiry quickly.

### NFR-03: No Enumeration Side Channel
The `POST /forgot-password` response is byte-identical for known / unknown / OAuth-only emails, and the wall-clock shape does not reveal the existence of an account (the no-send branch is bounded; the send branch hands off to a daemon thread, so the response is not gated on SMTP latency).

### NFR-04: Reused Email-Configured Gate
The SendGrid gate is reused; no new `is_*_configured()`. A fresh clone with no SendGrid keys renders the friendly setup page on `/forgot-password` (mirrors `/signup` and `/verify/resend`) — login and the rest of the app are unaffected.

### NFR-05: Single-Use, High-Entropy Token
The reset token is `secrets.token_urlsafe(32)` (256-bit, 43 characters). It is **not** sequential, not short, not derived from the user id, not a hash of any user-controlled value, and not stored anywhere except the `users` row.

### NFR-06: No Automatic Login After Reset
The success path 302s to `/login?reset=ok`. No session is written by the reset; the user signs in with the new password. Existing sessions are not invalidated (documented future hardening).

### NFR-07: Fail-Safe Mailer
A failed email send returns `False` and never raises; the row still has the token persisted, so the user can re-trigger the send. Mirrors the verification and OTP mailer posture.

### NFR-08: Defense in Depth With the Existing Controls
Reset is **protected by**, not a replacement for, `RateLimitMiddleware` (VULN-7), `CSRFMiddleware` (VULN-8), the bcrypt password hash (VULN-5), the lockout counter (v1.0.5), the email-verified gate (v1.0.4), and the unchanged 2FA login (v1.0.6 / v1.0.7). The reset is one more layer; it does not weaken any other.

### NFR-09: Consistency With Existing Patterns
Thin route → service (additive handlers only); `get_db()` + `try/finally` per call; parameterized SQL; env config via `core/config.py`; additive idempotent migration like v1.0.3 / v1.0.4 / v1.0.5 / v1.0.6 / v1.0.7 / v1.0.8; `time.time()`-based epoch column like `verification_token_expires`; stdlib only; HTML-escape on every splice; reuse the existing CSS chrome; reuse the existing SendGrid mailer.

### NFR-10: No Information Leakage Beyond the Deliberate Banner
The reset success banner ("Your password has been reset. Please sign in.") is a fixed, server-controlled string. No token, no hash, no account id, no DB exception is reflected. Reset-side DB errors are logged server-side, never surfaced.

---

## 6. Success Paths

### SP-01: Registered Local User Resets Their Password
1. A user visits `/forgot-password` (SMTP configured).
2. They enter their email and submit.
3. `request_password_reset` finds the row, generates a token, persists `(token, expires)`, emails the link (daemon-thread send).
4. The page returns `200 {"success": true, "message": "If that email is registered, a reset link has been sent."}`.
5. The user opens the link: `GET /reset-password?token=...` → `consume_reset_token` returns `ok` → the form is rendered with the token in a hidden field.
6. The user enters a new (strong) password and submits.
7. `perform_password_reset` re-checks expiry, validates strength, bcrypt-hashes the new password, clears the token columns in the same `UPDATE`, returns `ok`.
8. The route 302s to `/login?reset=ok`; the login page renders the success banner.
9. The user signs in with the new password through the unchanged `auth_service.login()` — including the lockout, is_verified, and 2FA gates.

### SP-02: Reset Is Single-Use
1. The user resets their password once (SP-01).
2. They click the same link again (or an attacker who scraped the link tries to reuse it).
3. `consume_reset_token` returns `invalid` (no row matches the cleared token).
4. `GET /reset-password?token=...` renders the `verify_result.html` "invalid / already used" message.
5. `POST /reset-password` with the same token returns the same `expired | invalid` body — no mutation, no session.

### SP-03: Reset Is Time-Bounded
1. The user requests a reset, then waits past `PASSWORD_RESET_TTL_SECONDS` (default 1 h) before clicking the link.
2. `consume_reset_token` returns `expired` (token past expiry, no mutation).
3. The form is not rendered; the failure page is rendered.
4. The user re-requests a reset from `/forgot-password` (which overwrites the prior token, mirroring the verification flow).

### SP-04: Unconfigured Email Degrades Gracefully
1. No SendGrid keys are set.
2. `GET /forgot-password` renders `email_not_configured.html` (HTTP 200, same as `/signup` and `/verify/resend`).
3. The password flow is unaffected.

### SP-05: Unknown Email Does Not Enumerate
1. A user (or attacker) submits an email that is not registered.
2. `request_password_reset` finds no row, returns immediately, sends nothing.
3. The route returns the same `200 {"success": true, "message": "If that email is registered, ..."}` and the same wall-clock shape as the success branch (the send is dispatched to a daemon thread in both cases so the response is not gated on SMTP).

### SP-06: OAuth-Only Account Is Not Sent a Link
1. A Google-only user (`password IS NULL`) submits their email at `/forgot-password`.
2. `request_password_reset` finds the row, sees `password IS NULL`, returns immediately, sends nothing.
3. The route returns the same generic `200` — no enumeration. The user sees the "if registered" message and is not surprised (their account does not have a password to reset).

### SP-07: Weak New Password Is Rejected Server-Side
1. The user opens a fresh reset link and submits a weak new password (e.g. `password`).
2. `password_meets_policy` returns `False` → `perform_password_reset` returns `{"status": "weak"}` (no DB mutation, no token consumed).
3. The route returns `400 {"error": "New password must be at least 8 characters ..."}` — the same fixed string the change-password flow uses. The user can retry with a strong password against the **same** still-fresh token.

### SP-08: Lockout Counter Is Not Affected
1. A user with accumulated failed-login attempts resets their password.
2. The reset writes the new password and clears the token columns; it does **not** touch `failed_login_attempts` / `locked_until` (deliberate; reset is not a login).
3. The next login (with the correct new password) runs `lockout_service.reset(user_id)` and proceeds normally.

---

## 7. Edge Cases

- **EC-01 — Empty email submit:** `POST /forgot-password` with an empty `email` field returns `400 {"error": "Email is required"}`. No DB access. Rate-limit / CSRF still apply.
- **EC-02 — Unknown email:** `request_password_reset` finds no row → returns immediately, sends nothing, route returns the same generic `200`. No enumeration.
- **EC-03 — OAuth-only row:** `request_password_reset` finds the row, sees `password IS NULL`, returns immediately, sends nothing, route returns the same generic `200`. No enumeration.
- **EC-04 — Unverified local account:** the reset is allowed (the user is asking to recover a forgotten password; verification status is not the gate here). The new password takes effect; the next login still hits the existing `is_verified` gate (`auth_service.login()` is unchanged) and may need the verification link first.
- **EC-05 — Token past expiry:** `consume_reset_token` returns `expired`; the form is not rendered; `perform_password_reset` returns `expired` and does not mutate. The user re-requests.
- **EC-06 — Token already consumed:** `consume_reset_token` returns `invalid`; the form is not rendered; `perform_password_reset` returns `invalid` and does not mutate. Single-use, by design.
- **EC-07 — Token in URL logged / scraped:** the token is the capability. There is no log, no reflected body, no email body, no marker file. The only place it lives is the URL the user clicked, the hidden form field, and the `users` row — and it is cleared on success or expiry.
- **EC-08 — Mismatched confirm / new password:** the route's pre-check returns `400 {"error": "..."}` before calling the service. The token is **not** consumed.
- **EC-09 — Weak new password against a fresh token:** `password_meets_policy` fails; `perform_password_reset` returns `{"status": "weak"}`; the route returns the same fixed 400; the token is **not** consumed — the user can retry with a strong password.
- **EC-10 — DB error during `perform_password_reset`:** the function catches the exception, returns `{"status": "invalid"}` (no information leakage), and the route renders the same generic failure body.
- **EC-11 — Mailer failure:** `send_password_reset_email` returns `False`; the row still has the token persisted. The user can re-trigger the send from `/forgot-password` (a new token is issued, the old one is invalidated). The 200 is unchanged.
- **EC-12 — Pre-migration DB:** existing rows gain the two columns at defaults (`NULL` / `NULL`) and are immediately usable; no row is in a "reset pending" state.
- **EC-13 — Operator sets `PASSWORD_RESET_TTL_SECONDS=0` or negative:** treated as "already expired" — `consume_reset_token` returns `expired`. Documented extreme choice; default is `3600`.
- **EC-14 — Rate-limit covers both POSTs:** if an attacker fires 6 `POST /forgot-password` from one IP in a minute, the 6th is throttled by `RateLimitMiddleware` (`429` + `Retry-After`). The `/reset-password` POST is similarly throttled. The unchanged per-IP limiter is the first line of defense.
- **EC-15 — Google accounts:** no reset link is ever sent to an OAuth-only account; the user must sign in via Google. The flow is consistent with the project's posture (no `is_verified` gate on the reset itself; the reset is about proving email control, not the account's login method).
- **EC-16 — `APP_BASE_URL` is the only knob the operator needs to change for cross-device delivery,** mirroring the verification and OTP features.

---

## 8. Acceptance Criteria

- **AC-01:** A fresh DB's `users` table has `password_reset_token` (default `NULL`) and `password_reset_token_expires` (default `NULL`) per `PRAGMA table_info(users)`.
- **AC-02:** A pre-existing DB gains both columns on first boot; existing rows read `NULL` / `NULL`; no row is in a "reset pending" state; no grandfather `UPDATE` runs.
- **AC-03:** With `PASSWORD_RESET_TTL_SECONDS=3600` (default), a reset link clicked within an hour successfully resets the password and the user can log in with the new password.
- **AC-04:** With `PASSWORD_RESET_TTL_SECONDS=2`, a reset link clicked after ~3 s returns the `expired` outcome and does not mutate the row.
- **AC-05:** A successful reset clears both new columns (`password_reset_token IS NULL`, `password_reset_token_expires IS NULL`) and writes the new bcrypt hash to `password`. The plaintext is never persisted.
- **AC-06:** A second submission of the same (cleared) token returns the same generic failure body as the `expired` case (no information leakage).
- **AC-07:** `POST /forgot-password` returns the identical `200 {"success": true, "message": "If that email is registered, a reset link has been sent."}` for: (a) a known local email, (b) a known OAuth-only email (`password IS NULL`), (c) an unknown email. No DB row is created or modified for (b) and (c).
- **AC-08:** The `/forgot-password` form on a fresh-clone (no SendGrid keys) renders `email_not_configured.html` and writes no token. The login flow is unaffected.
- **AC-09:** A weak new password returns the same fixed `400` body that the change-password flow uses, regardless of how many criteria it meets. The token is not consumed.
- **AC-10:** All new / modified SQL in `auth_service.request_password_reset`, `consume_reset_token`, `perform_password_reset`, and the migration in `db/session.py` uses `?` placeholders (no concatenation).
- **AC-11:** The reset token never appears in any HTTP response body, URL fragment (other than the intended `?token=...` query string), template, email body, or log line. The new password is never logged. The new password hash is never logged.
- **AC-12:** `git diff` is empty for `main.py`, `core/security.py`, `core/csrf.py`, `core/rate_limit.py`, `core/oauth.py`, `core/captcha.py`, `core/qr_login.py`, the OAuth/OTP/TOTP/QR/verification/lockout services, the existing route handlers, every existing template, `styles.css`, and the lockfiles.
- **AC-13:** No new dependency: `pyproject.toml`, `backend/pyproject.toml`, `uv.lock` unchanged.
- **AC-14:** `uv run backend/app/main.py` boots with no traceback; the existing correct-password login still succeeds (`200`).
- **AC-15:** VULN-1…VULN-8 all remain closed (parameterized SQL; bcrypt intact and still the sole password authenticator; rate-limit + CSRF + session middleware unchanged; no `/download/db`; env-sourced config; no raw reflection; escaped site-key-style splice on the token and the CSRF token).
- **AC-16:** `README.md` shows feature #7 as "Done (v1.0.9)", adds a v1.0.9 release row, and a short "Forgot password / reset — setup" section. `CLAUDE.md` has the new subsection, rule, and hierarchy entry.

---

## 9. Test Cases

| ID | Scenario | Precondition | Expected Result |
|----|----------|--------------|-----------------|
| TC-01 | Columns on fresh DB | `rm` DB, boot | `PRAGMA table_info(users)` shows `password_reset_token`, `password_reset_token_expires` |
| TC-02 | Migration on old DB | Pre-migration DB copy | Both columns added; existing rows `NULL` / `NULL` |
| TC-03 | Unconfigured degrade (GET) | No SendGrid keys | `GET /forgot-password` renders `email_not_configured.html` |
| TC-04 | Unconfigured degrade (POST) | No SendGrid keys | `POST /forgot-password` renders `email_not_configured.html`; no token written |
| TC-05 | Known local email sends a link | Local user `alice` (SMTP configured) | Row updated; email sent; `200` |
| TC-06 | Unknown email is silent | Submit `nobody@example.com` | `200` with the same body as TC-05; no row modified; no email sent |
| TC-07 | OAuth-only email is silent | Google-only row (`password IS NULL`) | `200` with the same body as TC-05; no token written; no email sent |
| TC-08 | Token is 43-char URL-safe | Inspect a sent token | `secrets.token_urlsafe(32)` shape (`[A-Za-z0-9_-]{43}`); not sequential, not short |
| TC-09 | Reset page renders the form | Fresh token | `GET /reset-password?token=...` returns HTML with hidden `token` field and CSRF field; no token in body markup |
| TC-10 | Reset page on bad token | `GET /reset-password?token=garbage` | `verify_result.html` "invalid or already used" message; no form; no reflection of the token |
| TC-11 | Reset page on expired token | Token past `PASSWORD_RESET_TTL_SECONDS=2` | `verify_result.html` "expired" message; no form |
| TC-12 | Happy-path reset (login with new password works) | Fresh token, strong new password | `302 /login?reset=ok`; row `password` updated; both new columns `NULL`; subsequent `POST /login` with the new password returns `200` |
| TC-13 | Single-use semantics | After TC-12, reuse the same token | `GET /reset-password?token=...` → `invalid`; `POST /reset-password` with the same token → generic failure body; no mutation |
| TC-14 | Weak new password is rejected (token preserved) | Fresh token, weak new password | `400` with the fixed strength-policy message; both new columns still set; user can retry against the same token |
| TC-15 | Token never reflected in any page | Inspect every response | No token in any HTML body, JSON body, email body, or log line; only in the `?token=...` query string (the intended channel) and the hidden form field |
| TC-16 | Mismatched confirm password | Fresh token, `new_password != confirm_new_password` | `400 {"error": "..."}`; token not consumed; no DB mutation |
| TC-17 | CSRF + rate-limit apply to both POSTs | From one IP, 6 `POST /forgot-password` in 60 s | 6th is `429`; same for `POST /reset-password` |
| TC-18 | Parameterized SQL | Repo checkout | Every new `SELECT` / `UPDATE` uses `?` placeholders; no concatenation |
| TC-19 | Mailer reused (no new dep) | Repo checkout | `core/mailer.py` is the only mailer touched; `pyproject`/`uv.lock` diff empty |
| TC-20 | Untouched files | Repo checkout | `git diff --stat` empty for the forbidden files + lockfiles + existing templates |
| TC-21 | App boots + normal login | Repo checkout | `uv run …` no traceback; correct pw → `200` |
| TC-22 | Docs updated | Repo checkout | feature #7 "Done (v1.0.9)"; v1.0.9 row; setup section; CLAUDE entries present |

---

## 10. Verification Steps

Run from the repo root.

### 10.1 Schema (AC-01, TC-01)
```bash
rm -f vulnerable_app.db
uv run backend/app/main.py &
sqlite3 vulnerable_app.db "PRAGMA table_info(users);" | grep -E 'password_reset_token|password_reset_token_expires'   # both present
```

### 10.2 Unconfigured Degrade (AC-08, TC-03, TC-04)
```bash
# With no SENDGRID_* in .env / env:
uv run backend/app/main.py &
curl -s http://localhost:3001/forgot-password | grep -c 'email_not_configured'   # >= 1
```

### 10.3 Request → Reset → Login (AC-03, AC-05, TC-05, TC-09, TC-12)
```bash
# Create + verify a local user (SMTP-configured signup → click link), then:
curl -s http://localhost:3001/forgot-password    # 200 (HTML form)
TOKEN=$(curl -s -c jar.txt http://localhost:3001/forgot-password | grep -Eo 'name="csrf_token" value="[A-Za-z0-9_-]{43}"' | sed -E 's/.*value="([^"]+)".*/\1/')
curl -s -b jar.txt -X POST http://localhost:3001/forgot-password \
  --data-urlencode 'email=alice@example.com' --data-urlencode "csrf_token=$TOKEN" -w "\n%{http_code}\n"
# 200 {"success": true, "message": "If that email is registered, a reset link has been sent."}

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
# 302 Location: /login?reset=ok; token columns cleared; password updated.

# Log in with the new password:
LOGIN_CSRF=$(curl -s -c jar.txt http://localhost:3001/login | grep -Eo 'name="csrf_token" value="[A-Za-z0-9_-]{43}"' | sed -E 's/.*value="([^"]+)".*/\1/')
curl -s -b jar.txt -X POST http://localhost:3001/login \
  --data-urlencode 'username=alice' --data-urlencode 'password=NewStrong1!Pass' \
  --data-urlencode "csrf_token=$LOGIN_CSRF" -w "\n%{http_code}\n"   # 200 {"success": true, "redirect": "/welcome"}
```

### 10.4 Single-Use + Expiry (AC-04, AC-06, TC-10, TC-11, TC-13)
```bash
# With PASSWORD_RESET_TTL_SECONDS=2:
# 1) Request, get the link, wait 3 s, click -> verify_result "expired".
# 2) Request again, click, submit a strong new password -> 302 /login?reset=ok.
# 3) Replay the same token in another POST -> 400 generic failure body, no mutation.
```

### 10.5 Enumeration Resistance (AC-07, TC-06, TC-07)
```bash
# Three submissions with three different email shapes (known local, known Google-only, unknown).
# All three return 200 with the same body. Inspect the DB:
sqlite3 vulnerable_app.db "SELECT username, password_reset_token FROM users WHERE username IN ('alice','google_only','nobody');"
# alice may have a token (from a separate, prior step); google_only and nobody have NULL.
# The route's response body is identical for all three.
```

### 10.6 Weak Password (AC-09, TC-14)
```bash
# Fresh token + new_password=password -> 400 fixed strength message; token still set.
sqlite3 vulnerable_app.db "SELECT password_reset_token FROM users WHERE username='alice';"   # still a token
```

### 10.7 CSRF + Rate Limit (AC-15, TC-17)
```bash
# Six POST /forgot-password in <60 s from one IP:
for i in 1 2 3 4 5 6; do
  curl -s -b jar.txt -X POST http://localhost:3001/forgot-password \
    --data-urlencode 'email=alice@example.com' --data-urlencode "csrf_token=$TOKEN" -w "\n$i=%{http_code}\n"
done
# 1-5: 200; 6: 429 with Retry-After (the unchanged per-IP RateLimitMiddleware).
```

### 10.8 File / Dependency Audit (AC-10…AC-13, TC-18, TC-19, TC-20)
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
  pyproject.toml backend/pyproject.toml uv.lock     # all empty
```

Expected `git status --porcelain` (declared files + docs only):
```
 M backend/app/db/session.py
 M backend/app/core/config.py
 M backend/app/core/mailer.py
 M backend/app/services/auth_service.py
 M backend/app/api/routes/auth.py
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
