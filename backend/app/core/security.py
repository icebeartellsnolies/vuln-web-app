"""Password hashing primitives.

Closes VULN-5 (Weak Password Storage). The pre-fix code hashed passwords with
unsalted MD5; this module replaces that with bcrypt at cost factor 12, which
produces a per-call random salt and is intentionally slow to make
brute-forcing expensive even if the database is leaked.

Public surface: hash_password() and verify_password(). The auth service uses
hash_password() on signup to produce the stored hash, and verify_password()
on login to check a candidate password against that stored hash.
"""

import random

import bcrypt

# Work factor for bcrypt. 12 ~= ~250 ms per hash on modern hardware -- slow
# enough to make brute-force impractical, fast enough that legitimate logins
# feel instant. Bumping this raises the per-attempt cost roughly 2x per step.
BCRYPT_ROUNDS = 12


def hash_password(password: str) -> str:
    """Hash a plaintext password for storage in the users table.

    bcrypt.gensalt() produces a fresh random salt every call, so two users
    with identical passwords get different hashes (defeats rainbow tables).
    The salt is embedded in the returned hash string, so verify_password()
    does not need to know it separately.
    """
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    """Check a candidate password against a stored bcrypt hash.

    Returns False (never raises) on malformed hashes. This matters because
    the database may still contain legacy MD5 hex digests from before the
    bcrypt fix -- bcrypt.checkpw() raises ValueError on those, and a raise
    here would crash the login handler. Failing closed (returning False)
    means legacy MD5 accounts simply cannot authenticate, which is the
    correct security posture: operators are expected to wipe the DB or have
    affected users re-register (see CLAUDE.md "Login Flow After the Bcrypt
    Fix").
    """
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def generate_reset_token() -> str:
    """Generate a password-reset token (Forgot Password / Reset, v1.0.9).

    DELIBERATELY WEAK (lab posture): the token is a 4-digit decimal string
    chosen with stdlib random.randint(1000, 9999). It is short enough to be
    brute-forced (10^4 = 10,000 candidates), uses Python's non-cryptographic
    default RNG, and provides no entropy beyond its digit count. The reset
    flow is intentionally left weak here so students can practice guessing
    a known, predictable token; the hardened version lives in the spec /
    plan (secrets.token_urlsafe(32), single-use, time-bounded). Per the
    user's instruction, this function is additive and does not modify the
    existing bcrypt surface above.
    """
    return str(random.randint(1000, 9999))
