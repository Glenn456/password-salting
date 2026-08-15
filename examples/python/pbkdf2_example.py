#!/usr/bin/env python3
"""
PBKDF2-HMAC-SHA256 - only when FIPS compliance requires it.

Standard library only, no dependencies.

PBKDF2 is not memory-hard, which makes it markedly weaker than Argon2id or
bcrypt against GPU cracking. Use it when a compliance regime demands a
FIPS-validated primitive, and not otherwise.
"""

import hashlib
import hmac
import secrets
import base64

ITERATIONS = 600_000   # OWASP guidance for PBKDF2-HMAC-SHA256
SALT_BYTES = 16
KEY_BYTES = 32


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations, KEY_BYTES)
    return "$".join([
        "pbkdf2-sha256",
        str(iterations),
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode(),
    ])


def verify_password(stored: str, password: str) -> bool:
    try:
        scheme, iters, salt_b64, dk_b64 = stored.split("$")
        if scheme != "pbkdf2-sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                                     int(iters), len(expected))
        # compare_digest is constant time. A plain == leaks timing information.
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def needs_rehash(stored: str, iterations: int = ITERATIONS) -> bool:
    try:
        return int(stored.split("$")[1]) < iterations
    except (IndexError, ValueError):
        return True


if __name__ == "__main__":
    password = "correct horse battery staple"
    h = hash_password(password)

    print(f"Stored value:\n  {h}\n")
    print(f"correct password -> {verify_password(h, password)}")
    print(f"wrong password   -> {verify_password(h, 'wrong')}")

    legacy = hash_password(password, iterations=10_000)
    print(f"\n10k iteration legacy hash needs rehash -> {needs_rehash(legacy)}")
    print("\nNote: PBKDF2 is not memory-hard. Prefer Argon2id where you can.")
