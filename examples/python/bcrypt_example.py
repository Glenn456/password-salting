#!/usr/bin/env python3
"""
bcrypt - mature, widely supported, still acceptable in 2026.

    pip install bcrypt

Two things to know:
  1. The 72 byte input limit. Longer inputs are silently truncated.
  2. Cost is logarithmic. Each +1 doubles the work.
"""

import bcrypt

COST = 12   # benchmark this; see docs/choosing-parameters.md


def hash_password(password: str) -> bytes:
    pw = password.encode("utf-8")
    if len(pw) > 72:
        raise ValueError(
            "bcrypt silently truncates past 72 bytes. Pre-hash with SHA-256 "
            "and base64-encode, or use Argon2id instead."
        )
    return bcrypt.hashpw(pw, bcrypt.gensalt(rounds=COST))


def verify_password(stored: bytes, password: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored)
    except (ValueError, TypeError):
        return False


def needs_rehash(stored: bytes, cost: int = COST) -> bool:
    try:
        return int(stored.split(b"$")[2]) < cost
    except (IndexError, ValueError):
        return True


if __name__ == "__main__":
    password = "correct horse battery staple"
    h = hash_password(password)

    print(f"Hash: {h.decode()}\n")

    parts = h.decode().split("$")
    print("Anatomy:")
    print(f"  variant  {parts[1]}")
    print(f"  cost     {parts[2]}  (2^{parts[2]} iterations)")
    print(f"  salt     {parts[3][:22]}")
    print(f"  hash     {parts[3][22:]}\n")

    print(f"correct password -> {verify_password(h, password)}")
    print(f"wrong password   -> {verify_password(h, 'wrong')}")
    print(f"needs rehash     -> {needs_rehash(h)}\n")

    print("The 72 byte trap:")
    a = "A" * 72
    b = "A" * 72 + "completely different tail"
    t = bcrypt.hashpw(a.encode(), bcrypt.gensalt(rounds=4))
    print(f"  72 A's and 72 A's + extra verify against the same hash: "
          f"{bcrypt.checkpw(b.encode(), t)}")
    print("  Both accepted. Everything past byte 72 was discarded.")
