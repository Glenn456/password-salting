#!/usr/bin/env python3
"""
Argon2id password hashing - the current recommended default.

    pip install argon2-cffi

The library generates the salt, embeds it in the output string, and gives
you constant-time verification. You do not manage salt yourself.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

# OWASP baseline. Benchmark on your own production hardware before shipping;
# see docs/choosing-parameters.md.
ph = PasswordHasher(
    time_cost=2,        # iterations
    memory_cost=19456,  # 19 MiB, in KiB
    parallelism=1,      # threads
    hash_len=32,        # output length in bytes
    salt_len=16,        # salt length in bytes
)


def hash_password(password: str) -> str:
    """Return an encoded hash string safe to store in a database column."""
    return ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Constant-time verification. Never compare hash strings with ==."""
    try:
        ph.verify(stored_hash, password)
        return True
    except VerifyMismatchError:
        return False          # wrong password
    except (VerificationError, InvalidHashError):
        return False          # corrupt or unrecognised hash


def needs_rehash(stored_hash: str) -> bool:
    """True when the stored hash used weaker parameters than current policy."""
    return ph.check_needs_rehash(stored_hash)


def login(stored_hash: str, password: str):
    """
    Verify, and transparently upgrade the hash when cost parameters have
    been raised since the user last logged in.
    """
    if not verify_password(stored_hash, password):
        return False, stored_hash
    if needs_rehash(stored_hash):
        return True, hash_password(password)   # persist this new value
    return True, stored_hash


if __name__ == "__main__":
    password = "correct horse battery staple"

    h1 = hash_password(password)
    h2 = hash_password(password)

    print("Encoded hash:")
    print(f"  {h1}\n")

    print("Same password hashed twice:")
    print(f"  {h1[:60]}...")
    print(f"  {h2[:60]}...")
    print(f"  identical: {h1 == h2}   <- unique salt each time\n")

    parts = h1.split("$")
    print("Anatomy of the encoded string:")
    print(f"  algorithm  {parts[1]}")
    print(f"  version    {parts[2]}")
    print(f"  parameters {parts[3]}")
    print(f"  salt       {parts[4]}")
    print(f"  hash       {parts[5]}")
    print("  Salt and parameters travel with the hash. Nothing extra to store.\n")

    print("Verification:")
    print(f"  correct password   -> {verify_password(h1, password)}")
    print(f"  wrong password     -> {verify_password(h1, 'wrong')}")
    print(f"  needs rehash       -> {needs_rehash(h1)}")

    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(password)
    print(f"  legacy weak hash   -> needs rehash: {needs_rehash(weak)}")
