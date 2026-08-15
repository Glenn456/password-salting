#!/usr/bin/env python3
"""
Rainbow table demo.

Builds a small precomputed table against unsalted SHA-256, cracks a leaked
database instantly, then repeats the exercise against salted hashes and fails.

No dependencies. Runs on a standard Python 3 install.
"""

import hashlib
import secrets
import time

# A tiny stand-in for the millions of entries in a real wordlist.
WORDLIST = [
    "password", "123456", "qwerty", "letmein", "admin",
    "welcome", "monkey", "dragon", "football", "iloveyou",
    "abc123", "password1", "sunshine", "princess", "trustno1",
    "nairobi", "safaricom", "kenya2026", "manchester", "liverpool",
]

# What four users actually chose. Note the two duplicates.
USERS = [
    ("alice",   "password"),
    ("brian",   "letmein"),
    ("cynthia", "password"),   # same as alice
    ("daniel",  "nairobi"),
]

BAR = "=" * 68


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def build_rainbow_table(wordlist):
    """Precompute hash -> plaintext for every candidate password."""
    return {sha256(word): word for word in wordlist}


def demo_unsalted():
    print(BAR)
    print("PART 1 - unsalted SHA-256")
    print(BAR)

    db = [(user, sha256(pw)) for user, pw in USERS]

    print("\nThe leaked table:\n")
    for user, h in db:
        print(f"  {user:<9} {h}")

    dupes = {}
    for user, h in db:
        dupes.setdefault(h, []).append(user)
    shared = [users for users in dupes.values() if len(users) > 1]
    if shared:
        print("\n  [!] Identical hashes reveal shared passwords: " +
              ", ".join(" and ".join(u) for u in shared))

    print("\nBuilding the rainbow table...")
    t0 = time.perf_counter()
    table = build_rainbow_table(WORDLIST)
    build_ms = (time.perf_counter() - t0) * 1000
    print(f"  {len(table)} entries in {build_ms:.2f} ms  (built once, reused forever)")

    print("\nCracking:\n")
    t0 = time.perf_counter()
    cracked = 0
    for user, h in db:
        hit = table.get(h)
        if hit:
            cracked += 1
            print(f"  {user:<9} CRACKED  ->  {hit}")
        else:
            print(f"  {user:<9} not in table")
    crack_ms = (time.perf_counter() - t0) * 1000

    print(f"\n  {cracked}/{len(db)} accounts in {crack_ms:.3f} ms.")
    print("  No password guessing took place. This was a dictionary lookup.")


def demo_salted():
    print("\n" + BAR)
    print("PART 2 - the same passwords, salted")
    print(BAR)

    db = []
    for user, pw in USERS:
        salt = secrets.token_hex(16)
        db.append((user, salt, sha256(salt + pw)))

    print("\nThe leaked table:\n")
    for user, salt, h in db:
        print(f"  {user:<9} salt={salt[:16]}...  {h[:40]}...")

    alice = next(r for r in db if r[0] == "alice")
    cynthia = next(r for r in db if r[0] == "cynthia")
    print("\n  alice and cynthia still share the password 'password'.")
    print(f"  alice   -> {alice[2][:48]}...")
    print(f"  cynthia -> {cynthia[2][:48]}...")
    print("  The hashes no longer match. Password reuse is invisible.")

    print("\nTrying the same rainbow table:\n")
    table = build_rainbow_table(WORDLIST)
    for user, salt, h in db:
        print(f"  {user:<9} {'CRACKED' if table.get(h) else 'no match'}")

    print("\n  The table is worthless. Every salt would need its own table.")

    print("\nAttacking one account directly:\n")
    target = db[0]
    t0 = time.perf_counter()
    found = None
    tried = 0
    for word in WORDLIST:
        tried += 1
        if sha256(target[1] + word) == target[2]:
            found = word
            break
    elapsed = (time.perf_counter() - t0) * 1000

    print(f"  {target[0]}: {tried} guesses in {elapsed:.3f} ms -> {found}")
    print("\n  Salt did not stop this. It forced the attacker to work per account")
    print("  instead of once for the whole database, but SHA-256 is still fast.")
    print("  Stopping this needs a SLOW hash: Argon2id, bcrypt or scrypt.")


def closing():
    print("\n" + BAR)
    print("WHAT THIS SHOWS")
    print(BAR)
    print("""
  Salt gives you:
    - precomputed tables become useless
    - cracking costs scale per user, not per database
    - password reuse across accounts is hidden

  Salt does NOT give you:
    - protection against a targeted attack on one account
    - any defence against weak passwords

  For those you need a deliberately slow, memory-hard hash.
  See examples/python/argon2_example.py.
""")


if __name__ == "__main__":
    demo_unsalted()
    demo_salted()
    closing()
