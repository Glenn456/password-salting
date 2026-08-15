#!/usr/bin/env python3
"""
Identical passwords, different hashes.

Shows what unique per-password salt actually changes in a stored table.
No dependencies.
"""

import hashlib
import secrets

BAR = "=" * 68

# Ten users. Six of them chose the same password.
USERS = [
    ("alice", "password123"), ("brian", "password123"),
    ("cynthia", "password123"), ("daniel", "Tr0ub4dor&3"),
    ("esther", "password123"), ("felix", "password123"),
    ("grace", "hunter2"), ("hassan", "password123"),
    ("irene", "Tr0ub4dor&3"), ("james", "hunter2"),
]


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def show(title, rows, note):
    print(f"\n{BAR}\n{title}\n{BAR}\n")
    for user, h in rows:
        print(f"  {user:<9} {h[:52]}...")

    groups = {}
    for user, h in rows:
        groups.setdefault(h, []).append(user)
    clusters = [g for g in groups.values() if len(g) > 1]

    print(f"\n  distinct hashes: {len(groups)} of {len(rows)}")
    if clusters:
        print("  accounts sharing a hash:")
        for g in clusters:
            print(f"    {', '.join(g)}")
    else:
        print("  no two hashes match")
    print(f"\n  {note}")


if __name__ == "__main__":
    unsalted = [(u, sha(p)) for u, p in USERS]
    show("WITHOUT SALT", unsalted,
         "An attacker reads password reuse straight off the table.\n"
         "  Crack one hash and you have unlocked every account that shares it.\n"
         "  The largest cluster is the highest value target, and it is obvious.")

    salted = [(u, sha(secrets.token_hex(16) + p)) for u, p in USERS]
    show("WITH A UNIQUE SALT PER PASSWORD", salted,
         "Every hash is distinct. The clustering has vanished.\n"
         "  Six accounts still share a password. Nothing in this table says so.\n"
         "  Each one must now be attacked separately.")

    print(f"\n{BAR}\n")
    print("  Salt does not make 'password123' a good password.")
    print("  It removes the attacker's shortcut of solving many accounts at once.\n")
