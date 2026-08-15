#!/usr/bin/env python3
"""
Benchmark password hashing on your own hardware.

    pip install argon2-cffi bcrypt

Cost parameters copied from a blog post are guesses. These are measurements.
Target roughly 250-500 ms per verification on production hardware.
"""

import hashlib
import time

BAR = "=" * 68
TARGET_LO, TARGET_HI = 250, 500
PASSWORD = "correct horse battery staple"


def timed(fn, runs=3):
    best = float("inf")
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        best = min(best, (time.perf_counter() - t0) * 1000)
    return best


def verdict(ms):
    if ms < TARGET_LO:
        return "too fast - raise the cost"
    if ms > TARGET_HI:
        return "slow - users will feel this"
    return "in the target range"


def bench_fast_hashes():
    print(f"\n{BAR}\nGENERAL PURPOSE HASHES - never use these for passwords\n{BAR}\n")
    for name in ("md5", "sha1", "sha256"):
        fn = getattr(hashlib, name)
        t0 = time.perf_counter()
        n = 0
        while time.perf_counter() - t0 < 0.35:
            for _ in range(2000):
                fn(PASSWORD.encode()).hexdigest()
            n += 2000
        rate = n / (time.perf_counter() - t0)
        print(f"  {name:<8} {rate:>12,.0f} hashes/sec on one CPU core")
    print("\n  A GPU rig does this several orders of magnitude faster.")
    print("  Speed is the attacker's advantage. You want slow.")


def bench_argon2():
    try:
        from argon2 import PasswordHasher
    except ImportError:
        print("\n  [skip] argon2-cffi not installed")
        return
    print(f"\n{BAR}\nARGON2ID\n{BAR}\n")
    print(f"  {'memory':>9} {'iters':>6} {'par':>4} {'ms':>8}   verdict")
    print("  " + "-" * 58)
    for mem, t, par in [(19456,2,1), (32768,2,1), (47104,1,1), (65536,3,2), (131072,4,2)]:
        ph = PasswordHasher(memory_cost=mem, time_cost=t, parallelism=par)
        ms = timed(lambda: ph.hash(PASSWORD))
        print(f"  {mem//1024:>6} MiB {t:>6} {par:>4} {ms:>8.1f}   {verdict(ms)}")
    print("\n  OWASP baseline is 19 MiB / 2 iterations / 1 thread.")
    print("  Raise memory before iterations. Memory is what defeats GPUs.")


def bench_bcrypt():
    try:
        import bcrypt
    except ImportError:
        print("\n  [skip] bcrypt not installed")
        return
    print(f"\n{BAR}\nBCRYPT\n{BAR}\n")
    print(f"  {'cost':>5} {'iterations':>12} {'ms':>9}   verdict")
    print("  " + "-" * 55)
    for cost in (8, 10, 11, 12, 13, 14):
        ms = timed(lambda: bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=cost)), runs=2)
        print(f"  {cost:>5} {2**cost:>12,} {ms:>9.1f}   {verdict(ms)}")
    print("\n  Cost is logarithmic. Each step up doubles the work.")


def bench_pbkdf2():
    print(f"\n{BAR}\nPBKDF2-HMAC-SHA256\n{BAR}\n")
    print(f"  {'iterations':>12} {'ms':>9}   verdict")
    print("  " + "-" * 48)
    for iters in (100_000, 310_000, 600_000, 1_000_000):
        ms = timed(lambda: hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), b"saltsalt", iters, 32), runs=2)
        print(f"  {iters:>12,} {ms:>9.1f}   {verdict(ms)}")
    print("\n  OWASP guidance is 600,000+ for SHA-256.")
    print("  Not memory-hard, so GPUs remain very effective. Prefer Argon2id.")


if __name__ == "__main__":
    print(f"\n{BAR}")
    print("PASSWORD HASHING BENCHMARK")
    print(f"target: {TARGET_LO}-{TARGET_HI} ms per verification")
    print(BAR)
    bench_fast_hashes()
    bench_argon2()
    bench_bcrypt()
    bench_pbkdf2()
    print(f"\n{BAR}")
    print("  Benchmark on hardware that matches production, not your laptop.")
    print("  Re-run annually and raise cost as hardware improves.")
    print(f"{BAR}\n")
