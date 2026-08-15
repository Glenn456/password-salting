# Choosing parameters

Cost settings copied from a blog post are guesses. These are decisions you should measure.

---

## The target

**A single verification should take 250 to 500 milliseconds on production hardware.**

Slow enough that offline cracking is expensive. Fast enough that login feels responsive and your auth endpoint does not become a denial of service target.

Run [`demos/timing_comparison.py`](../demos/timing_comparison.py) on hardware that matches production. Not your laptop, which is probably faster than your smallest container.

---

## Argon2id

Three knobs.

| Parameter | What it does | Guidance |
|---|---|---|
| `memory_cost` | RAM consumed, in KiB | **Raise this first.** Memory is what defeats GPUs |
| `time_cost` | Iterations over that memory | Raise once memory is capped by your infrastructure |
| `parallelism` | Threads used | Match to cores you can spare per login |

**OWASP baseline: 19456 KiB (19 MiB), 2 iterations, 1 degree of parallelism.**

Treat that as a floor rather than a target. If your servers can afford it, more memory buys more security than more iterations.

Capacity planning matters here. At 19 MiB per hash and 50 concurrent logins you need roughly 1 GB of headroom purely for authentication. Size that deliberately.

---

## bcrypt

One knob: **cost**, and it is logarithmic. Cost 12 is 2^12 = 4096 iterations, and cost 13 is double that.

| Cost | Rough time | Use |
|---|---|---|
| 10 | ~65 ms | absolute minimum in 2026 |
| 12 | ~250 ms | sensible default |
| 13 | ~500 ms | high value accounts |
| 14+ | 1 s+ | usually too slow for interactive login |

Benchmark rather than trusting the table. Times vary widely with CPU.

---

## PBKDF2

One knob: **iterations**. OWASP guidance is **600,000+ for PBKDF2-HMAC-SHA256** and **210,000+ for SHA-512**.

PBKDF2 is not memory-hard, so a GPU attacks it far more effectively than Argon2id at equivalent wall-clock cost. Choose it only when FIPS validation requires it.

---

## Deciding under constraints

**Serverless with a low memory ceiling.** Argon2id at reduced memory, or bcrypt at cost 12. Do not silently drop to PBKDF2 to fit a limit.

**High login volume.** Memory is your bottleneck. Calculate peak concurrent logins × memory cost and confirm you have the headroom before raising it.

**Mobile or embedded clients doing local verification.** Test on the slowest device you support, not the fastest.

**Compliance requires FIPS.** PBKDF2-HMAC-SHA256 at 600,000+, and document that the choice was driven by compliance rather than security preference.

---

## Re-evaluating

Set a recurring annual reminder to:

1. Re-run the benchmark on current production hardware
2. Compare against the latest OWASP Password Storage Cheat Sheet
3. Raise parameters if verification has drifted below 250 ms
4. Confirm rehash-on-login is working and hashes are actually being upgraded

Parameters that are never revisited decay silently. The code keeps working, and the protection quietly erodes.
