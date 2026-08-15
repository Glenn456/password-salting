# Password Salting

**Why password hashing needs salt, what to use in 2026, and how to migrate a database that got it wrong.**

Every few weeks another breach dumps a credential table onto a criminal market. Whether that dump is a minor embarrassment or a catastrophe for your users comes down to decisions made years earlier by whoever wrote the authentication code.

This repository is a practical reference for making those decisions correctly, with runnable examples in Python, Node.js and Go.

---

## The short version

If you only read one section, read this one.

| Do | Do not |
|---|---|
| Use **Argon2id**, or bcrypt / scrypt where Argon2 is unavailable | Use MD5, SHA-1, SHA-256, or any general purpose hash |
| Let the library generate the salt | Write your own salt logic |
| Use a **unique random salt per password** | Reuse one salt across the database |
| Store the salt alongside the hash, in the open | Try to keep the salt secret |
| Use a constant-time comparison to verify | Compare hashes with `==` |
| Add a **pepper** in a separate secret store | Put the pepper in the same database |
| Tune the cost so verification takes ~250-500ms | Leave library defaults unexamined |

---

## Why plain hashing fails

A password hash is supposed to be a one-way function. You store `hash(password)` and never the password itself, so a database breach does not immediately hand over everyone's credentials.

That works in theory. In practice, three problems break it.

### 1. Passwords are not random

Users do not pick uniformly distributed 32-byte secrets. They pick `password123`, their child's name, or the same thing they use everywhere else. The set of passwords that people actually choose is small enough to enumerate.

### 2. General purpose hashes are fast, and that is the wrong property

SHA-256 was designed to be quick. That is exactly what you want when checksumming a file and exactly what you do not want when protecting a password. A single modern GPU can compute billions of SHA-256 hashes per second. Speed is the attacker's ally.

### 3. Identical passwords produce identical hashes

Without salt, every user who chose `letmein` shares the same hash. An attacker who cracks it once has cracked it for all of them, and can see at a glance which accounts share a password.

This last property is what enables **rainbow tables**: precomputed lookups mapping hashes back to the inputs that produced them. Build the table once, then reverse any unsalted hash instantly.

Run [`demos/rainbow_table_demo.py`](demos/rainbow_table_demo.py) to watch this happen against a small table, and then watch salting defeat it.

---

## What salt actually does

A salt is a unique random value generated per password and mixed in before hashing.

```
stored = argon2id(password + salt), salt
```

Two users with the same password now produce completely different hashes. That single change achieves three things:

**It kills precomputation.** A rainbow table built for unsalted hashes is worthless. An attacker would need a separate table per salt, which defeats the entire point of precomputing.

**It forces per-user work.** Cracking becomes a separate job for every row in the table rather than one job that solves the whole database.

**It hides password reuse.** Nobody can tell from the hashes which accounts share a password.

Note what salt does **not** do. It does not slow down an attack against a single targeted account, and it does not make a weak password strong. For those you need a slow hash and a sensible password policy. Salt and cost are complementary controls, not alternatives.

The salt is not a secret. It is stored in plain text alongside the hash, and every mainstream library packs it into the output string for you. Its value comes from being unique, not from being hidden.

---

## What to use

### Argon2id, first choice

Winner of the 2015 Password Hashing Competition and the current OWASP recommendation. It is **memory-hard**, meaning it deliberately consumes a large amount of RAM. This is the key defence against GPU and ASIC cracking rigs, which have enormous parallel compute but comparatively little memory per core.

OWASP baseline: **19 MiB memory, 2 iterations, 1 degree of parallelism.**

The `id` variant is a hybrid of Argon2i and Argon2d, resisting both side-channel attacks and GPU cracking. Use it unless you have a specific documented reason not to.

### bcrypt, still fine

Over twenty years old and still holding up. Use a work factor of **10 or higher**, and be aware of the **72 byte input limit** — bcrypt silently truncates anything longer, which matters if you accept passphrases or pre-hash inputs.

### scrypt, acceptable

Also memory-hard. Fewer well-maintained bindings than Argon2 in most ecosystems. Reasonable if it is already in your stack.

### PBKDF2, only when you must

Not memory-hard, so it is far weaker against GPU attacks. Choose it only when compliance requires a FIPS-validated primitive. If you do, use SHA-256 or SHA-512 and a high iteration count — **600,000+ for PBKDF2-HMAC-SHA256** per current OWASP guidance.

---

## Pepper

A pepper is a secret value added to every password before hashing, stored somewhere the database is not — an environment variable, a key management service, an HSM.

```
stored = argon2id(hmac_sha256(password, pepper) + salt), salt
```

The point is straightforward: if an attacker steals only the database, they still cannot mount an offline attack, because they are missing an input.

Peppering is a defence in depth measure, not a substitute for anything above. It helps against database-only compromise and does nothing once an attacker has application server access as well. It also complicates key rotation, so decide deliberately rather than by default.

---

## Tuning cost

Cost parameters are not set-and-forget. Hardware gets faster; your parameters should keep pace.

The rule of thumb: **tune so a single verification takes 250 to 500 milliseconds on your production hardware.** Slow enough to make offline cracking expensive, fast enough that login does not feel broken and your auth endpoint does not become a denial of service target.

Run [`demos/timing_comparison.py`](demos/timing_comparison.py) to measure real numbers on your own machine rather than trusting a table on the internet.

Re-benchmark annually. When you raise the cost, upgrade each user's hash transparently at their next successful login — the pattern is shown in [`docs/migration-guide.md`](docs/migration-guide.md).

---

## Repository contents

```
examples/
  python/     Argon2id, bcrypt and PBKDF2, with verification and rehashing
  nodejs/     Argon2id and bcrypt
  go/         Argon2id using golang.org/x/crypto
demos/
  rainbow_table_demo.py    watch a rainbow table work, then fail against salt
  timing_comparison.py     benchmark algorithms and cost factors on your hardware
  salt_collision_demo.py   identical passwords, different hashes
docs/
  choosing-parameters.md   how to pick and validate cost settings
  migration-guide.md       moving a live database off a legacy scheme
  common-mistakes.md       the errors that keep turning up in real code
```

---

## Running the examples

**Python**
```bash
cd examples/python
pip install -r requirements.txt
python argon2_example.py
```

**Node.js**
```bash
cd examples/nodejs
npm install
node argon2-example.js
```

**Go**
```bash
cd examples/go
go mod tidy
go run argon2_example.go
```

The demos in `demos/` are dependency-light and mostly run on a standard Python install.

---

## References

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [RFC 9106 — Argon2](https://datatracker.ietf.org/doc/html/rfc9106)
- [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Password Hashing Competition](https://www.password-hashing.net/)

---

## License

MIT. See [LICENSE](LICENSE).

Maintained by [Ongalo Glenn](https://glenn456.github.io) — security analyst, Nairobi.
