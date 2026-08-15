# Migrating a live database

You have inherited a system storing unsalted MD5, or bcrypt at cost 8, or PBKDF2 at 10,000 iterations. You cannot rehash everyone, because you do not have anyone's plaintext password.

There are two workable strategies.

---

## Strategy 1: rehash on login

**Best when** you can tolerate old hashes remaining until users return.

The only moment you legitimately hold a plaintext password is during a successful login. Use it.

```python
def login(email, password):
    user = db.get_user(email)
    if not user:
        # dummy verification so timing does not reveal account existence
        ph.verify(DUMMY_HASH, password)
        return None

    if not verify_against_stored_scheme(user, password):
        return None

    # correct password in hand, right now, and only right now
    if needs_upgrade(user.password_hash):
        user.password_hash = ph.hash(password)
        user.hash_scheme = "argon2id"
        db.save(user)

    return user
```

Track the scheme per row so you know how to verify each one:

```sql
ALTER TABLE users ADD COLUMN hash_scheme VARCHAR(32) DEFAULT 'legacy_md5';
```

```python
def verify_against_stored_scheme(user, password):
    if user.hash_scheme == "argon2id":
        return argon2_verify(user.password_hash, password)
    if user.hash_scheme == "bcrypt":
        return bcrypt.checkpw(password.encode(), user.password_hash)
    if user.hash_scheme == "legacy_md5":
        return hmac.compare_digest(md5(password), user.password_hash)
    return False
```

**Trade-off.** Dormant accounts keep their weak hashes indefinitely. Pair this with a deadline: after six to twelve months, force a reset on anything still unmigrated.

---

## Strategy 2: wrap the old hash

**Best when** you need every row protected immediately and cannot wait for users to log in.

Hash the existing hash with the new algorithm.

```python
# one-time migration, no plaintext required
for user in db.all_users():
    user.password_hash = ph.hash(user.password_hash)   # argon2id over the old digest
    user.hash_scheme = "argon2id(md5)"
    db.save(user)
```

Verification then applies the same two steps:

```python
def verify(user, password):
    if user.hash_scheme == "argon2id(md5)":
        legacy = md5(password)
        return argon2_verify(user.password_hash, legacy)
    ...
```

Every row is protected by Argon2id from the moment the migration finishes, including dormant accounts.

**Trade-off.** You are permanently carrying the weak inner hash, and the nesting adds complexity. Combine it with strategy 1 so that logins collapse the wrapper down to a clean Argon2id hash over the real password.

---

## Recommended: do both

1. **Immediately** wrap every existing hash so no row is left on the weak scheme.
2. **On each successful login**, replace the wrapped hash with a clean Argon2id hash over the plaintext.
3. **After six months**, force a password reset for anything still wrapped.
4. **Then** drop the legacy verification branches entirely.

---

## Rollout checklist

- [ ] Add `hash_scheme` column with a default matching current reality
- [ ] Implement verification for every scheme present in the table
- [ ] Deploy verification support **before** anything starts writing new formats
- [ ] Run the wrapping migration on a restored backup first and verify logins still work
- [ ] Add a metric counting logins per scheme so you can watch migration progress
- [ ] Run the wrapping migration in production
- [ ] Enable rehash-on-login
- [ ] Monitor the metric until the legacy count flattens
- [ ] Force reset on the remainder
- [ ] Remove legacy code paths and drop the column if no longer needed

---

## Do not

**Do not email users their password.** You should not be able to.

**Do not force an immediate reset for everyone.** It trains people to expect unexpected reset emails, which is exactly the behaviour phishing depends on. Migrate quietly in the background and only force resets on the long tail.

**Do not skip the metric.** Without it you have no idea whether the migration is progressing or silently failing.
