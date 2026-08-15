/**
 * Argon2id in Node.js
 *
 *   npm install argon2
 */

const argon2 = require('argon2');

// OWASP baseline. Benchmark before shipping; see docs/choosing-parameters.md
const OPTS = {
  type: argon2.argon2id,
  memoryCost: 19456,   // 19 MiB, in KiB
  timeCost: 2,
  parallelism: 1,
};

async function hashPassword(password) {
  return argon2.hash(password, OPTS);
}

async function verifyPassword(storedHash, password) {
  try {
    return await argon2.verify(storedHash, password);
  } catch {
    return false;   // malformed or unrecognised hash
  }
}

function needsRehash(storedHash) {
  return argon2.needsRehash(storedHash, OPTS);
}

/** Verify and transparently upgrade the stored hash when policy has moved on. */
async function login(storedHash, password) {
  const ok = await verifyPassword(storedHash, password);
  if (!ok) return { ok: false, hash: storedHash };
  if (needsRehash(storedHash)) {
    return { ok: true, hash: await hashPassword(password) };  // persist this
  }
  return { ok: true, hash: storedHash };
}

async function main() {
  const password = 'correct horse battery staple';

  const h1 = await hashPassword(password);
  const h2 = await hashPassword(password);

  console.log('Encoded hash:');
  console.log(`  ${h1}\n`);

  console.log('Same password hashed twice:');
  console.log(`  ${h1.slice(0, 60)}...`);
  console.log(`  ${h2.slice(0, 60)}...`);
  console.log(`  identical: ${h1 === h2}   <- unique salt each time\n`);

  const p = h1.split('$');
  console.log('Anatomy:');
  console.log(`  algorithm  ${p[1]}`);
  console.log(`  version    ${p[2]}`);
  console.log(`  parameters ${p[3]}`);
  console.log(`  salt       ${p[4]}`);
  console.log(`  hash       ${p[5]}\n`);

  console.log(`correct password -> ${await verifyPassword(h1, password)}`);
  console.log(`wrong password   -> ${await verifyPassword(h1, 'wrong')}`);
  console.log(`needs rehash     -> ${needsRehash(h1)}`);
}

if (require.main === module) main().catch(console.error);

module.exports = { hashPassword, verifyPassword, needsRehash, login };
