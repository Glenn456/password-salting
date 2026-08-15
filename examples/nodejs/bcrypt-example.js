/**
 * bcrypt in Node.js
 *
 *   npm install bcrypt
 *
 * Remember the 72 byte input limit. Anything longer is silently truncated.
 */

const bcrypt = require('bcrypt');

const COST = 12;

async function hashPassword(password) {
  if (Buffer.byteLength(password, 'utf8') > 72) {
    throw new Error(
      'bcrypt truncates past 72 bytes. Pre-hash with SHA-256 and base64-encode, ' +
      'or use Argon2id instead.'
    );
  }
  return bcrypt.hash(password, COST);
}

async function verifyPassword(storedHash, password) {
  try {
    return await bcrypt.compare(password, storedHash);
  } catch {
    return false;
  }
}

function needsRehash(storedHash, cost = COST) {
  const parsed = parseInt(storedHash.split('$')[2], 10);
  return Number.isNaN(parsed) || parsed < cost;
}

async function main() {
  const password = 'correct horse battery staple';
  const h = await hashPassword(password);

  console.log(`Hash: ${h}\n`);

  const p = h.split('$');
  console.log('Anatomy:');
  console.log(`  variant  ${p[1]}`);
  console.log(`  cost     ${p[2]}  (2^${p[2]} iterations)`);
  console.log(`  salt     ${p[3].slice(0, 22)}`);
  console.log(`  hash     ${p[3].slice(22)}\n`);

  console.log(`correct password -> ${await verifyPassword(h, password)}`);
  console.log(`wrong password   -> ${await verifyPassword(h, 'wrong')}`);
  console.log(`needs rehash     -> ${needsRehash(h)}`);
}

if (require.main === module) main().catch(console.error);

module.exports = { hashPassword, verifyPassword, needsRehash };
