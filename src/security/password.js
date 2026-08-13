/**
 * Password hashing (Task 2, activity 13).
 *
 * Default: Argon2id (memory-hard, salted, tunable) as recommended by OWASP.
 * Fallback: scrypt from node:crypto, for machines where the native argon2
 * binding cannot be installed. Both store a self-describing string that
 * embeds the algorithm, parameters and a per-password random salt, so no
 * plaintext or unsalted digest ever reaches the database.
 */
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { config } from '../config.js';

const scrypt = promisify(crypto.scrypt);
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

let argon2;
async function loadArgon2() {
  if (argon2 === undefined) {
    try {
      argon2 = (await import('argon2')).default;
    } catch {
      argon2 = null; // native module unavailable -> caller falls back to scrypt
    }
  }
  return argon2;
}

export async function hashPassword(plain) {
  if (typeof plain !== 'string' || plain.length === 0) {
    throw new TypeError('password must be a non-empty string');
  }
  if (config.password.algo === 'argon2id') {
    const a2 = await loadArgon2();
    if (a2) {
      return a2.hash(plain, { type: a2.argon2id, ...config.password.argon2 });
    }
  }
  const salt = crypto.randomBytes(16);
  const dk = await scrypt(plain, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `$scrypt$N=${SCRYPT.N},r=${SCRYPT.r},p=${SCRYPT.p}$${salt.toString('base64')}$${dk.toString('base64')}`;
}

export async function verifyPassword(storedHash, plain) {
  if (typeof storedHash !== 'string' || typeof plain !== 'string') return false;

  if (storedHash.startsWith('$scrypt$')) {
    const [, , paramStr, saltB64, hashB64] = storedHash.split('$');
    const params = Object.fromEntries(
      paramStr.split(',').map((kv) => {
        const [k, v] = kv.split('=');
        return [k, Number(v)];
      }),
    );
    const salt = Buffer.from(saltB64, 'base64');
    const expected = Buffer.from(hashB64, 'base64');
    const actual = await scrypt(plain, salt, expected.length, {
      N: params.N, r: params.r, p: params.p,
    });
    // Constant-time comparison prevents timing oracles on the digest.
    return crypto.timingSafeEqual(expected, actual);
  }

  if (storedHash.startsWith('$argon2')) {
    const a2 = await loadArgon2();
    if (!a2) throw new Error('argon2 hash found but the argon2 module is not installed');
    try {
      return await a2.verify(storedHash, plain);
    } catch {
      return false;
    }
  }

  // Unknown / legacy format (e.g. a plaintext or MD5 column from the starter app):
  // never accept it, and surface it so the operator migrates the record.
  return false;
}

/** True when a stored value is clearly not a modern salted hash. Used by the audit test. */
export function looksLikeInsecureHash(stored) {
  if (typeof stored !== 'string') return true;
  if (stored.startsWith('$argon2') || stored.startsWith('$scrypt$') || stored.startsWith('$2')) {
    return false;
  }
  return true;
}
