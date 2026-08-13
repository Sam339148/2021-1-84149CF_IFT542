/**
 * All SQL in this file uses bound parameters ($1, $2, ...). No user-controlled
 * string is ever concatenated into a statement - see
 * docs/TASK2_authentication_sqli.md for the before/after comparison.
 */
import { query, queryOne } from '../db.js';

export function findByEmail(email) {
  return queryOne(
    `SELECT id, email, password_hash, role, full_name, matric_no, phone, bio,
            mfa_enabled, totp_secret, is_active, created_at
       FROM users
      WHERE email = $1
      LIMIT 1`,
    [email],
  );
}

export function findById(id) {
  return queryOne(
    `SELECT id, email, role, full_name, matric_no, phone, bio, mfa_enabled, is_active
       FROM users WHERE id = $1 LIMIT 1`,
    [id],
  );
}

export function updateProfile(id, { fullName, phone, bio }) {
  return query(
    'UPDATE users SET full_name = $1, phone = $2, bio = $3, updated_at = NOW() WHERE id = $4',
    [fullName, phone, bio, id],
  );
}

export function createUser({ email, passwordHash, role, fullName, matricNo, totpSecret = null }) {
  return query(
    `INSERT INTO users (email, password_hash, role, full_name, matric_no, mfa_enabled, totp_secret)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [email, passwordHash, role, fullName, matricNo, Boolean(totpSecret), totpSecret],
  );
}

export function countUsers() {
  return queryOne('SELECT COUNT(*) AS total FROM users');
}

export function listPasswordHashes() {
  return query('SELECT id, email, password_hash FROM users');
}
