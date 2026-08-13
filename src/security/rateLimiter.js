/**
 * Login throttling + temporary lockout (Task 2, activity 14).
 *
 * Attempts are recorded per (email, ip) in `login_attempts`. Once
 * LOGIN_MAX_ATTEMPTS failures occur inside LOGIN_WINDOW_MINUTES the
 * account is locked for LOGIN_LOCKOUT_MINUTES. The same generic error is
 * shown whether or not the account exists, so the lockout does not become
 * a user-enumeration oracle.
 */
import { query, queryOne } from '../db.js';
import { config } from '../config.js';

export async function recordFailure(email, ip) {
  await query(
    'INSERT INTO login_attempts (email, ip_address, successful, attempted_at) VALUES ($1, $2, FALSE, NOW())',
    [email, ip ?? 'unknown'],
  );
}

export async function recordSuccess(email, ip) {
  await query(
    'INSERT INTO login_attempts (email, ip_address, successful, attempted_at) VALUES ($1, $2, TRUE, NOW())',
    [email, ip ?? 'unknown'],
  );
}

export async function clearAttempts(email) {
  await query('DELETE FROM login_attempts WHERE email = $1 AND successful = FALSE', [email]);
}

export async function recentFailures(email, ip) {
  // The cut-off is computed in the application and bound as a value: a
  // placeholder is not portable inside an INTERVAL expression, and building
  // the interval by string concatenation would reintroduce injection risk.
  const cutoff = new Date(Date.now() - config.login.windowMs);
  const row = await queryOne(
    `SELECT COUNT(*) AS failures, MAX(attempted_at) AS last_attempt
       FROM login_attempts
      WHERE successful = FALSE
        AND (email = $1 OR ip_address = $2)
        AND attempted_at > $3`,
    [email, ip ?? 'unknown', cutoff],
  );
  return { failures: Number(row?.failures ?? 0), lastAttempt: row?.last_attempt ?? null };
}

/** @returns {{locked: boolean, retryAfterSeconds: number, failures: number}} */
export async function checkLock(email, ip) {
  const { failures, lastAttempt } = await recentFailures(email, ip);
  if (failures < config.login.maxAttempts || !lastAttempt) {
    return { locked: false, retryAfterSeconds: 0, failures };
  }
  const unlockAt = new Date(new Date(lastAttempt).getTime() + config.login.lockoutMs);
  const remainingMs = unlockAt.getTime() - Date.now();
  if (remainingMs <= 0) return { locked: false, retryAfterSeconds: 0, failures };
  return { locked: true, retryAfterSeconds: Math.ceil(remainingMs / 1000), failures };
}
