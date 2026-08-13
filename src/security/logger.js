/**
 * Security event log (Task 3, activity 24).
 *
 * Writes newline-delimited JSON to storage/logs/security.log.
 * Design rules enforced here, not left to the caller:
 *   - who   : user id + pseudonymised email (HMAC prefix), never the raw address
 *   - what  : event name, route, outcome, reason code
 *   - when  : ISO-8601 UTC timestamp
 *   - client: IP with the final octet / last hextet masked
 * A deny-list scrubs any field that looks like a secret before it is written.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { config } from '../config.js';

const LOG_FILE = path.join(config.logDir, 'security.log');
const SENSITIVE_KEY = /(pass|secret|token|authorization|cookie|otp|code|hash|key)/i;

fs.mkdirSync(config.logDir, { recursive: true });

/** Stable, non-reversible pseudonym so repeat offenders can be correlated. */
export function pseudonymise(value) {
  if (!value) return null;
  return (
    'u_' +
    crypto.createHmac('sha256', config.session.secret).update(String(value).toLowerCase())
      .digest('hex').slice(0, 12)
  );
}

export function maskIp(ip) {
  if (!ip) return null;
  const clean = String(ip).replace(/^::ffff:/, '');
  if (clean.includes(':')) return clean.split(':').slice(0, -1).join(':') + ':xxxx';
  const parts = clean.split('.');
  if (parts.length === 4) return `${parts[0]}.${parts[1]}.${parts[2]}.0`;
  return 'unknown';
}

function scrub(details = {}) {
  const out = {};
  for (const [k, v] of Object.entries(details)) {
    if (SENSITIVE_KEY.test(k)) { out[k] = '[REDACTED]'; continue; }
    if (typeof v === 'string' && v.length > 200) { out[k] = v.slice(0, 200) + '...[TRUNCATED]'; continue; }
    out[k] = v;
  }
  return out;
}

export function logSecurityEvent(event, req, details = {}) {
  const entry = {
    ts: new Date().toISOString(),
    event,
    outcome: details.outcome || 'denied',
    actor_id: req?.session?.user?.id ?? null,
    actor_ref: pseudonymise(details.subject ?? req?.session?.user?.email ?? null),
    role: req?.session?.user?.role ?? 'anonymous',
    ip: maskIp(req?.ip),
    method: req?.method ?? null,
    route: req?.originalUrl ? String(req.originalUrl).split('?')[0] : null,
    session_ref: req?.sessionID ? 's_' + crypto.createHash('sha256').update(req.sessionID).digest('hex').slice(0, 10) : null,
    ...scrub({ ...details, subject: undefined, outcome: undefined }),
  };
  delete entry.subject;

  const line = JSON.stringify(entry) + '\n';
  try {
    fs.appendFileSync(LOG_FILE, line);
  } catch {
    /* logging must never break the request path */
  }
  if (!config.isTest) process.stdout.write(`[security] ${line}`);
  return entry;
}

export const LOG_FILE_PATH = LOG_FILE;
