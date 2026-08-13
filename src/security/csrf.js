/**
 * Anti-CSRF (Task 3, activity 21) - synchroniser-token pattern.
 *
 * One random token per session, compared in constant time against the
 * `_csrf` field of every state-changing request. Combined with
 * SameSite=Lax session cookies (see src/app.js) and an Origin check,
 * a cross-site form post cannot forge a state change.
 */
import crypto from 'node:crypto';
import { config } from '../config.js';
import { logSecurityEvent } from './logger.js';

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function ensureToken(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('base64url');
  }
  return req.session.csrfToken;
}

export function tokensMatch(expected, provided) {
  if (typeof expected !== 'string' || typeof provided !== 'string') return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(provided);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function originAllowed(req) {
  const origin = req.get('origin');
  // Classic form posts may omit Origin. A referrer policy of `no-referrer`
  // and sandboxed browsing contexts both make the browser send the opaque
  // value "null" instead. Neither case tells us anything about intent, so
  // both fall through to the synchroniser-token check below - which a
  // cross-site attacker cannot satisfy, as the token is unreadable to them.
  if (!origin || origin === 'null') return true;
  try {
    const submitted = new URL(origin).origin;
    // Accept the configured app URL and the host actually being served, so
    // the check holds on both http://localhost:3000 and http://127.0.0.1:3000.
    const allowed = new Set([new URL(config.appUrl).origin]);
    const host = req.get('host');
    if (host) allowed.add(`${req.protocol}://${host}`);
    return allowed.has(submitted);
  } catch {
    return false;
  }
}

export function csrfProtection(req, res, next) {
  res.locals.csrfToken = ensureToken(req);
  if (!UNSAFE.has(req.method)) return next();

  const provided = req.body?._csrf || req.get('x-csrf-token');
  if (!originAllowed(req) || !tokensMatch(req.session.csrfToken, provided)) {
    logSecurityEvent('csrf.rejected', req, {
      reason: originAllowed(req) ? 'token_mismatch' : 'origin_mismatch',
    });
    return res.status(403).render('error', {
      title: 'Request rejected',
      message: 'Security token missing or invalid. Reload the page and try again.',
    });
  }
  return next();
}
