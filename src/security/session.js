/**
 * Session identity controls (Task 2, activity 14).
 *  - the session ID is regenerated on every privilege change
 *  - the pre-authentication session is destroyed, not merged
 *  - idle and absolute timeouts are enforced server-side on each request
 */
import { config } from '../config.js';
import { logSecurityEvent } from './logger.js';

/** Regenerate the session ID and copy forward only the fields we trust. */
export function regenerate(req, carry = {}) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      Object.assign(req.session, carry);
      req.session.createdAt = Date.now();
      req.session.lastSeenAt = Date.now();
      req.session.save((saveErr) => (saveErr ? reject(saveErr) : resolve()));
    });
  });
}

export function destroy(req, res) {
  return new Promise((resolve) => {
    req.session.destroy(() => {
      res.clearCookie('ift542.sid');
      resolve();
    });
  });
}

/** Express middleware: expire idle and over-age sessions. */
export function sessionTimeouts(req, res, next) {
  if (!req.session?.user) return next();
  const now = Date.now();
  const idleFor = now - (req.session.lastSeenAt ?? now);
  const ageFor = now - (req.session.createdAt ?? now);

  if (idleFor > config.session.idleTimeoutMs || ageFor > config.session.absoluteTimeoutMs) {
    const reason = idleFor > config.session.idleTimeoutMs ? 'idle_timeout' : 'absolute_timeout';
    logSecurityEvent('session.expired', req, { reason, outcome: 'expired' });
    return destroy(req, res).then(() => res.redirect('/login?expired=1'));
  }
  req.session.lastSeenAt = now;
  return next();
}
