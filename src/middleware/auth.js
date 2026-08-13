/**
 * Authentication and authorisation gates.
 * Every denial produces a `authz.denied` log record (Task 3, activity 24).
 */
import { logSecurityEvent } from '../security/logger.js';

export function requireAuth(req, res, next) {
  if (req.session?.user && req.session.mfaSatisfied !== false) return next();
  logSecurityEvent('authz.denied', req, { reason: 'not_authenticated', target: req.path });
  return res.redirect('/login?next=' + encodeURIComponent(req.originalUrl));
}

export function requireRole(...roles) {
  return (req, res, next) => {
    const role = req.session?.user?.role;
    if (!req.session?.user) {
      logSecurityEvent('authz.denied', req, { reason: 'not_authenticated', target: req.path });
      return res.redirect('/login');
    }
    if (!roles.includes(role)) {
      logSecurityEvent('authz.denied', req, {
        reason: 'insufficient_role', required: roles.join('|'), target: req.path,
      });
      return res.status(403).render('error', {
        title: 'Access denied',
        message: 'Your account is not permitted to view this page.',
      });
    }
    return next();
  };
}

/** Blocks a half-authenticated session (password accepted, TOTP still pending). */
export function requireMfaComplete(req, res, next) {
  if (req.session?.pendingMfaUserId) return res.redirect('/login/mfa');
  return next();
}
