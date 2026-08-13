/**
 * Authentication routes (Task 2).
 * Controls demonstrated here:
 *   - parameterised lookup by identifier, then hash verification in code
 *   - Argon2id password verification
 *   - generic error text for every failure mode (no user enumeration)
 *   - failed-attempt throttling + temporary lockout
 *   - TOTP second factor for privileged roles
 *   - session ID regeneration on login and on logout
 */
import express from 'express';
import { findByEmail, findById } from '../repositories/userRepository.js';
import { verifyPassword } from '../security/password.js';
import { validateEmail, validateTotpCode } from '../security/validator.js';
import { checkLock, recordFailure, recordSuccess, clearAttempts } from '../security/rateLimiter.js';
import { verifyTotp } from '../security/totp.js';
import { regenerate, destroy } from '../security/session.js';
import { logSecurityEvent } from '../security/logger.js';
import { config } from '../config.js';

const router = express.Router();

// One message for bad email, bad password, unknown user and disabled account.
const GENERIC_LOGIN_ERROR = 'Invalid email or password.';

router.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('login', {
    title: 'Sign in',
    error: req.query.expired ? 'Your session expired. Please sign in again.' : null,
    next: typeof req.query.next === 'string' ? req.query.next : '',
  });
});

router.post('/login', async (req, res, next) => {
  try {
    const emailCheck = validateEmail(req.body.email);
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const ip = req.ip;

    if (!emailCheck.ok) {
      logSecurityEvent('validation.rejected', req, { field: 'email', reason: emailCheck.error });
      return res.status(400).render('login', { title: 'Sign in', error: GENERIC_LOGIN_ERROR, next: '' });
    }
    const email = emailCheck.value;

    const lock = await checkLock(email, ip);
    if (lock.locked) {
      logSecurityEvent('auth.locked_out', req, {
        subject: email, reason: 'too_many_failures', retry_after_s: lock.retryAfterSeconds,
      });
      res.set('Retry-After', String(lock.retryAfterSeconds));
      return res.status(429).render('login', {
        title: 'Sign in',
        error: `Too many attempts. Try again in ${Math.ceil(lock.retryAfterSeconds / 60)} minute(s).`,
        next: '',
      });
    }

    // Step 1: fetch the account by identifier with a bound parameter.
    const user = await findByEmail(email);

    // Step 2: verify the password with the hashing library. A dummy verify keeps
    // the response time similar whether or not the account exists.
    const ok = user && user.is_active
      ? await verifyPassword(user.password_hash, password)
      : await verifyPassword('$scrypt$N=16384,r=8,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAA', password);

    if (!user || !user.is_active || !ok) {
      await recordFailure(email, ip);
      logSecurityEvent('auth.login_failed', req, {
        subject: email,
        reason: !user ? 'unknown_account' : !user.is_active ? 'account_disabled' : 'bad_password',
      });
      return res.status(401).render('login', { title: 'Sign in', error: GENERIC_LOGIN_ERROR, next: '' });
    }

    await recordSuccess(email, ip);
    await clearAttempts(email);

    const needsMfa = config.mfa.requiredRoles.includes(user.role) && user.mfa_enabled && user.totp_secret;
    if (needsMfa) {
      // Regenerate now, and hold only a pending id - not an authenticated session.
      await regenerate(req, { pendingMfaUserId: user.id, pendingSince: Date.now() });
      logSecurityEvent('auth.mfa_required', req, { subject: email, outcome: 'pending' });
      return res.redirect('/login/mfa');
    }

    await regenerate(req, {
      user: { id: user.id, email: user.email, role: user.role, fullName: user.full_name },
    });
    logSecurityEvent('auth.login_success', req, { subject: email, outcome: 'allowed' });
    const target = typeof req.body.next === 'string' && req.body.next.startsWith('/') ? req.body.next : '/dashboard';
    return res.redirect(target);
  } catch (err) {
    return next(err);
  }
});

router.get('/login/mfa', (req, res) => {
  if (!req.session.pendingMfaUserId) return res.redirect('/login');
  res.render('mfa', { title: 'Two-factor verification', error: null });
});

router.post('/login/mfa', async (req, res, next) => {
  try {
    const pendingId = req.session.pendingMfaUserId;
    if (!pendingId) return res.redirect('/login');

    // The second factor is only valid for a short window after the password step.
    if (Date.now() - (req.session.pendingSince ?? 0) > 5 * 60_000) {
      await destroy(req, res);
      return res.redirect('/login?expired=1');
    }

    const codeCheck = validateTotpCode(req.body.code);
    if (!codeCheck.ok) {
      logSecurityEvent('validation.rejected', req, { field: 'totp_code', reason: codeCheck.error });
      return res.status(400).render('mfa', { title: 'Two-factor verification', error: 'Enter the 6-digit code.' });
    }

    const user = await findByEmail((await findById(pendingId))?.email ?? '');
    if (!user || !verifyTotp(user.totp_secret, codeCheck.value)) {
      await recordFailure(user?.email ?? 'unknown', req.ip);
      logSecurityEvent('auth.mfa_failed', req, { subject: user?.email, reason: 'bad_totp' });
      return res.status(401).render('mfa', { title: 'Two-factor verification', error: 'That code is not valid.' });
    }

    await regenerate(req, {
      user: { id: user.id, email: user.email, role: user.role, fullName: user.full_name },
    });
    logSecurityEvent('auth.login_success', req, { subject: user.email, outcome: 'allowed', factor: 'password+totp' });
    return res.redirect('/admin/courses');
  } catch (err) {
    return next(err);
  }
});

router.post('/logout', async (req, res) => {
  const email = req.session?.user?.email;
  logSecurityEvent('auth.logout', req, { subject: email, outcome: 'allowed' });
  await destroy(req, res);
  res.redirect('/login');
});

export default router;
