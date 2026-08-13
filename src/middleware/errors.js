import { logSecurityEvent } from '../security/logger.js';
import { config } from '../config.js';

export function notFound(req, res) {
  res.status(404).render('error', { title: 'Not found', message: 'That page does not exist.' });
}

/**
 * Generic error page. Stack traces and driver messages are never sent to the
 * client (Task 3, activity 23) - they go to the server log only.
 */
export function errorHandler(err, req, res, _next) {
  const ref = Math.random().toString(36).slice(2, 10);
  logSecurityEvent('app.error', req, {
    reason: err?.code || err?.name || 'unhandled',
    reference: ref,
    outcome: 'error',
  });
  if (!config.isTest) console.error(`[error ${ref}]`, err);
  res.status(err?.status || 500).render('error', {
    title: 'Something went wrong',
    message: `The request could not be completed. Reference: ${ref}`,
  });
}
