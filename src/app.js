/**
 * Application assembly and platform-level hardening (Task 3, activity 23).
 */
import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import crypto from 'node:crypto';
import path from 'node:path';
import { config, ROOT } from './config.js';
import { csrfProtection } from './security/csrf.js';
import { sessionTimeouts } from './security/session.js';
import { encodeHtml, safeHref } from './security/encode.js';
import { notFound, errorHandler } from './middleware/errors.js';
import authRoutes from './routes/auth.js';
import studentRoutes from './routes/student.js';
import adminRoutes from './routes/admin.js';

export function createApp() {
  const app = express();

  // Do not advertise the framework.
  app.disable('x-powered-by');
  // Trust only the loopback proxy, so req.ip cannot be spoofed by a header.
  app.set('trust proxy', 'loopback');

  app.set('view engine', 'ejs');
  app.set('views', path.join(ROOT, 'src/views'));

  // A fresh nonce per response lets the CSP forbid all other inline script.
  app.use((req, res, next) => {
    res.locals.cspNonce = crypto.randomBytes(16).toString('base64');
    next();
  });

  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", (req, res) => `'nonce-${res.locals.cspNonce}'`],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          fontSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: config.isProduction ? [] : null,
        },
      },
      crossOriginOpenerPolicy: { policy: 'same-origin' },
      crossOriginResourcePolicy: { policy: 'same-origin' },
      referrerPolicy: { policy: 'no-referrer' },
      hsts: config.isProduction ? { maxAge: 31_536_000, includeSubDomains: true } : false,
      frameguard: { action: 'deny' },
      noSniff: true,
      xssFilter: false, // legacy header, superseded by CSP
    }),
  );
  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=()');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Body parsing with an explicit size cap; JSON is not accepted on form routes.
  app.use(express.urlencoded({ extended: false, limit: '32kb' }));

  app.use(
    session({
      name: 'ift542.sid',
      secret: config.session.secret,
      resave: false,
      saveUninitialized: false,
      rolling: false,
      cookie: {
        httpOnly: true,               // not readable from JavaScript
        sameSite: 'lax',              // blocks cross-site POST from carrying the cookie
        secure: config.isProduction,  // HTTPS-only once deployed
        maxAge: config.session.absoluteTimeoutMs,
        path: '/',
      },
    }),
  );

  app.use(sessionTimeouts);

  // Template helpers available to every view.
  app.use((req, res, next) => {
    res.locals.currentUser = req.session?.user ?? null;
    res.locals.e = encodeHtml;
    res.locals.safeHref = safeHref;
    next();
  });

  app.use(csrfProtection);

  app.use('/assets', express.static(path.join(ROOT, 'public'), {
    dotfiles: 'deny', index: false, maxAge: '1h',
  }));

  app.get('/', (req, res) => res.redirect(req.session?.user ? '/dashboard' : '/login'));
  app.get('/healthz', (req, res) => res.json({ status: 'ok' }));
  app.use(authRoutes);
  app.use(studentRoutes);
  app.use(adminRoutes);

  app.use(notFound);
  app.use(errorHandler);

  return app;
}
