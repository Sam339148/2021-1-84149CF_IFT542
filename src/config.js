import 'dotenv/config';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const int = (v, d) => (Number.isFinite(Number(v)) && v !== '' && v !== undefined ? Number(v) : d);
const list = (v, d = []) =>
  (v ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).concat(v ? [] : d);

// Tests set NODE_ENV=test and are pointed at a separate database.
const isTest = process.env.NODE_ENV === 'test';

export const config = {
  env: process.env.NODE_ENV || 'development',
  isProduction: process.env.NODE_ENV === 'production',
  isTest,
  port: int(process.env.PORT, 3000),
  appUrl: process.env.APP_URL || 'http://localhost:3000',

  db: {
    host: process.env.DB_HOST || '127.0.0.1',
    port: int(process.env.DB_PORT, 5432),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: isTest
      ? process.env.DB_NAME_TEST || 'ift542_registration_test'
      : process.env.DB_NAME || 'ift542_registration',
    connectionLimit: 10,
  },

  session: {
    secret: process.env.SESSION_SECRET || 'insecure-dev-secret-change-me',
    idleTimeoutMs: int(process.env.SESSION_IDLE_TIMEOUT_MIN, 20) * 60_000,
    absoluteTimeoutMs: int(process.env.SESSION_ABSOLUTE_TIMEOUT_MIN, 120) * 60_000,
  },

  password: {
    algo: (process.env.PASSWORD_ALGO || 'argon2id').toLowerCase(),
    argon2: {
      memoryCost: int(process.env.ARGON2_MEMORY_KIB, 19456),
      timeCost: int(process.env.ARGON2_TIME_COST, 2),
      parallelism: int(process.env.ARGON2_PARALLELISM, 1),
    },
  },

  login: {
    maxAttempts: int(process.env.LOGIN_MAX_ATTEMPTS, 5),
    windowMs: int(process.env.LOGIN_WINDOW_MINUTES, 15) * 60_000,
    lockoutMs: int(process.env.LOGIN_LOCKOUT_MINUTES, 15) * 60_000,
  },

  mfa: { requiredRoles: list(process.env.MFA_REQUIRED_ROLES, ['admin']) },

  preview: {
    allowedHosts: list(process.env.PREVIEW_ALLOWED_HOSTS, ['example.com']),
    timeoutMs: int(process.env.PREVIEW_TIMEOUT_MS, 4000),
    maxBytes: int(process.env.PREVIEW_MAX_BYTES, 262_144),
  },

  uploads: {
    maxBytes: int(process.env.UPLOAD_MAX_BYTES, 2_097_152),
    dir: path.resolve(ROOT, process.env.UPLOAD_DIR || 'storage/uploads'),
    allowedMime: new Map([
      ['application/pdf', '.pdf'],
      ['image/png', '.png'],
      ['image/jpeg', '.jpg'],
    ]),
  },

  logDir: path.resolve(ROOT, 'storage/logs'),

  seed: {
    studentEmail: process.env.SEED_STUDENT_EMAIL || 'student@lab.local',
    studentPassword: process.env.SEED_STUDENT_PASSWORD || 'Lab-Student-Pass1!',
    adminEmail: process.env.SEED_ADMIN_EMAIL || 'admin@lab.local',
    adminPassword: process.env.SEED_ADMIN_PASSWORD || 'Lab-Admin-Pass1!',
    adminTotpSecret: process.env.SEED_ADMIN_TOTP_SECRET || 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
  },
};

// Fail fast on an obviously unsafe production configuration (Task 3: misconfiguration).
if (config.isProduction) {
  const problems = [];
  if (config.session.secret.length < 32) problems.push('SESSION_SECRET is too short');
  if (!process.env.DB_PASSWORD) problems.push('DB_PASSWORD is empty');
  if (problems.length) {
    throw new Error(`Refusing to start in production: ${problems.join('; ')}`);
  }
}
