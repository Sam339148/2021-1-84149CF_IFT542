/**
 * Input validation (Task 2, activity 12 / Task 3, activity 24).
 * Every validator returns { ok, value?, error? } so callers can log a
 * *rejected-validation* event without ever logging the offending value.
 */

const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$/;
const MATRIC_RE = /^[A-Za-z0-9-]{6,24}$/;
const COURSE_CODE_RE = /^[A-Z]{2,4}\s?\d{3}$/;
const PHONE_RE = /^\+?[0-9]{7,15}$/;

export const fail = (error) => ({ ok: false, error });
export const pass = (value) => ({ ok: true, value });

export function validateEmail(input) {
  if (typeof input !== 'string') return fail('Email must be text.');
  const value = input.trim().toLowerCase();
  if (value.length === 0) return fail('Email is required.');
  if (value.length > 254) return fail('Email is too long.');
  if (!EMAIL_RE.test(value)) return fail('Enter a valid email address.');
  return pass(value);
}

export function validatePassword(input, { min = 12, max = 128 } = {}) {
  if (typeof input !== 'string') return fail('Password must be text.');
  if (input.length < min) return fail(`Password must be at least ${min} characters.`);
  if (input.length > max) return fail(`Password must be at most ${max} characters.`);
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(input)).length;
  if (classes < 3) return fail('Use upper case, lower case, digits and a symbol.');
  return pass(input);
}

export function validateMatric(input) {
  if (typeof input !== 'string') return fail('Matriculation number must be text.');
  const value = input.trim().toUpperCase();
  if (!MATRIC_RE.test(value)) return fail('Matriculation number format is invalid.');
  return pass(value);
}

export function validateFullName(input) {
  if (typeof input !== 'string') return fail('Full name must be text.');
  const value = input.trim().replace(/\s+/g, ' ');
  if (value.length < 2 || value.length > 100) return fail('Full name must be 2-100 characters.');
  return pass(value);
}

export function validatePhone(input) {
  if (typeof input !== 'string') return fail('Phone must be text.');
  const value = input.trim().replace(/[\s-]/g, '');
  if (value === '') return pass(null);
  if (!PHONE_RE.test(value)) return fail('Enter a valid phone number.');
  return pass(value);
}

export function validateBio(input) {
  if (input === undefined || input === null) return pass('');
  if (typeof input !== 'string') return fail('Bio must be text.');
  const value = input.trim();
  if (value.length > 500) return fail('Bio must be 500 characters or fewer.');
  return pass(value);
}

export function validateCourseCode(input) {
  if (typeof input !== 'string') return fail('Course code must be text.');
  const value = input.trim().toUpperCase();
  if (!COURSE_CODE_RE.test(value)) return fail('Course code format is invalid (e.g. IFT 542).');
  return pass(value);
}

export function validateId(input) {
  const n = Number(input);
  if (!Number.isInteger(n) || n <= 0 || n > 2_147_483_647) return fail('Invalid identifier.');
  return pass(n);
}

export function validateTotpCode(input) {
  if (typeof input !== 'string') return fail('Code must be text.');
  const value = input.trim().replace(/\s/g, '');
  if (!/^[0-9]{6}$/.test(value)) return fail('Enter the 6-digit code.');
  return pass(value);
}
