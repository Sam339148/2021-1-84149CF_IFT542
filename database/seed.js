/**
 * Seeds fictitious lab data. Passwords come from .env and are hashed here -
 * no hash and no plaintext credential is ever committed to the repository.
 *   node database/seed.js           seed the app database
 *   node database/seed.js --test    seed the test database
 */
const args = new Set(process.argv.slice(2));
if (args.has('--test')) process.env.NODE_ENV = 'test';

const { config } = await import('../src/config.js');
const { query, queryOne, closePool } = await import('../src/db.js');
const { hashPassword } = await import('../src/security/password.js');

// TRUNCATE ... RESTART IDENTITY CASCADE clears the dependent tables in one step
// and resets the identity sequences so seeded ids are stable across reseeds.
await query('TRUNCATE login_attempts, documents, enrolments, courses, users RESTART IDENTITY CASCADE');

const students = [
  { email: config.seed.studentEmail, name: 'Amina Test Student', matric: '2020-1-000001IT', pw: config.seed.studentPassword },
  { email: 'second.student@lab.local', name: 'Bola Sample Student', matric: '2020-1-000002IT', pw: 'Lab-Second-Pass1!' },
];

for (const s of students) {
  await query(
    `INSERT INTO users (email, password_hash, role, full_name, matric_no, bio)
     VALUES ($1, $2, 'student', $3, $4, $5)`,
    [s.email, await hashPassword(s.pw), s.name, s.matric, 'Fictitious lab profile.'],
  );
}

await query(
  `INSERT INTO users (email, password_hash, role, full_name, matric_no, mfa_enabled, totp_secret)
   VALUES ($1, $2, 'admin', $3, $4, TRUE, $5)`,
  [
    config.seed.adminEmail,
    await hashPassword(config.seed.adminPassword),
    'Lab Administrator',
    'ADMIN-000001',
    config.seed.adminTotpSecret,
  ],
);

const courses = [
  ['IFT 542', 'Information Systems Security', 3, 60],
  ['IFT 511', 'Advanced Database Systems', 3, 45],
  ['IFT 523', 'Software Engineering Practice', 2, 50],
  ['CPT 502', 'Distributed Computing', 3, 40],
  ['MCE 522', 'Process Control and Automation', 3, 35],
];
for (const [code, title, units, capacity] of courses) {
  await query(
    'INSERT INTO courses (code, title, credit_units, capacity, is_open) VALUES ($1, $2, $3, $4, TRUE)',
    [code, title, units, capacity],
  );
}

const student = await queryOne('SELECT id FROM users WHERE email = $1', [config.seed.studentEmail]);
const course = await queryOne('SELECT id FROM courses WHERE code = $1', ['IFT 542']);
await query(
  "INSERT INTO enrolments (student_id, course_id, status) VALUES ($1, $2, 'registered')",
  [student.id, course.id],
);

await closePool();
console.log(`Seeded "${config.db.database}" with fictitious accounts, 5 courses and 1 enrolment.`);
