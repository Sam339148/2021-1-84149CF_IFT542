import { query, queryOne } from '../db.js';

export function listForStudent(studentId) {
  return query(
    `SELECT e.id, e.status, e.created_at, c.id AS course_id, c.code, c.title, c.credit_units
       FROM enrolments e
       JOIN courses c ON c.id = e.course_id
      WHERE e.student_id = $1
      ORDER BY c.code ASC`,
    [studentId],
  );
}

export function findEnrolment(studentId, courseId) {
  return queryOne(
    'SELECT id, status FROM enrolments WHERE student_id = $1 AND course_id = $2 LIMIT 1',
    [studentId, courseId],
  );
}

/**
 * A student who withdrew and registers again must not collide with the unique
 * (student_id, course_id) constraint, so the insert upserts the status.
 */
export function enrol(studentId, courseId) {
  return query(
    `INSERT INTO enrolments (student_id, course_id, status)
     VALUES ($1, $2, 'registered')
     ON CONFLICT ON CONSTRAINT uq_enrolment
     DO UPDATE SET status = 'registered'`,
    [studentId, courseId],
  );
}

export function withdraw(studentId, courseId) {
  return query(
    "UPDATE enrolments SET status = 'withdrawn' WHERE student_id = $1 AND course_id = $2",
    [studentId, courseId],
  );
}

export function countActiveForCourse(courseId) {
  return queryOne(
    "SELECT COUNT(*) AS total FROM enrolments WHERE course_id = $1 AND status = 'registered'",
    [courseId],
  );
}

export function listAll() {
  return query(
    `SELECT e.id, e.status, e.created_at, u.matric_no, u.full_name, c.code, c.title
       FROM enrolments e
       JOIN users u ON u.id = e.student_id
       JOIN courses c ON c.id = e.course_id
      ORDER BY e.created_at DESC
      LIMIT 200`,
  );
}
