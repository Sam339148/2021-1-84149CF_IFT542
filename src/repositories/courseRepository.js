import { query, queryOne } from '../db.js';

export function listCourses() {
  return query(
    'SELECT id, code, title, credit_units, capacity, is_open FROM courses ORDER BY code ASC',
  );
}

export function findCourseById(id) {
  return queryOne(
    'SELECT id, code, title, credit_units, capacity, is_open FROM courses WHERE id = $1 LIMIT 1',
    [id],
  );
}

export function createCourse({ code, title, creditUnits, capacity }) {
  return query(
    'INSERT INTO courses (code, title, credit_units, capacity, is_open) VALUES ($1, $2, $3, $4, TRUE)',
    [code, title, creditUnits, capacity],
  );
}

export function setCourseOpen(id, isOpen) {
  return query('UPDATE courses SET is_open = $1 WHERE id = $2', [Boolean(isOpen), id]);
}

/**
 * Search accepts free text. The wildcards are added to the *bound value*,
 * never to the SQL string, so the parameter can never become syntax.
 */
export function searchCourses(term) {
  return query(
    `SELECT id, code, title, credit_units, capacity, is_open
       FROM courses
      WHERE code ILIKE $1 OR title ILIKE $2
      ORDER BY code ASC
      LIMIT 50`,
    [`%${term}%`, `%${term}%`],
  );
}
