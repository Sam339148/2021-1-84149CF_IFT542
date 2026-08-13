/** Administrative routes - role gated, MFA gated, CSRF protected. */
import express from 'express';
import { requireRole } from '../middleware/auth.js';
import * as courses from '../repositories/courseRepository.js';
import * as enrolments from '../repositories/enrolmentRepository.js';
import { validateCourseCode, validateId, validateFullName } from '../security/validator.js';
import { logSecurityEvent } from '../security/logger.js';

const router = express.Router();
const adminOnly = requireRole('admin');

router.get('/admin/courses', adminOnly, async (req, res, next) => {
  try {
    res.render('admin_courses', {
      title: 'Manage courses', courses: await courses.listCourses(), error: null, notice: null,
    });
  } catch (err) { next(err); }
});

router.post('/admin/courses', adminOnly, async (req, res, next) => {
  try {
    const code = validateCourseCode(req.body.code);
    const title = validateFullName(req.body.title);
    const units = validateId(req.body.creditUnits);
    const capacity = validateId(req.body.capacity);
    const bad = [code, title, units, capacity].find((r) => !r.ok);
    if (bad) {
      logSecurityEvent('validation.rejected', req, { form: 'admin_course_create', reason: bad.error });
      return res.status(400).render('admin_courses', {
        title: 'Manage courses', courses: await courses.listCourses(), error: bad.error, notice: null,
      });
    }
    await courses.createCourse({
      code: code.value, title: title.value, creditUnits: units.value, capacity: capacity.value,
    });
    logSecurityEvent('admin.course_created', req, { outcome: 'allowed', code: code.value });
    return res.render('admin_courses', {
      title: 'Manage courses', courses: await courses.listCourses(), error: null, notice: 'Course created.',
    });
  } catch (err) { return next(err); }
});

router.post('/admin/courses/toggle', adminOnly, async (req, res, next) => {
  try {
    const id = validateId(req.body.courseId);
    if (!id.ok) return res.status(400).redirect('/admin/courses');
    const course = await courses.findCourseById(id.value);
    if (!course) return res.status(404).redirect('/admin/courses');
    await courses.setCourseOpen(course.id, !course.is_open);
    logSecurityEvent('admin.course_toggled', req, {
      outcome: 'allowed', course_id: course.id, is_open: !course.is_open,
    });
    return res.redirect('/admin/courses');
  } catch (err) { return next(err); }
});

router.get('/admin/enrolments', adminOnly, async (req, res, next) => {
  try {
    res.render('admin_enrolments', { title: 'Enrolments', rows: await enrolments.listAll() });
  } catch (err) { next(err); }
});

export default router;
