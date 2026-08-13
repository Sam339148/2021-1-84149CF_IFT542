/**
 * Student-facing routes: dashboard, profile, course registration,
 * document upload and the URL-preview feature.
 * Every POST is behind the CSRF middleware mounted in src/app.js.
 */
import express from 'express';
import path from 'node:path';
import { requireAuth } from '../middleware/auth.js';
import { findById, updateProfile } from '../repositories/userRepository.js';
import * as courses from '../repositories/courseRepository.js';
import * as enrolments from '../repositories/enrolmentRepository.js';
import * as documents from '../repositories/documentRepository.js';
import { validateFullName, validatePhone, validateBio, validateId } from '../security/validator.js';
import { upload, storeUpload } from '../security/uploads.js';
import { fetchPreview, UrlRejected } from '../security/urlGuard.js';
import { logSecurityEvent } from '../security/logger.js';
import { config } from '../config.js';

const router = express.Router();

router.get('/dashboard', requireAuth, async (req, res, next) => {
  try {
    const [profile, myEnrolments, myDocs] = await Promise.all([
      findById(req.session.user.id),
      enrolments.listForStudent(req.session.user.id),
      documents.listForOwner(req.session.user.id),
    ]);
    res.render('dashboard', { title: 'Dashboard', profile, enrolments: myEnrolments, documents: myDocs });
  } catch (err) { next(err); }
});

/* ---------------------------------------------------------------- profile */

router.get('/profile', requireAuth, async (req, res, next) => {
  try {
    const profile = await findById(req.session.user.id);
    res.render('profile', { title: 'My profile', profile, error: null, notice: null });
  } catch (err) { next(err); }
});

router.post('/profile', requireAuth, async (req, res, next) => {
  try {
    const name = validateFullName(req.body.fullName);
    const phone = validatePhone(req.body.phone);
    const bio = validateBio(req.body.bio);
    const firstError = [name, phone, bio].find((r) => !r.ok);

    if (firstError) {
      logSecurityEvent('validation.rejected', req, {
        form: 'profile_update', reason: firstError.error, outcome: 'rejected',
      });
      const profile = await findById(req.session.user.id);
      return res.status(400).render('profile', {
        title: 'My profile', profile, error: firstError.error, notice: null,
      });
    }

    await updateProfile(req.session.user.id, {
      fullName: name.value, phone: phone.value, bio: bio.value,
    });
    logSecurityEvent('profile.updated', req, { outcome: 'allowed' });
    const profile = await findById(req.session.user.id);
    return res.render('profile', {
      title: 'My profile', profile, error: null, notice: 'Profile updated.',
    });
  } catch (err) { return next(err); }
});

/* ---------------------------------------------------------------- courses */

router.get('/courses', requireAuth, async (req, res, next) => {
  try {
    const term = typeof req.query.q === 'string' ? req.query.q.slice(0, 60) : '';
    const list = term ? await courses.searchCourses(term) : await courses.listCourses();
    const mine = await enrolments.listForStudent(req.session.user.id);
    res.render('courses', {
      title: 'Course registration',
      courses: list,
      term,
      enrolledIds: new Set(mine.filter((e) => e.status === 'registered').map((e) => e.course_id)),
      error: null,
      notice: null,
    });
  } catch (err) { next(err); }
});

router.post('/courses/register', requireAuth, async (req, res, next) => {
  try {
    const idCheck = validateId(req.body.courseId);
    if (!idCheck.ok) {
      logSecurityEvent('validation.rejected', req, { form: 'course_register', reason: idCheck.error });
      return res.status(400).redirect('/courses');
    }
    const course = await courses.findCourseById(idCheck.value);
    if (!course || !course.is_open) {
      logSecurityEvent('enrolment.denied', req, { reason: 'course_closed_or_missing', course_id: idCheck.value });
      return res.status(409).redirect('/courses');
    }
    const existing = await enrolments.findEnrolment(req.session.user.id, course.id);
    if (existing && existing.status === 'registered') return res.redirect('/courses');

    const { total } = await enrolments.countActiveForCourse(course.id);
    if (Number(total) >= course.capacity) {
      logSecurityEvent('enrolment.denied', req, { reason: 'capacity_reached', course_id: course.id });
      return res.status(409).redirect('/courses');
    }

    await enrolments.enrol(req.session.user.id, course.id);

    logSecurityEvent('enrolment.created', req, { outcome: 'allowed', course_id: course.id });
    return res.redirect('/courses');
  } catch (err) { return next(err); }
});

router.post('/courses/withdraw', requireAuth, async (req, res, next) => {
  try {
    const idCheck = validateId(req.body.courseId);
    if (!idCheck.ok) return res.status(400).redirect('/courses');
    await enrolments.withdraw(req.session.user.id, idCheck.value);
    logSecurityEvent('enrolment.withdrawn', req, { outcome: 'allowed', course_id: idCheck.value });
    return res.redirect('/courses');
  } catch (err) { return next(err); }
});

/* --------------------------------------------------------------- uploads */

router.get('/documents', requireAuth, async (req, res, next) => {
  try {
    const docs = await documents.listForOwner(req.session.user.id);
    res.render('documents', { title: 'Documents', documents: docs, error: null, notice: null });
  } catch (err) { next(err); }
});

router.post('/documents', requireAuth, upload.single('document'), async (req, res, next) => {
  try {
    const result = await storeUpload(req.file, req.session.user.id);
    const docs = await documents.listForOwner(req.session.user.id);
    if (!result.ok) {
      logSecurityEvent('upload.rejected', req, { reason: result.error, mime: req.file?.mimetype });
      return res.status(400).render('documents', {
        title: 'Documents', documents: docs, error: result.error, notice: null,
      });
    }
    await documents.saveDocument(result.stored);
    logSecurityEvent('upload.accepted', req, {
      outcome: 'allowed', mime: result.stored.mimeType, bytes: result.stored.sizeBytes,
    });
    return res.render('documents', {
      title: 'Documents',
      documents: await documents.listForOwner(req.session.user.id),
      error: null,
      notice: 'Document uploaded.',
    });
  } catch (err) { return next(err); }
});

// Files are served through the app, never from a static directory, so that
// ownership is checked and the browser is told not to render them inline.
router.get('/documents/:id/download', requireAuth, async (req, res, next) => {
  try {
    const idCheck = validateId(req.params.id);
    if (!idCheck.ok) return res.status(400).end();
    const doc = await documents.findOwnedDocument(idCheck.value, req.session.user.id);
    if (!doc) {
      logSecurityEvent('authz.denied', req, { reason: 'document_not_owned', document_id: idCheck.value });
      return res.status(404).render('error', { title: 'Not found', message: 'Document not found.' });
    }
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', `attachment; filename="${doc.original_name.replace(/["\r\n]/g, '')}"`);
    return res.sendFile(path.join(config.uploads.dir, doc.stored_name));
  } catch (err) { return next(err); }
});

/* --------------------------------------------------- URL preview (SSRF) */

router.get('/preview', requireAuth, (req, res) => {
  res.render('preview', {
    title: 'Course material preview',
    allowed: config.preview.allowedHosts,
    result: null,
    error: null,
  });
});

router.post('/preview', requireAuth, async (req, res) => {
  const render = (opts) =>
    res.render('preview', {
      title: 'Course material preview',
      allowed: config.preview.allowedHosts,
      result: null,
      error: null,
      ...opts,
    });
  try {
    const result = await fetchPreview(req.body.url);
    logSecurityEvent('preview.fetched', req, { outcome: 'allowed', host: result.host, status: result.status });
    return render({ result });
  } catch (err) {
    if (err instanceof UrlRejected) {
      logSecurityEvent('ssrf.blocked', req, { reason: err.reason });
      return res.status(400).render('preview', {
        title: 'Course material preview',
        allowed: config.preview.allowedHosts,
        result: null,
        error: `URL rejected: ${err.reason.replace(/_/g, ' ')}.`,
      });
    }
    logSecurityEvent('preview.error', req, { reason: 'fetch_failed', outcome: 'error' });
    return res.status(502).render('preview', {
      title: 'Course material preview',
      allowed: config.preview.allowedHosts,
      result: null,
      error: 'The preview could not be retrieved.',
    });
  }
});

export default router;
