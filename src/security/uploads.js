/**
 * Document upload hardening.
 *  - size cap enforced by multer before the file is buffered to disk
 *  - MIME + extension allowlist, cross-checked against magic bytes
 *  - random server-generated filename (no user-controlled path segment)
 *  - stored under storage/ which is OUTSIDE the static-served directory,
 *    and only ever returned as an attachment with nosniff
 */
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import multer from 'multer';
import { config } from '../config.js';

export const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: config.uploads.maxBytes, files: 1 },
  fileFilter(_req, file, cb) {
    cb(null, config.uploads.allowedMime.has(file.mimetype));
  },
});

const MAGIC = [
  { ext: '.pdf', bytes: [0x25, 0x50, 0x44, 0x46] },                    // %PDF
  { ext: '.png', bytes: [0x89, 0x50, 0x4e, 0x47] },                    // .PNG
  { ext: '.jpg', bytes: [0xff, 0xd8, 0xff] },                          // JPEG SOI
];

export function sniffExtension(buffer) {
  for (const sig of MAGIC) {
    if (sig.bytes.every((b, i) => buffer[i] === b)) return sig.ext;
  }
  return null;
}

/** @returns {{ok:true, stored:object}|{ok:false, error:string}} */
export async function storeUpload(file, ownerId) {
  if (!file) return { ok: false, error: 'No file received.' };
  const declaredExt = config.uploads.allowedMime.get(file.mimetype);
  if (!declaredExt) return { ok: false, error: 'File type is not permitted.' };

  const actualExt = sniffExtension(file.buffer);
  if (!actualExt || actualExt !== declaredExt) {
    return { ok: false, error: 'File contents do not match the declared type.' };
  }

  await fs.mkdir(config.uploads.dir, { recursive: true });
  const storedName = `${crypto.randomUUID()}${actualExt}`;
  const target = path.join(config.uploads.dir, storedName);
  // Guard against traversal even though the name is generated, not supplied.
  if (path.dirname(path.resolve(target)) !== path.resolve(config.uploads.dir)) {
    return { ok: false, error: 'Invalid storage path.' };
  }
  await fs.writeFile(target, file.buffer, { mode: 0o600 });

  return {
    ok: true,
    stored: {
      storedName,
      originalName: path.basename(file.originalname).slice(0, 120),
      mimeType: file.mimetype,
      sizeBytes: file.size,
      ownerId,
    },
  };
}
