import { query, queryOne } from '../db.js';

export function saveDocument({ ownerId, storedName, originalName, mimeType, sizeBytes }) {
  return query(
    `INSERT INTO documents (owner_id, stored_name, original_name, mime_type, size_bytes)
     VALUES ($1, $2, $3, $4, $5)`,
    [ownerId, storedName, originalName, mimeType, sizeBytes],
  );
}

export function listForOwner(ownerId) {
  return query(
    `SELECT id, stored_name, original_name, mime_type, size_bytes, created_at
       FROM documents WHERE owner_id = $1 ORDER BY created_at DESC`,
    [ownerId],
  );
}

/** Ownership is part of the WHERE clause: an IDOR attempt returns no row. */
export function findOwnedDocument(id, ownerId) {
  return queryOne(
    `SELECT id, stored_name, original_name, mime_type
       FROM documents WHERE id = $1 AND owner_id = $2 LIMIT 1`,
    [id, ownerId],
  );
}
