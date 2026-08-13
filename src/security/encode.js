/**
 * Contextual output encoding (Task 3, activity 20).
 *
 * Templates use EJS `<%= %>`, which HTML-escapes by default; `<%- %>` (raw)
 * is never used on user data. These helpers cover the contexts EJS cannot
 * infer on its own, so each sink gets the encoder that matches it.
 */

const HTML_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/** HTML element / attribute-value context. */
export function encodeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => HTML_MAP[c]);
}

/** JavaScript string-literal context (used only inside JSON blocks, never inline handlers). */
export function encodeJs(value) {
  return JSON.stringify(String(value ?? '')).slice(1, -1).replace(/</g, '\\u003C').replace(/>/g, '\\u003E');
}

/** URL query-parameter context. */
export function encodeUrlParam(value) {
  return encodeURIComponent(String(value ?? ''));
}

/**
 * Only http/https links are rendered as anchors; anything else (javascript:,
 * data:, vbscript:) is downgraded to inert text.
 */
export function safeHref(value) {
  const raw = String(value ?? '').trim();
  try {
    const u = new URL(raw);
    return ['http:', 'https:'].includes(u.protocol) ? u.toString() : '#';
  } catch {
    return '#';
  }
}
