/**
 * Minimal test harness: boots the Express app on an ephemeral loopback port
 * and provides a cookie-aware client. Uses only node: built-ins plus the app.
 */
import './setup.js';
import { createApp } from '../src/app.js';

export async function startServer() {
  const app = createApp();
  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address();
  return {
    base: `http://127.0.0.1:${port}`,
    close: () => new Promise((r) => server.close(r)),
  };
}

/** Tiny cookie jar so a session can be carried across requests. */
export function createClient(base) {
  const jar = new Map();

  const cookieHeader = () =>
    [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');

  const absorb = (res) => {
    for (const raw of res.headers.getSetCookie?.() ?? []) {
      const [pair] = raw.split(';');
      const idx = pair.indexOf('=');
      jar.set(pair.slice(0, idx).trim(), pair.slice(idx + 1).trim());
    }
  };

  async function request(method, path, { form, headers = {} } = {}) {
    const init = { method, redirect: 'manual', headers: { ...headers } };
    if (jar.size) init.headers.cookie = cookieHeader();
    if (form) {
      init.headers['content-type'] = 'application/x-www-form-urlencoded';
      init.body = new URLSearchParams(form).toString();
    }
    const res = await fetch(base + path, init);
    absorb(res);
    const body = await res.text();
    return { status: res.status, headers: res.headers, body, location: res.headers.get('location') };
  }

  return {
    get: (p, o) => request('GET', p, o),
    post: (p, o) => request('POST', p, o),
    /** Reads the CSRF token out of a rendered form. */
    async csrf(path = '/login') {
      const res = await request('GET', path);
      const m = res.body.match(/name="_csrf"\s+value="([^"]+)"/);
      return m?.[1] ?? null;
    },
    jar,
  };
}

/** Full login helper for a non-MFA account. */
export async function loginAs(client, email, password) {
  const token = await client.csrf('/login');
  return client.post('/login', { form: { _csrf: token, email, password, next: '' } });
}
