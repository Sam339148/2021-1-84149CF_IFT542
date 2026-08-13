/**
 * SSRF hardening for the URL-preview feature (Task 3, activity 22).
 *
 * Layered checks, all applied before a single byte leaves the process:
 *   1. Scheme allowlist        - http/https only (blocks file:, gopher:, ftp:)
 *   2. No credentials in URL, no non-default ports
 *   3. Host allowlist          - exact match against PREVIEW_ALLOWED_HOSTS
 *   4. DNS resolution          - every resolved A/AAAA record is range-checked
 *   5. Range deny-list         - loopback, private, link-local, CGNAT,
 *                                multicast, unique-local and the 169.254.169.254
 *                                cloud metadata address are refused
 *   6. Pinned connection       - the socket is opened to the exact IP that was
 *                                validated, which defeats DNS rebinding
 *   7. No redirect following, hard timeout, hard response-size cap
 *
 * Tested only against localhost per the authorised-lab restriction: the guard
 * is asserted with unit tests, it is never pointed at a third-party host.
 */
import dns from 'node:dns/promises';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { config } from '../config.js';

export class UrlRejected extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'UrlRejected';
    this.reason = reason;
  }
}

const ipv4ToInt = (ip) => ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
const inCidr = (ip, cidr) => {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
};

const BLOCKED_V4 = [
  '0.0.0.0/8',        // "this" network
  '10.0.0.0/8',       // private
  '100.64.0.0/10',    // CGNAT
  '127.0.0.0/8',      // loopback
  '169.254.0.0/16',   // link-local, includes 169.254.169.254 metadata
  '172.16.0.0/12',    // private
  '192.0.0.0/24',     // IETF protocol assignments
  '192.168.0.0/16',   // private
  '198.18.0.0/15',    // benchmarking
  '224.0.0.0/4',      // multicast
  '240.0.0.0/4',      // reserved
];

export function isBlockedAddress(ip) {
  if (typeof ip !== 'string') return true;
  if (net.isIPv4(ip)) return BLOCKED_V4.some((cidr) => inCidr(ip, cidr));
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;              // unspecified / loopback
    if (lower.startsWith('fe80')) return true;                        // link-local
    if (/^f[cd]/.test(lower)) return true;                            // unique local fc00::/7
    if (lower.startsWith('ff')) return true;                          // multicast
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);      // IPv4-mapped
    if (mapped) return isBlockedAddress(mapped[1]);
    return false;
  }
  return true;
}

/** Validate a user-supplied URL and resolve it to a safe, pinned IP. */
export async function assertSafeUrl(rawUrl, { resolver = dns } = {}) {
  let url;
  try {
    url = new URL(String(rawUrl).trim());
  } catch {
    throw new UrlRejected('malformed_url');
  }

  if (!['http:', 'https:'].includes(url.protocol)) throw new UrlRejected('scheme_not_allowed');
  if (url.username || url.password) throw new UrlRejected('credentials_in_url');
  if (url.port && !['80', '443'].includes(url.port)) throw new UrlRejected('port_not_allowed');

  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  if (net.isIP(host) && isBlockedAddress(host)) throw new UrlRejected('blocked_ip_literal');
  if (!config.preview.allowedHosts.includes(host)) throw new UrlRejected('host_not_on_allowlist');

  let addresses;
  if (net.isIP(host)) {
    addresses = [{ address: host, family: net.isIPv6(host) ? 6 : 4 }];
  } else {
    try {
      addresses = await resolver.lookup(host, { all: true });
    } catch {
      throw new UrlRejected('dns_resolution_failed');
    }
  }
  if (!addresses.length) throw new UrlRejected('dns_no_records');
  // Every record must be safe: one private answer poisons the whole host.
  for (const a of addresses) {
    if (isBlockedAddress(a.address)) throw new UrlRejected('resolves_to_blocked_range');
  }

  return { url, pinnedIp: addresses[0].address, family: addresses[0].family };
}

/** Fetch a preview with the connection pinned to the validated IP. */
export async function fetchPreview(rawUrl) {
  const { url, pinnedIp, family } = await assertSafeUrl(rawUrl);
  const client = url.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    const req = client.request(
      {
        host: pinnedIp,
        servername: url.hostname,          // keep TLS SNI/cert validation correct
        family,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: url.pathname + url.search,
        method: 'GET',
        headers: { Host: url.host, 'User-Agent': 'IFT542-Lab-Preview/1.0', Accept: 'text/html' },
        timeout: config.preview.timeoutMs,
      },
      (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
          res.destroy();
          return reject(new UrlRejected('redirect_not_followed'));
        }
        const type = String(res.headers['content-type'] || '');
        if (!type.includes('text/html') && !type.includes('text/plain')) {
          res.destroy();
          return reject(new UrlRejected('content_type_not_allowed'));
        }
        let size = 0;
        const chunks = [];
        res.on('data', (c) => {
          size += c.length;
          if (size > config.preview.maxBytes) {
            res.destroy();
            return reject(new UrlRejected('response_too_large'));
          }
          chunks.push(c);
        });
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          const title = (body.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i)?.[1] || '').trim();
          resolve({ status: res.statusCode, host: url.host, title, bytes: size });
        });
      },
    );
    req.on('timeout', () => { req.destroy(); reject(new UrlRejected('timeout')); });
    req.on('error', () => reject(new UrlRejected('request_failed')));
    req.end();
  });
}
