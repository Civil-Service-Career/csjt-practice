// netlify/functions/csjt-session.js
//
// Shared access control for the CSJT tool.
//
// Access links: the main website emails each buyer a link like
//   https://<csjt-site>/?access=<token>
// where <token> = base64url(JSON {e: email, p: productId, iat}) + "." + HMAC.
// It's signed with CSJT_ACCESS_SECRET, which is set to the same value on
// both Netlify sites. Access links don't expire ("instant access, for life").
// To revoke someone, add their email to CSJT_REVOKED (comma-separated).
//
// Sessions: once a link (or, during the grace period, the old password) is
// accepted, csjt-auth sets an HttpOnly cookie holding a signed session that
// lasts 30 days. csjt-data and csjt-coach refuse requests without it.

const crypto = require('crypto');

const SESSION_DAYS = 30;
const COOKIE = 'csjt_session';

function secret() {
  const s = process.env.CSJT_ACCESS_SECRET;
  if (!s || s.length < 32) throw new Error('CSJT_ACCESS_SECRET missing or shorter than 32 characters');
  return s;
}

function sign(kind, payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const mac = crypto.createHmac('sha256', secret()).update(kind + '.' + body).digest('base64url');
  return `${body}.${mac}`;
}

function verify(kind, token) {
  const [body, mac] = String(token || '').split('.');
  if (!body || !mac) return null;
  const expected = crypto.createHmac('sha256', secret()).update(kind + '.' + body).digest('base64url');
  const a = Buffer.from(mac), b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { return JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
}

function revoked(email) {
  const list = String(process.env.CSJT_REVOKED || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  return list.includes(String(email || '').toLowerCase());
}

function verifyAccess(token) {
  const p = verify('csjt-access', token);
  if (!p || !p.e || revoked(p.e)) return null;
  return p;
}

function makeSession(email) {
  return sign('csjt-session', { e: email, exp: Date.now() + SESSION_DAYS * 864e5 });
}

function sessionCookie(token) {
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}

function readSession(event) {
  const raw = (event.headers && (event.headers.cookie || event.headers.Cookie)) || '';
  const m = raw.split(/;\s*/).find((c) => c.startsWith(COOKIE + '='));
  if (!m) return null;
  const p = verify('csjt-session', m.slice(COOKIE.length + 1));
  if (!p || !p.e || !p.exp || Date.now() > p.exp || revoked(p.e)) return null;
  return p;
}

// Old shared password, accepted server-side only until CSJT_LEGACY_UNTIL
// (YYYY-MM-DD) so existing buyers have time to get their personal link.
function legacyOpen() {
  const pw = process.env.CSJT_LEGACY_PASSWORD;
  const until = process.env.CSJT_LEGACY_UNTIL;
  if (!pw || !/^\d{4}-\d{2}-\d{2}$/.test(until || '')) return false;
  return Date.now() <= Date.parse(until + 'T23:59:59Z');
}

function legacyOk(given) {
  if (!legacyOpen()) return false;
  const a = crypto.createHash('sha256').update(String(given || '').trim()).digest();
  const b = crypto.createHash('sha256').update(String(process.env.CSJT_LEGACY_PASSWORD).trim()).digest();
  return crypto.timingSafeEqual(a, b);
}

module.exports = { verifyAccess, makeSession, sessionCookie, readSession, legacyOpen, legacyOk, sign };
