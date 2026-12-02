// netlify/functions/csjt-auth.js
//
// GET  → is this browser signed in? Also says whether the old password still works.
// POST {access} → personal link from the purchase email; sets the session cookie.
// POST {password} → old shared password, only during the grace period.

const { verifyAccess, makeSession, sessionCookie, readSession, legacyOpen, legacyOk, logSignIn } = require('./csjt-session');

const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };

// Best-effort brake on password guessing per warm instance.
const tries = new Map();
function tooMany(ip) {
  const now = Date.now();
  const t = (tries.get(ip) || []).filter((x) => now - x < 15 * 60 * 1000);
  t.push(now);
  tries.set(ip, t);
  return t.length > 10;
}

exports.handler = async (event) => {
  try {
    if (event.httpMethod === 'GET') {
      const s = readSession(event);
      return { statusCode: 200, headers, body: JSON.stringify({ signedIn: !!s, email: s && s.e !== 'legacy' ? s.e : null, legacy: legacyOpen() }) };
    }
    if (event.httpMethod !== 'POST') return { statusCode: 405, headers, body: JSON.stringify({ error: 'Method not allowed' }) };

    let b;
    try { b = JSON.parse(event.body || '{}'); } catch { b = {}; }

    if (b.access) {
      const p = verifyAccess(b.access);
      if (!p) return { statusCode: 401, headers, body: JSON.stringify({ error: 'This access link isn\'t valid. Get a fresh one from My Downloads on the main website.' }) };
      await logSignIn(event, p.e, 'link');
      return { statusCode: 200, headers: { ...headers, 'Set-Cookie': sessionCookie(makeSession(p.e)) }, body: JSON.stringify({ signedIn: true, email: p.e }) };
    }

    if (b.password !== undefined) {
      const ip = (event.headers['x-nf-client-connection-ip'] || event.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
      if (tooMany(ip)) return { statusCode: 429, headers, body: JSON.stringify({ error: 'Too many attempts. Wait 15 minutes, or use the link in your purchase email.' }) };
      if (!legacyOk(b.password)) return { statusCode: 401, headers, body: JSON.stringify({ error: legacyOpen() ? 'Incorrect password. Please check your purchase confirmation.' : 'Passwords are no longer used. Open the personal link in your purchase email, or get a fresh one from My Downloads.' }) };
      await logSignIn(event, '', 'old password');
      return { statusCode: 200, headers: { ...headers, 'Set-Cookie': sessionCookie(makeSession('legacy')) }, body: JSON.stringify({ signedIn: true, email: null }) };
    }

    return { statusCode: 400, headers, body: JSON.stringify({ error: 'Invalid request' }) };
  } catch (err) {
    console.error('csjt-auth failed:', err.message);
    return { statusCode: 500, headers, body: JSON.stringify({ error: 'Sign-in is unavailable right now. Please try again shortly.' }) };
  }
};
