// netlify/functions/csjt-coach.js
//
// AI coaching for one CSJT scenario. Replaces claude.js, which forwarded
// anything it was sent to Anthropic on your API key.
//
// The page now sends only { grade, i, ratings }. The scenario, correct
// ratings, explanations, prompt, model and length limit all live here, so the
// function can't be used for anything except coaching on your own scenarios.
//
// Needs ANTHROPIC_API_KEY (already set). Optional: CSJT_MODEL to switch model
// without a code change when Anthropic retires this one.

const { QS } = require('./csjt-scenarios');
const { readSession } = require('./csjt-session');

const MODEL = process.env.CSJT_MODEL || 'claude-sonnet-5-5';
const RATINGS = ['Effective', 'Fairly Effective', 'Ineffective', 'Counterproductive'];
const L = ['A', 'B', 'C', 'D'];
const headers = { 'Content-Type': 'application/json' };

// Best-effort limit per warm instance: a full run of all 36 scenarios plus
// retries fits comfortably; scripted abuse does not.
const hits = new Map();
function limited(ip) {
  const now = Date.now();
  const t = (hits.get(ip) || []).filter((x) => now - x < 60 * 60 * 1000);
  if (t.length >= 80) return true;
  t.push(now);
  hits.set(ip, t);
  return false;
}

function buildPrompt(q, ratings) {
  let correct = 0, desc = '', expText = '';
  q.opts.forEach((o, i) => {
    desc += `Option ${L[i]}: user rated "${ratings[i]}", correct is "${q.cr[i]}". `;
    if (ratings[i] === q.cr[i]) correct++;
    expText += `Option ${L[i]} [correct: ${q.cr[i]}]: ${q.ex[i]}\n`;
  });
  return 'You are an expert coach for the UK Civil Service Judgement Test (CSJT).\n' +
    'Key rule: candidates rate each action independently and CAN give the same rating to more than one action. This is by design.\n' +
    `Scenario: ${q.sc}\nBehaviour: ${q.beh}\n${desc}\nCandidate got ${correct} out of 4 correct.\n` +
    `Correct ratings with explanations:\n${expText}\n` +
    `Write a concise coaching response (3-4 paragraphs, under 220 words). Cover: 1) How the candidate did. 2) The Civil Service principle this scenario tests, referencing ${q.beh}. ` +
    '3) The reasoning behind the correct ratings: where two options share a rating, explain why. 4) One practical tip. ' +
    'Plain prose only, no bullet points, no headings, no dashes as punctuation. Be direct and encouraging. Use British English.';
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return { statusCode: 405, headers, body: JSON.stringify({ error: 'Method not allowed' }) };

  try {
    if (!readSession(event)) return { statusCode: 401, headers, body: JSON.stringify({ error: 'Not signed in' }) };
  } catch (err) {
    console.error('csjt-coach: session check failed', err.message);
    return { statusCode: 500, headers, body: JSON.stringify({ error: 'Coaching unavailable' }) };
  }

  let b;
  try { b = JSON.parse(event.body || '{}'); } catch { b = {}; }
  const set = QS[b.grade];
  const i = Number.isInteger(b.i) ? b.i : -1;
  const q = set && set[i];
  const ratings = Array.isArray(b.ratings) ? b.ratings : [];
  if (!q || ratings.length !== 4 || !ratings.every((r) => RATINGS.includes(r))) {
    return { statusCode: 400, headers, body: JSON.stringify({ error: 'Invalid request' }) };
  }

  const ip = (event.headers['x-nf-client-connection-ip'] || event.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  if (limited(ip)) return { statusCode: 429, headers, body: JSON.stringify({ error: 'Too many requests. Try again later.' }) };

  if (!process.env.ANTHROPIC_API_KEY) {
    console.error('csjt-coach: ANTHROPIC_API_KEY not set');
    return { statusCode: 500, headers, body: JSON.stringify({ error: 'Coaching unavailable' }) };
  }

  try {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({ model: MODEL, max_tokens: 700, messages: [{ role: 'user', content: buildPrompt(q, ratings) }] }),
    });
    const data = await res.json();
    if (!res.ok) {
      // Logged loudly so a future model retirement shows up in Netlify logs
      // instead of failing silently like before.
      console.error('csjt-coach: Anthropic error', res.status, JSON.stringify(data.error || data));
      return { statusCode: 502, headers, body: JSON.stringify({ error: 'Coaching unavailable' }) };
    }
    const text = (data.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('\n\n').trim();
    return { statusCode: 200, headers, body: JSON.stringify({ text }) };
  } catch (err) {
    console.error('csjt-coach failed:', err.message);
    return { statusCode: 502, headers, body: JSON.stringify({ error: 'Coaching unavailable' }) };
  }
};

exports._buildPrompt = buildPrompt;
