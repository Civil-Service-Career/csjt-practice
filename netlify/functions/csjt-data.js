// netlify/functions/csjt-data.js
//
// Serves the scenario bank to signed-in buyers only. The scenarios used to be
// embedded in index.html, where anyone could read them with View Source.

const { readSession } = require('./csjt-session');
const { QS } = require('./csjt-scenarios');

exports.handler = async (event) => {
  const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store' };
  try {
    if (!readSession(event)) return { statusCode: 401, headers, body: JSON.stringify({ error: 'Not signed in' }) };
    return { statusCode: 200, headers, body: JSON.stringify({ QS }) };
  } catch (err) {
    console.error('csjt-data failed:', err.message);
    return { statusCode: 500, headers, body: JSON.stringify({ error: 'Unavailable' }) };
  }
};
