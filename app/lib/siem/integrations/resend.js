const https = require('https');

function request(pathAndQuery, apiKey, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(
      {
        hostname: 'api.resend.com',
        path: pathAndQuery,
        method,
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
          ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        },
        timeout: 15000,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          let parsed = null;
          try {
            parsed = data ? JSON.parse(data) : null;
          } catch (e) {
            /* fall through with raw text below */
          }
          if (res.statusCode >= 400) {
            const msg = (parsed && (parsed.message || parsed.name)) || data.slice(0, 300) || `HTTP ${res.statusCode}`;
            reject(new Error(`Resend API error: ${msg}`));
            return;
          }
          resolve(parsed || {});
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request to Resend timed out')));
    if (payload) req.write(payload);
    req.end();
  });
}

// GET /domains needs a valid API key and is cheap, so it doubles as a connection test
// even for accounts with zero verified domains (the call still succeeds, just with data: []).
async function testConnection(apiKey) {
  const result = await request('/domains', apiKey);
  return { ok: true, domainCount: Array.isArray(result.data) ? result.data.length : 0 };
}

async function sendEmail({ apiKey, from, to, subject, html, text }) {
  const result = await request('/emails', apiKey, 'POST', {
    from,
    to: Array.isArray(to) ? to : [to],
    subject,
    html,
    text: text || undefined,
  });
  return { ok: true, id: result.id };
}

module.exports = { testConnection, sendEmail };
