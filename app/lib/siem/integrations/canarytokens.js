const https = require('https');

// canarytokens.org has no officially documented public REST API for third-party
// automation (it's a free community honeytoken service, not an enterprise
// product). This calls the same form endpoint its own web UI posts to, which is
// stable enough in practice but can change without notice - hence the explicit
// error if the response shape doesn't look like JSON, and the "manual add"
// fallback exposed in the UI.
function generateToken({ type, memo, email, webhookUrl }) {
  return new Promise((resolve, reject) => {
    const params = new URLSearchParams();
    params.set('memo', memo || 'Syscan SIEM token');
    params.set('type', type || 'web');
    if (email) params.set('email', email);
    if (webhookUrl) params.set('webhook_url', webhookUrl);

    const body = params.toString();
    const req = https.request(
      {
        hostname: 'canarytokens.org',
        path: '/generate',
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
        timeout: 15000,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode !== 200) {
            reject(new Error(`canarytokens.org returned HTTP ${res.statusCode}`));
            return;
          }
          try {
            const parsed = JSON.parse(data);
            if (!parsed || !parsed.token) {
              reject(new Error('canarytokens.org response did not include a token. Its public form may have changed - create the token manually at canarytokens.org and use "Add Existing Token" instead.'));
              return;
            }
            resolve(parsed);
          } catch (e) {
            reject(new Error('canarytokens.org did not return JSON. Its public form may have changed - create the token manually at canarytokens.org and use "Add Existing Token" instead.'));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request to canarytokens.org timed out')));
    req.write(body);
    req.end();
  });
}

module.exports = { generateToken };
