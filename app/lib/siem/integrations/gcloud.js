const https = require('https');
const firebase = require('./firebase');

function fetchJson(urlStr, accessToken, method, body) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(
      {
        hostname: url.hostname,
        path: url.pathname + url.search,
        method,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        },
        timeout: 15000,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            reject(new Error(`Google Cloud API returned HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
            return;
          }
          try {
            resolve(data ? JSON.parse(data) : {});
          } catch (e) {
            reject(new Error('Could not parse Google Cloud API response.'));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request to Google Cloud timed out')));
    if (payload) req.write(payload);
    req.end();
  });
}

// Uses the same service-account JSON as the Firebase integration - a Firebase
// project *is* a Google Cloud project, so one credential covers both.
async function listRecentLogEntries(serviceAccountJson, { filter = '', pageSize = 25 } = {}) {
  const { accessToken, projectId } = await firebase.getAccessToken(serviceAccountJson);
  const result = await fetchJson('https://logging.googleapis.com/v2/entries:list', accessToken, 'POST', {
    resourceNames: [`projects/${projectId}`],
    filter,
    orderBy: 'timestamp desc',
    pageSize: Math.min(pageSize, 100),
  });
  return (result.entries || []).map((e) => ({
    timestamp: e.timestamp,
    severity: e.severity || 'DEFAULT',
    logName: (e.logName || '').split('/').pop(),
    resourceType: e.resource && e.resource.type,
    message: e.textPayload || (e.jsonPayload && JSON.stringify(e.jsonPayload)) || '',
  }));
}

async function testConnection(serviceAccountJson) {
  const { projectId } = await firebase.getAccessToken(serviceAccountJson);
  await listRecentLogEntries(serviceAccountJson, { pageSize: 1 });
  return { ok: true, projectId };
}

module.exports = { listRecentLogEntries, testConnection };
