const https = require('https');

function request(pathAndQuery, token) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: 'api.vercel.com',
        path: pathAndQuery,
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
        timeout: 15000,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            reject(new Error(`Vercel API returned HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
            return;
          }
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(new Error('Could not parse Vercel API response.'));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request to Vercel timed out')));
    req.end();
  });
}

async function testConnection(token) {
  const result = await request('/v2/user', token);
  const user = result.user || {};
  return { ok: true, username: user.username || user.email || 'unknown' };
}

async function listRecentDeployments(token, limit = 20) {
  const result = await request(`/v6/deployments?limit=${Math.min(limit, 100)}`, token);
  return (result.deployments || []).map((d) => ({
    name: d.name,
    url: d.url,
    state: d.state,
    target: d.target || 'preview',
    created: new Date(d.created || d.createdAt || Date.now()).toISOString(),
  }));
}

module.exports = { testConnection, listRecentDeployments };
