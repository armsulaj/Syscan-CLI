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
          try { resolve(JSON.parse(data)); }
          catch (_) {
            const records = parseLogPayload(data);
            if (records.length) resolve(records);
            else reject(new Error('Could not parse Vercel API response.'));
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
    id: d.uid || d.id,
    projectId: d.projectId || d.project?.id || '',
    teamId: d.teamId || '',
    name: d.name,
    url: d.url,
    state: d.state,
    target: d.target || 'preview',
    created: new Date(d.created || d.createdAt || Date.now()).toISOString(),
  }));
}

function parseLogPayload(text) {
  try {
    const value = JSON.parse(text);
    if (Array.isArray(value)) return value;
    if (Array.isArray(value.logs)) return value.logs;
    if (Array.isArray(value.data)) return value.data;
    return [value];
  } catch (_) {
    return String(text).split(/\r?\n/).filter(Boolean).flatMap((line) => { try { return [JSON.parse(line)]; } catch (_) { return []; } });
  }
}

async function listDeploymentRuntimeLogs(token, deployment) {
  if (!deployment.projectId || !deployment.id) return [];
  const query = deployment.teamId ? `?teamId=${encodeURIComponent(deployment.teamId)}` : '';
  const raw = await request(`/v1/projects/${encodeURIComponent(deployment.projectId)}/deployments/${encodeURIComponent(deployment.id)}/runtime-logs${query}`, token);
  const logs = Array.isArray(raw) ? raw : (raw.logs || raw.data || [raw]);
  return logs.map((entry) => ({ ...entry, deploymentId: deployment.id, projectId: deployment.projectId, project: deployment.name, deploymentUrl: deployment.url }));
}

async function listDeploymentBuildEvents(token, deployment) {
  if (!deployment.id) return [];
  const params = new URLSearchParams({ direction: 'backward', limit: '200' });
  if (deployment.teamId) params.set('teamId', deployment.teamId);
  const raw = await request(`/v3/deployments/${encodeURIComponent(deployment.id)}/events?${params}`, token);
  const events = Array.isArray(raw) ? raw : (raw.events || raw.logs || raw.data || []);
  return events.map((entry) => ({ ...entry, deploymentId: deployment.id, projectId: deployment.projectId, project: deployment.name, deploymentUrl: deployment.url, source: entry.source || 'build' }));
}

async function pullRuntimeLogs(token, limit = 20) {
  const deployments = await listRecentDeployments(token, limit);
  const results = await Promise.allSettled(deployments.map(async (deployment) => {
    const [runtime, build] = await Promise.allSettled([listDeploymentRuntimeLogs(token, deployment), listDeploymentBuildEvents(token, deployment)]);
    return [...(runtime.status === 'fulfilled' ? runtime.value : []), ...(build.status === 'fulfilled' ? build.value : [])];
  }));
  const logs = results.filter((result) => result.status === 'fulfilled').flatMap((result) => result.value);
  const errors = results.filter((result) => result.status === 'rejected').length + results.filter((result) => result.status === 'fulfilled' && !result.value.length).length;
  return { logs, deployments: deployments.length, deploymentItems: deployments, errors };
}

function normalizeDrainEvents(input) {
  const entries = Array.isArray(input) ? input : (input?.logs || input?.data || [input]);
  return entries.slice(0, 5000).filter((entry) => entry && typeof entry === 'object').map((entry) => ({
    id: String(entry.id || entry.rowId || entry.eventId || ''),
    source: String(entry.source || entry.type || entry.eventType || 'unknown'),
    message: String(entry.message || entry.requestPath || entry.path || entry.event || JSON.stringify(entry)).slice(0, 12000),
    project: String(entry.projectName || entry.project || entry.projectId || ''),
    deploymentId: String(entry.deploymentId || entry.deployment?.id || ''),
    timestamp: Number(entry.timestampInMs || entry.timestamp || entry.createdAt || Date.now()),
    clientIp: String(entry.clientIp || entry.proxy?.clientIp || entry.ip || ''),
    wafAction: String(entry.proxy?.wafAction || entry.wafAction || ''),
    wafRuleId: String(entry.proxy?.wafRuleId || entry.wafRuleId || ''),
    requestPath: String(entry.requestPath || entry.path || ''),
    statusCode: entry.responseStatusCode || entry.statusCode || '',
    raw: entry,
  }));
}

module.exports = { testConnection, listRecentDeployments, pullRuntimeLogs, normalizeDrainEvents };
