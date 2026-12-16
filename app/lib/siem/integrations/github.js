const https = require('https');

function request(path, token) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: 'api.github.com', path, method: 'GET', timeout: 18000,
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'Syscan-SIEM' },
    }, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        let parsed;
        try { parsed = JSON.parse(body); } catch (_) { return reject(new Error('GitHub returned an unreadable response.')); }
        if (res.statusCode >= 400) return reject(new Error(`GitHub API returned HTTP ${res.statusCode}: ${String(parsed.message || body).slice(0, 240)}`));
        resolve(parsed);
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('GitHub request timed out.')));
    req.end();
  });
}

function parseRepositories(value) {
  return [...new Set(String(value || '').split(/[\s,;]+/).map((item) => item.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/^\/+|\/+$/g, '')).filter((item) => /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(item)))].slice(0, 30);
}

async function testConnection(token) {
  const user = await request('/user', token);
  return { ok: true, username: user.login || 'GitHub user' };
}

async function pullFailedRuns(token, repositories) {
  const repos = parseRepositories(repositories);
  if (!repos.length) throw new Error('Add at least one owner/repository, for example microsoft/vscode.');
  const results = await Promise.all(repos.map(async (repo) => {
    const response = await request(`/repos/${repo.split('/').map(encodeURIComponent).join('/')}/actions/runs?per_page=50`, token);
    return (response.workflow_runs || []).filter((run) => ['failure', 'timed_out', 'action_required'].includes(run.conclusion)).map((run) => ({
      externalId: String(run.id), repository: repo, workflow: String(run.name || run.path || 'GitHub Actions').slice(0, 180),
      branch: String(run.head_branch || '').slice(0, 180), event: String(run.event || '').slice(0, 80),
      conclusion: run.conclusion, state: 'new', url: run.html_url, runNumber: run.run_number,
      commit: run.head_sha, actor: run.actor?.login || '', createdAt: Date.parse(run.created_at) || Date.now(),
      updatedAt: Date.parse(run.updated_at) || Date.now(),
    }));
  }));
  return results.flat();
}

module.exports = { testConnection, parseRepositories, pullFailedRuns };
