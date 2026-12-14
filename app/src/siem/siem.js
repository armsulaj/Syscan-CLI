// ---------------------------------------------------------------------------
// Syscan SIEM pages
// ---------------------------------------------------------------------------
const SIEM_NAV = [
  { key: 'overview', label: 'Threat Center', icon: 'overview', group: 'Investigate' },
  { key: 'alerts', label: 'Detection Queue', icon: 'alerts', group: 'Investigate' },
  { key: 'cases', label: 'Cases & Incidents', icon: 'cases', group: 'Investigate' },
  { key: 'logs', label: 'Search & Hunt', icon: 'logs', group: 'Investigate' },
  { key: 'deception', label: 'Honey Nest', icon: 'deception', group: 'Operations' },
  { key: 'rules', label: 'Detection Rules', icon: 'rules', group: 'Configure' },
  { key: 'mitre', label: 'MITRE ATT&CK', icon: 'mitre', group: 'Intelligence' },
  { key: 'threatintel', label: 'Public Threat Intel', icon: 'threatintel', group: 'Intelligence' },
  { key: 'analysts', label: 'Analysts', icon: 'analysts', group: 'Configure' },
  { key: 'airoadmap', label: 'Feature Lab', icon: 'connections', group: 'Configure' },
  { key: 'connections', label: 'Integrations', icon: 'connections', group: 'Configure' },
];

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
let caseViewState = { mode: 'list', caseId: null };
let alertViewState = { mode: 'list', alertId: null };
const siemContent = document.getElementById('content');

function renderSiemPage(page) {
  if (page === 'overview') renderSiemOverview();
  else if (page === 'logs') renderSiemLogs();
  else if (page === 'alerts') {
    alertViewState = { mode: 'list', alertId: null };
    renderSiemAlerts();
  } else if (page === 'cases') {
    caseViewState = { mode: 'list', caseId: null };
    renderSiemCases();
  } else if (page === 'analysts') renderSiemAnalysts();
  else if (page === 'connections') renderSiemConnections();
  else if (page === 'mitre') renderSiemMitre();
  else if (page === 'osint') renderSiemOsint();
  else if (page === 'threatintel') renderSiemThreatIntel();
  else if (page === 'deception') renderSiemDeception();
  else if (page === 'rules') renderSiemRules();
  else if (page === 'airoadmap') renderSiemAiRoadmap();
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------
const SEV_COLORS = {
  critical: 'var(--critical)',
  high: 'var(--bad)',
  medium: 'var(--warn)',
  low: 'var(--ok)',
  info: 'var(--info)',
};

function donutChart(breakdown) {
  const entries = Object.entries(breakdown).filter(([, v]) => v > 0);
  const total = entries.reduce((sum, [, v]) => sum + v, 0);
  if (!total) {
    return `<div class="donut-wrap"><div class="empty">No alerts yet.</div></div>`;
  }
  const r = 60;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  const segments = entries
    .map(([sev, v]) => {
      const frac = v / total;
      const len = frac * circumference;
      const seg = `<circle cx="75" cy="75" r="${r}" fill="none" stroke="${SEV_COLORS[sev]}" stroke-width="18"
        stroke-dasharray="${len} ${circumference - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 75 75)"></circle>`;
      offset += len;
      return seg;
    })
    .join('');
  const legend = entries
    .map(([sev, v]) => `<div><span class="dot" style="background:${SEV_COLORS[sev]}"></span>${humanize(sev)}: <strong>${v}</strong></div>`)
    .join('');
  return `
    <div class="donut-wrap">
      <svg viewBox="0 0 150 150">${segments}<text x="75" y="80" text-anchor="middle" font-size="26" font-weight="800" fill="var(--text)">${total}</text></svg>
      <div class="donut-legend">${legend}</div>
    </div>
  `;
}

function truncate(s, n) {
  s = String(s || '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

// Pulls IPs/domains/emails/hashes out of free text (description, log
// messages) - no asset/entity model exists yet, so this is the "built from
// what the data actually has" source for both the Entities panel and the
// investigation graph's outer nodes.
function extractEntities(text) {
  const t = String(text || '');
  const entities = [];
  const seen = new Set();
  const add = (type, value) => {
    const key = `${type}:${value.toLowerCase()}`;
    if (seen.has(key) || entities.length >= 12) return;
    seen.add(key);
    entities.push({ type, value });
  };
  for (const m of t.matchAll(/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi)) add('email', m[0]);
  for (const m of t.matchAll(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g)) add('ip', m[0]);
  for (const m of t.matchAll(/\b[a-f0-9]{64}\b/gi)) add('hash', m[0]);
  for (const m of t.matchAll(/\b[a-f0-9]{40}\b/gi)) add('hash', m[0]);
  for (const m of t.matchAll(/\b[a-f0-9]{32}\b/gi)) add('hash', m[0]);
  const withoutEmails = t.replace(/\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi, ' ');
  for (const m of withoutEmails.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|ru|cn|info|biz|co|dev|app|xyz|top|me|uk|de)\b/gi)) add('domain', m[0]);
  return entities;
}

const ENTITY_GLYPHS = { ip: '\u{1F310}', domain: '\u{1F517}', email: '✉️', hash: '#' };

function entityChipsHtml(entities) {
  if (!entities.length) return '<div class="empty">No IPs, domains, emails or hashes found in this item\'s text.</div>';
  return `<div class="entity-chip-row">${entities
    .map((e) => `<span class="entity-chip" title="${escapeHtml(humanize(e.type))}">${ENTITY_GLYPHS[e.type] || ''} ${escapeHtml(e.value)}</span>`)
    .join('')}</div>`;
}

// A Sentinel/Vectra-style investigation graph: one center node (the alert or
// case) with curved connectors fanning out to whatever related nodes exist
// (source, related logs/alerts, extracted entities) - built only from data
// this app actually models, not a simulated asset graph.
function investigationGraphSvg(center, branches) {
  if (!branches.length) {
    return '<div class="empty">Nothing to graph yet - no source, related items or detected entities.</div>';
  }
  const rowH = 80;
  const width = 640;
  const height = Math.max(140, branches.length * rowH + 20);
  const cx = 64;
  const cy = height / 2;
  const bx = width - 70;

  const nodes = branches
    .map((b, i) => {
      const by = 30 + i * rowH + rowH / 2;
      const midX = (cx + bx) / 2;
      const path = `M${cx + 24},${cy} C${midX},${cy} ${midX},${by} ${bx - 24},${by}`;
      const color = b.color || 'var(--siem-accent)';
      const detail = { title: b.label, type: b.sub || 'Related item', value: b.detail || b.label };
      return `
        <path d="${path}" fill="none" stroke="${color}" stroke-width="2" opacity="0.5" />
        <g class="graph-node" role="button" tabindex="0" data-graph-detail="${escapeHtml(JSON.stringify(detail))}" aria-label="View ${escapeHtml(b.label)} details">
          <circle cx="${bx}" cy="${by}" r="19" fill="${color}" fill-opacity="0.18" stroke="${color}" stroke-width="2" />
          <text x="${bx}" y="${by + 5}" text-anchor="middle" font-size="14">${b.glyph || '◆'}</text>
          <title>${escapeHtml(b.label)}${b.sub ? ' — ' + escapeHtml(b.sub) : ''}</title>
        <text x="${bx}" y="${by + 34}" text-anchor="middle" font-size="11" fill="var(--text)">${escapeHtml(truncate(b.label, 24))}</text>
        ${b.sub ? `<text x="${bx}" y="${by + 47}" text-anchor="middle" font-size="10" fill="var(--muted)">${escapeHtml(truncate(b.sub, 28))}</text>` : ''}
        </g>
      `;
    })
    .join('');

  return `
    <div class="graph-wrap">
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;min-height:${Math.min(height, 420)}px">
        ${nodes}
        <g class="graph-node" role="button" tabindex="0" data-graph-detail="${escapeHtml(JSON.stringify({ title: center.label, type: 'Investigation subject', value: center.label }))}" aria-label="View ${escapeHtml(center.label)} details">
        <circle cx="${cx}" cy="${cy}" r="24" fill="${center.color || 'var(--accent)'}" fill-opacity="0.22" stroke="${center.color || 'var(--accent)'}" stroke-width="2.5" />
        <text x="${cx}" y="${cy + 6}" text-anchor="middle" font-size="17">${center.glyph || '●'}</text>
        <title>${escapeHtml(center.label)}</title>
        <text x="${cx}" y="${cy + 42}" text-anchor="middle" font-size="12" font-weight="700" fill="var(--text)">${escapeHtml(truncate(center.label, 20))}</text>
        </g>
      </svg>
    </div>
  `;
}

document.addEventListener('click', (event) => {
  const node = event.target.closest?.('[data-graph-detail]');
  if (!node) return;
  try {
    const detail = JSON.parse(node.dataset.graphDetail);
    openFlyout(detail.title, `<div class="panel"><div class="panel-header"><div class="panel-title">${escapeHtml(detail.type)}</div></div><div class="flyout-desc">${escapeHtml(detail.value)}</div></div>`);
  } catch (_) { /* Ignore malformed graph metadata. */ }
});
document.addEventListener('keydown', (event) => {
  if ((event.key === 'Enter' || event.key === ' ') && event.target.matches?.('[data-graph-detail]')) {
    event.preventDefault();
    event.target.click();
  }
});

// A Sentinel-style horizontal "open items by severity" stacked bar, used atop
// the Alerts and Cases list pages.
function severityBarHtml(breakdown) {
  const order = ['high', 'critical', 'medium', 'low', 'info'];
  const entries = order.map((s) => [s, breakdown[s] || 0]);
  const total = entries.reduce((sum, [, v]) => sum + v, 0);
  if (!total) return '';
  return `
    <div class="sev-bar-wrap">
      <div class="sev-bar">${entries
        .filter(([, v]) => v > 0)
        .map(([s, v]) => `<div class="sev-bar-seg" style="width:${((v / total) * 100).toFixed(2)}%;background:${SEV_COLORS[s]}" title="${humanize(s)}: ${v}"></div>`)
        .join('')}</div>
      <div class="sev-bar-legend">${entries
        .map(([s, v]) => `<span><span class="dot" style="background:${SEV_COLORS[s]}"></span>${humanize(s)} (${v})</span>`)
        .join('')}</div>
    </div>
  `;
}

function funnelParticles(count, variantOffset) {
  const variants = ['p-a', 'p-b', 'p-c', 'p-d'];
  let html = '';
  for (let i = 0; i < count; i++) {
    const variant = variants[(i + variantOffset) % variants.length];
    const delay = ((i * 3.4) / count).toFixed(2);
    const dur = (2.4 + ((i * 7) % 5) * 0.3).toFixed(2);
    html += `<div class="funnel-particle ${variant}" style="--fdelay:${delay}s;--fdur:${dur}s"></div>`;
  }
  return html;
}

function funnelWidget(logsCount, alertsCount, casesCount) {
  const pct = (n, d) => (d > 0 ? Math.round((n / d) * 100) : 0);
  const nodes = [
    { value: logsCount, label: 'Logs', sub: 'ingested (24h)' },
    { value: alertsCount, label: 'Alerts', sub: `${pct(alertsCount, logsCount)}% of logs` },
    { value: casesCount, label: 'Open Cases', sub: `${pct(casesCount, alertsCount)}% of alerts` },
  ];
  // A steady swarm flows Logs -> Alerts (raw signal volume is high); only a
  // trickle of individual particles flows Alerts -> Cases (few alerts ever
  // get escalated) - the counts are a visual metaphor, not literal math.
  const linkParticles = [funnelParticles(logsCount > 0 ? 60 : 15, 0), funnelParticles(alertsCount > 0 ? 18 : 6, 1)];
  return `
    <div class="funnel-row">
      ${nodes
        .map(
          (n, i) => `
        ${i > 0 ? `<div class="funnel-link link-${i}">${linkParticles[i - 1]}</div>` : ''}
        <div class="funnel-node">
          <div class="funnel-circle">${n.value}</div>
          <div class="funnel-label"><strong>${escapeHtml(n.label)}</strong>${escapeHtml(n.sub)}</div>
        </div>
      `
        )
        .join('')}
    </div>
  `;
}

function hourlyBarChart(logsByHour) {
  const max = Math.max(1, ...logsByHour.map((h) => h.count));
  return `
    <div class="bar-chart">
      ${logsByHour
        .map(
          (h, i) => `
        <div class="bar-col" title="${h.count} events, ${23 - i}h-${22 - i}h ago">
          <div class="bar" style="height:${Math.max(2, (h.count / max) * 100)}%"></div>
          ${i % 4 === 0 ? `<div class="bar-hour">-${23 - i}h</div>` : ''}
        </div>`
        )
        .join('')}
    </div>
  `;
}

async function renderSiemOverview() {
  siemContent.innerHTML = `
    <div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> INVESTIGATE</div>
    <h1 class="page-title">Threat Center</h1>
    <div class="page-sub">One workspace for detection triage, investigation, and response recommendations. Your SIEM records stay on this device.</div>
    <div class="stat-ribbon" id="siemStats"><div class="loading"><span class="spinner"></span>Loading...</div></div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Signal Flow &middot; 24h</div></div>
      <div id="ovFunnel" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="siem-grid-2">
      <div class="panel">
        <div class="panel-header"><div class="panel-title">Alerts by Severity</div></div>
        <div id="ovDonut" class="loading"><span class="spinner"></span>Loading...</div>
      </div>
      <div class="panel">
        <div class="panel-header"><div class="panel-title">Log Volume &mdash; Last 24h</div></div>
        <div id="ovBars" class="loading"><span class="spinner"></span>Loading...</div>
      </div>
    </div>

    <div class="siem-grid-2">
      <div class="panel">
        <div class="panel-header"><div class="panel-title">Recent Alerts</div></div>
        <div id="ovRecentAlerts" class="loading"><span class="spinner"></span>Loading...</div>
      </div>
      <div class="panel">
        <div class="panel-header"><div class="panel-title">Recent Cases</div></div>
        <div id="ovRecentCases" class="loading"><span class="spinner"></span>Loading...</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Top Log Sources</div></div>
      <div id="ovTopSources" class="loading"><span class="spinner"></span>Loading...</div>
    </div>
  `;

  const data = await window.api.siem.overview();
  const statsEl = document.getElementById('siemStats');
  if (statsEl) {
    statsEl.innerHTML = [
      ['Logs (24h)', data.logsToday],
      ['New Alerts', data.newAlerts],
      ['Open Cases', data.openCases],
      ['Connected Integrations', data.totalConnections],
    ]
      .map(([label, value]) => `<div class="stat-card"><div class="label">${escapeHtml(label)}</div><div class="value">${value}</div></div>`)
      .join('');
  }

  const funnelEl = document.getElementById('ovFunnel');
  if (funnelEl) {
    funnelEl.className = '';
    funnelEl.innerHTML = funnelWidget(data.logsToday, data.totalAlerts, data.openCases);
  }

  const donutEl = document.getElementById('ovDonut');
  if (donutEl) {
    donutEl.className = '';
    donutEl.innerHTML = donutChart(data.severityBreakdown || {});
  }

  const barsEl = document.getElementById('ovBars');
  if (barsEl) {
    barsEl.className = '';
    barsEl.innerHTML = hourlyBarChart(data.logsByHour || []);
  }

  const sourcesEl = document.getElementById('ovTopSources');
  if (sourcesEl) {
    const hasSources = (data.topSources || []).length > 0;
    sourcesEl.className = hasSources ? '' : 'empty';
    sourcesEl.innerHTML = hasSources
      ? renderTable(data.topSources, ['source', 'count'])
      : 'No log sources yet. Connect an integration to start ingesting data.';
  }

  const alertsEl = document.getElementById('ovRecentAlerts');
  if (alertsEl) {
    alertsEl.className = data.recentAlerts.length ? '' : 'empty';
    alertsEl.innerHTML = data.recentAlerts.length
      ? data.recentAlerts.map((a) => alertRowHtml(a)).join('')
      : 'No alerts yet.';
    wireAlertRowActions(alertsEl);
  }

  const casesEl = document.getElementById('ovRecentCases');
  if (casesEl) {
    casesEl.className = data.recentCases.length ? '' : 'empty';
    casesEl.innerHTML = data.recentCases.length
      ? data.recentCases.map((c) => caseRowHtml(c)).join('')
      : 'No cases yet.';
    casesEl.querySelectorAll('[data-view-case]').forEach((el) =>
      el.addEventListener('click', () => {
        window.navigateTo('cases');
        caseViewState = { mode: 'detail', caseId: el.dataset.viewCase };
        renderSiemCases();
      })
    );
  }
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------
let allLogsCache = [];

async function renderSiemLogs() {
  siemContent.innerHTML = `
    <h1 class="page-title">Threat Hunting</h1>
    <div class="page-sub">Raw events ingested from connected integrations. Filter, inspect the raw payload, and promote anything relevant to an Alert.</div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Log Stream</div>
        <div class="toolbar"><button class="btn" id="refreshLogsBtn">Refresh</button></div>
      </div>
      <div class="filter-bar">
        <input class="field-input" id="logFilterText" placeholder="Search message or source..." />
        <select class="field-select" id="logFilterSeverity">
          <option value="">All severities</option>
          ${SEVERITIES.map((s) => `<option value="${s}">${humanize(s)}</option>`).join('')}
        </select>
        <select class="field-select" id="logFilterSource"><option value="">All sources</option></select>
        <span class="filter-count" id="logFilterCount"></span>
      </div>
      <div id="logsList" class="loading"><span class="spinner"></span>Loading logs...</div>
    </div>
  `;
  document.getElementById('refreshLogsBtn').addEventListener('click', loadSiemLogs);
  document.getElementById('logFilterText').addEventListener('input', renderFilteredLogs);
  document.getElementById('logFilterSeverity').addEventListener('change', renderFilteredLogs);
  document.getElementById('logFilterSource').addEventListener('change', renderFilteredLogs);
  await loadSiemLogs();
}

async function loadSiemLogs() {
  allLogsCache = await window.api.siem.listLogs();
  const sourceSel = document.getElementById('logFilterSource');
  if (sourceSel) {
    const sources = [...new Set(allLogsCache.map((l) => l.source))].sort();
    const current = sourceSel.value;
    sourceSel.innerHTML = '<option value="">All sources</option>' + sources.map((s) => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`).join('');
    sourceSel.value = current;
  }
  renderFilteredLogs();
}

function renderFilteredLogs() {
  const listEl = document.getElementById('logsList');
  if (!listEl) return;
  const text = (document.getElementById('logFilterText').value || '').toLowerCase();
  const sev = document.getElementById('logFilterSeverity').value;
  const source = document.getElementById('logFilterSource').value;

  const logs = allLogsCache.filter((l) => {
    if (sev && l.severity !== sev) return false;
    if (source && l.source !== source) return false;
    if (text && !(`${l.message} ${l.source}`.toLowerCase().includes(text))) return false;
    return true;
  });

  document.getElementById('logFilterCount').textContent = `${logs.length} / ${allLogsCache.length} events`;

  if (!allLogsCache.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No logs yet. Connect an integration from Integrations to start ingesting data.';
    return;
  }
  if (!logs.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No events match the current filters.';
    return;
  }
  listEl.className = '';
  listEl.innerHTML = `
    <div class="table-wrap"><table class="data-table dense">
      <thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Message</th><th></th></tr></thead>
      <tbody>
        ${logs
          .map(
            (l) => `
          <tr class="sev-row sev-${escapeHtml(l.severity || 'info')}">
            <td>${new Date(l.createdAt).toLocaleString()}</td>
            <td>${escapeHtml(l.source)}</td>
            <td>${severityBadge(l.severity)}</td>
            <td class="wrap-cell">
              ${escapeHtml(l.message)}
              <details class="raw-json"><summary>raw</summary><pre>${escapeHtml(JSON.stringify(l.raw, null, 2))}</pre></details>
            </td>
            <td class="row-actions">
              <button class="btn sm" data-promote="${l.id}">Promote to Alert</button>
              <button class="btn sm" data-del="${l.id}">Delete</button>
            </td>
          </tr>`
          )
          .join('')}
      </tbody>
    </table></div>
  `;
  listEl.querySelectorAll('[data-promote]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      await window.api.siem.promoteLogToAlert(btn.dataset.promote);
      loadSiemLogs();
    })
  );
  listEl.querySelectorAll('[data-del]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      await window.api.siem.deleteLog(btn.dataset.del);
      loadSiemLogs();
    })
  );
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------
function isDeceptionSource(source) {
  return /canary|honeytoken|deception/i.test(source || '');
}

function alertRowHtml(a) {
  const deception = isDeceptionSource(a.source);
  return `
    <div class="list-row sev-row sev-${escapeHtml(a.severity || 'info')} clickable" data-view-alert="${a.id}">
      <div class="list-row-main">
        <div class="list-row-title">${deception ? '&#127794; ' : ''}${escapeHtml(a.title)}${a.count > 1 ? ` <span class="badge badge-neutral" title="Correlated/deduped repeats">&times;${a.count}</span>` : ''}</div>
        <div class="list-row-sub">${escapeHtml(a.source)} &middot; ${timeAgo(a.createdAt)}</div>
      </div>
      <div class="list-row-badges">${deception ? badge('DECEPTION', 'badge-deception') : ''}${severityBadge(a.severity)}${statusBadge(a.status)}</div>
      <div class="list-row-actions">
        ${a.status === 'new' ? `<button class="btn sm" data-ack="${a.id}">Acknowledge</button>` : ''}
        ${a.status !== 'dismissed' ? `<button class="btn sm" data-dismiss="${a.id}">Dismiss</button>` : ''}
        ${!a.linkedCaseId ? `<button class="btn sm primary" data-opencase="${a.id}">Open Case</button>` : '<span class="badge badge-ok">Case opened</span>'}
      </div>
    </div>
  `;
}

// Defender/Sentinel-style "Manage alert" flyout body: key facts + the same
// triage actions as the row, plus the full description and dedup/related
// log count, without leaving the Alerts queue.
function alertFlyoutHtml(a) {
  const deception = isDeceptionSource(a.source);
  return `
    <div class="flyout-section">
      <div class="flyout-section-title">Status</div>
      <div class="list-row-badges" style="margin-bottom:10px">${deception ? badge('DECEPTION', 'badge-deception') : ''}${severityBadge(a.severity)}${statusBadge(a.status)}</div>
      <div class="flyout-actions">
        ${a.status === 'new' ? `<button class="btn sm" data-fy-ack="${a.id}">Acknowledge</button>` : ''}
        ${a.status !== 'dismissed' ? `<button class="btn sm" data-fy-dismiss="${a.id}">Dismiss</button>` : ''}
        ${!a.linkedCaseId ? `<button class="btn sm primary" data-fy-opencase="${a.id}">Open Case</button>` : '<span class="badge badge-ok">Case opened</span>'}
        <button class="btn sm" data-fy-viewfull="${a.id}">View Full Details</button>
      </div>
    </div>
    <div class="flyout-section">
      <div class="flyout-section-title">Details</div>
      <dl class="flyout-kv">
        <dt>Source</dt><dd>${escapeHtml(a.source || '')}</dd>
        <dt>First seen</dt><dd>${new Date(a.createdAt).toLocaleString()}</dd>
        <dt>Last seen</dt><dd>${new Date(a.lastSeenAt || a.updatedAt || a.createdAt).toLocaleString()}</dd>
        <dt>Occurrences</dt><dd>${a.count || 1}</dd>
        <dt>Related logs</dt><dd>${(a.relatedLogIds || []).length}</dd>
      </dl>
    </div>
    <div class="flyout-section">
      <div class="flyout-section-title">Description</div>
      <div class="flyout-desc">${escapeHtml(a.description || '')}</div>
    </div>
  `;
}

function openAlertFlyout(alert, onChange) {
  openFlyout(alert.title, alertFlyoutHtml(alert));
  wireAlertRowActions(document.getElementById('flyoutBody'), { ack: 'fy-ack', dismiss: 'fy-dismiss', opencase: 'fy-opencase' }, onChange);
  const viewFullBtn = document.getElementById('flyoutBody').querySelector('[data-fy-viewfull]');
  if (viewFullBtn) {
    viewFullBtn.addEventListener('click', () => {
      closeFlyout();
      window.navigateTo('alerts');
      alertViewState = { mode: 'detail', alertId: alert.id };
      renderSiemAlerts();
    });
  }
}

// attrs selects which data-* buttons to wire (plain list rows vs. the
// flyout's fy-prefixed vs. the full detail page's dtl-prefixed ones).
// onChange lets a caller refresh in place (e.g. the detail page re-rendering
// itself) instead of the default "go back to whatever page we're on", which
// would otherwise drop out of a detail view context in the Vectra/Sentinel-
// style full pages.
function wireAlertRowActions(container, attrs = { ack: 'ack', dismiss: 'dismiss', opencase: 'opencase' }, onChange) {
  const refresh = onChange || (() => renderSiemPage(window.currentPage));
  container.querySelectorAll(`[data-${attrs.ack}]`).forEach((btn) =>
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      await window.api.siem.updateAlert(btn.dataset[toCamel(attrs.ack)], { status: 'acknowledged' });
      closeFlyout();
      refresh();
    })
  );
  container.querySelectorAll(`[data-${attrs.dismiss}]`).forEach((btn) =>
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      await window.api.siem.updateAlert(btn.dataset[toCamel(attrs.dismiss)], { status: 'dismissed' });
      closeFlyout();
      refresh();
    })
  );
  container.querySelectorAll(`[data-${attrs.opencase}]`).forEach((btn) =>
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      const newCase = await window.api.siem.promoteAlertToCase(btn.dataset[toCamel(attrs.opencase)]);
      closeFlyout();
      window.navigateTo('cases');
      caseViewState = { mode: 'detail', caseId: newCase.id };
      renderSiemCases();
    })
  );
}

function toCamel(attr) {
  return attr.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
}

function wireAlertRowClicks(container) {
  container.querySelectorAll('[data-view-alert]').forEach((row) =>
    row.addEventListener('click', () => {
      const alert = allAlertsCache.find((a) => a.id === row.dataset.viewAlert);
      if (alert) openAlertFlyout(alert);
    })
  );
}

let allAlertsCache = [];

async function renderSiemAlerts() {
  if (alertViewState.mode === 'detail' && alertViewState.alertId) {
    return renderAlertDetail(alertViewState.alertId);
  }

  siemContent.innerHTML = `
    <h1 class="page-title">Alerts</h1>
    <div class="page-sub">Triaged from logs. Click a row to triage in the side panel, or use the inline actions to acknowledge, dismiss, or escalate into a case.</div>
    <div class="stat-ribbon" id="alertsStatRibbon"></div>
    <div id="alertsSevBar"></div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">All Alerts</div>
        <div class="toolbar"><button class="btn" id="refreshAlertsBtn">Refresh</button></div>
      </div>
      <div class="filter-bar">
        <input class="field-input" id="alertFilterText" placeholder="Search title or source..." />
        <select class="field-select" id="alertFilterSeverity">
          <option value="">All severities</option>
          ${SEVERITIES.map((s) => `<option value="${s}">${humanize(s)}</option>`).join('')}
        </select>
        <select class="field-select" id="alertFilterStatus">
          <option value="">All statuses</option>
          ${['new', 'acknowledged', 'dismissed'].map((s) => `<option value="${s}">${humanize(s)}</option>`).join('')}
        </select>
        <label class="field-label" style="flex-direction:row;align-items:center;gap:6px;font-size:12px">
          <input type="checkbox" id="alertShowNoise" /> Show Informational &amp; Low
        </label>
        <span class="filter-count" id="alertFilterCount"></span>
      </div>
      <div class="status-msg">Informational/Low alerts are hidden by default &mdash; only what actually needs a person's attention is shown. They still clear automatically after 30 days unless saved via their case.</div>
      <div id="alertsList" class="loading"><span class="spinner"></span>Loading alerts...</div>
    </div>
  `;
  document.getElementById('refreshAlertsBtn').addEventListener('click', loadSiemAlerts);
  document.getElementById('alertFilterText').addEventListener('input', renderFilteredAlerts);
  document.getElementById('alertFilterSeverity').addEventListener('change', renderFilteredAlerts);
  document.getElementById('alertFilterStatus').addEventListener('change', renderFilteredAlerts);
  document.getElementById('alertShowNoise').addEventListener('change', renderFilteredAlerts);
  await loadSiemAlerts();
}

async function loadSiemAlerts() {
  allAlertsCache = await window.api.siem.listAlerts();
  renderAlertsStatRibbon();
  renderFilteredAlerts();
}

function renderAlertsStatRibbon() {
  const ribbon = document.getElementById('alertsStatRibbon');
  const sevBarEl = document.getElementById('alertsSevBar');
  if (!ribbon) return;
  const open = allAlertsCache.filter((a) => a.status !== 'dismissed');
  const breakdown = {};
  for (const a of open) breakdown[a.severity] = (breakdown[a.severity] || 0) + 1;
  ribbon.innerHTML = [
    ['Open Alerts', open.length],
    ['New', allAlertsCache.filter((a) => a.status === 'new').length],
    ['Acknowledged', allAlertsCache.filter((a) => a.status === 'acknowledged').length],
    ['Escalated to Case', allAlertsCache.filter((a) => a.linkedCaseId).length],
  ]
    .map(([label, value]) => `<div class="stat-card"><div class="label">${escapeHtml(label)}</div><div class="value">${value}</div></div>`)
    .join('');
  if (sevBarEl) sevBarEl.innerHTML = severityBarHtml(breakdown);
}

function renderFilteredAlerts() {
  const listEl = document.getElementById('alertsList');
  if (!listEl) return;
  const text = (document.getElementById('alertFilterText').value || '').toLowerCase();
  const sev = document.getElementById('alertFilterSeverity').value;
  const status = document.getElementById('alertFilterStatus').value;
  const showNoise = document.getElementById('alertShowNoise').checked;

  const alerts = allAlertsCache.filter((a) => {
    if (!sev && !showNoise && ['info', 'low'].includes(a.severity)) return false;
    if (sev && a.severity !== sev) return false;
    if (status && a.status !== status) return false;
    if (text && !(`${a.title} ${a.source}`.toLowerCase().includes(text))) return false;
    return true;
  });

  document.getElementById('alertFilterCount').textContent = `${alerts.length} / ${allAlertsCache.length} alerts`;

  if (!allAlertsCache.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No alerts yet. Promote a log entry, or connect an integration that raises them automatically.';
    return;
  }
  if (!alerts.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No alerts match the current filters.';
    return;
  }
  listEl.className = '';
  listEl.innerHTML = alerts.map((a) => alertRowHtml(a)).join('');
  wireAlertRowActions(listEl);
  wireAlertRowClicks(listEl);
}

// ---------------------------------------------------------------------------
// Full Alert detail page - Defender/Sentinel/Vectra-style investigation view
// (breadcrumb, header actions, a details/entities rail, description, an
// investigation graph, and the related logs that fed this alert).
// ---------------------------------------------------------------------------
async function renderAlertDetail(alertId) {
  const [alerts, logs] = await Promise.all([window.api.siem.listAlerts(), window.api.siem.listLogs()]);
  const a = alerts.find((x) => x.id === alertId);
  if (!a) {
    alertViewState = { mode: 'list', alertId: null };
    return renderSiemAlerts();
  }

  const relatedLogs = logs.filter((l) => (a.relatedLogIds || []).includes(l.id));
  const entities = extractEntities(`${a.title || ''} ${a.description || ''} ${relatedLogs.map((l) => l.message).join(' ')}`);
  const deception = isDeceptionSource(a.source);

  const graphBranches = [
    { label: a.source || 'unknown source', sub: 'Source', glyph: '\u{1F5A7}', color: 'var(--siem-accent)' },
    ...relatedLogs.slice(0, 6).map((l) => ({ label: l.message, sub: `Related log · ${humanize(l.severity)}`, glyph: '\u{1F4C4}', color: 'var(--info)' })),
    ...entities.map((e) => ({ label: e.value, sub: humanize(e.type), glyph: ENTITY_GLYPHS[e.type] || '◆', color: 'var(--warn)' })),
  ];

  siemContent.innerHTML = `
    <div class="breadcrumb"><a data-back-alerts>Alerts</a><span>/</span><span>${escapeHtml(a.title)}</span></div>
    <div class="detail-header">
      <div>
        <h1 class="page-title" style="margin-bottom:6px">${deception ? '\u{1F332} ' : ''}${escapeHtml(a.title)}</h1>
        <div class="list-row-badges">${deception ? badge('DECEPTION', 'badge-deception') : ''}${severityBadge(a.severity)}${statusBadge(a.status)}${a.count > 1 ? `<span class="badge badge-neutral">&times;${a.count}</span>` : ''}</div>
      </div>
      <div class="toolbar">
        ${a.status === 'new' ? `<button class="btn sm" data-dtl-ack="${a.id}">Acknowledge</button>` : ''}
        ${a.status !== 'dismissed' ? `<button class="btn sm" data-dtl-dismiss="${a.id}">Dismiss</button>` : ''}
        ${!a.linkedCaseId ? `<button class="btn sm primary" data-dtl-opencase="${a.id}">Open Case</button>` : '<span class="badge badge-ok">Case opened</span>'}
        <button class="btn sm" id="dtlManageBtn">Manage</button>
      </div>
    </div>

    <div class="detail-grid">
      <div class="detail-rail">
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Details</div></div>
          <dl class="flyout-kv">
            <dt>Source</dt><dd>${escapeHtml(a.source || '')}</dd>
            <dt>First seen</dt><dd>${new Date(a.createdAt).toLocaleString()}</dd>
            <dt>Last seen</dt><dd>${new Date(a.lastSeenAt || a.updatedAt || a.createdAt).toLocaleString()}</dd>
            <dt>Occurrences</dt><dd>${a.count || 1}</dd>
            <dt>Related logs</dt><dd>${relatedLogs.length}</dd>
          </dl>
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Entities</div></div>
          ${entityChipsHtml(entities)}
        </div>
      </div>
      <div class="detail-main">
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Description</div></div>
          <div class="flyout-desc">${escapeHtml(a.description || 'No description.')}</div>
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Investigation Graph</div></div>
          ${investigationGraphSvg({ label: a.title, glyph: deception ? '\u{1F332}' : '⚠', color: SEV_COLORS[a.severity] || 'var(--accent)' }, graphBranches)}
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Related Logs (${relatedLogs.length})</div></div>
          ${
            relatedLogs.length
              ? renderTable(
                  relatedLogs.map((l) => ({ time: new Date(l.createdAt).toLocaleString(), source: l.source, severity: l.severity, message: l.message })),
                  ['time', 'source', 'severity', 'message']
                )
              : '<div class="empty">No related logs linked to this alert.</div>'
          }
        </div>
      </div>
    </div>
  `;

  document.getElementById('dtlManageBtn').addEventListener('click', () => openAlertFlyout(a, () => renderAlertDetail(alertId)));
  document.querySelector('[data-back-alerts]').addEventListener('click', () => {
    alertViewState = { mode: 'list', alertId: null };
    renderSiemAlerts();
  });
  wireAlertRowActions(siemContent, { ack: 'dtl-ack', dismiss: 'dtl-dismiss', opencase: 'dtl-opencase' }, () => renderAlertDetail(alertId));
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------
function caseRowHtml(c) {
  return `
    <div class="list-row clickable" data-view-case="${c.id}">
      <div class="list-row-main">
        <div class="list-row-title">${escapeHtml(c.title)}${c.saved ? ' <span class="pin-dot" title="Saved - exempt from retention clear">&#128204;</span>' : ''}</div>
        <div class="list-row-sub">${c.assignedTo ? 'Assigned to ' + escapeHtml(c.assignedTo) : 'Unassigned'} &middot; updated ${timeAgo(c.updatedAt)}</div>
      </div>
      <div class="list-row-badges">${severityBadge(c.severity)}${statusBadge(c.status)}</div>
    </div>
  `;
}

// Defender/Sentinel-style incident quick-preview flyout: enough to triage
// without leaving the queue, with a button to open the full case page for
// deep investigation (timeline, OSINT lookup, playbook, report export).
function caseFlyoutHtml(c) {
  return `
    <div class="flyout-section">
      <div class="list-row-badges" style="margin-bottom:10px">${severityBadge(c.severity)}${statusBadge(c.status)}${c.saved ? badge('SAVED', 'badge-ok') : ''}${c.playbook ? badge('PLAYBOOK', 'badge-neutral') : ''}</div>
      <div class="flyout-actions">
        <button class="btn sm primary" data-fy-opencasepage="${c.id}">Open Full Case</button>
      </div>
    </div>
    <div class="flyout-section">
      <div class="flyout-section-title">Details</div>
      <dl class="flyout-kv">
        <dt>Assigned to</dt><dd>${escapeHtml(c.assignedTo || 'Unassigned')}</dd>
        <dt>Opened</dt><dd>${new Date(c.createdAt).toLocaleString()}</dd>
        <dt>Updated</dt><dd>${timeAgo(c.updatedAt)}</dd>
        <dt>Related alerts</dt><dd>${(c.relatedAlertIds || []).length}</dd>
      </dl>
    </div>
    <div class="flyout-section">
      <div class="flyout-section-title">Description</div>
      <div class="flyout-desc">${escapeHtml(c.description || 'No description yet.')}</div>
    </div>
    <div class="flyout-section">
      <div class="flyout-section-title">Latest Timeline Entry</div>
      <div class="flyout-desc">${
        (c.timeline || []).length
          ? escapeHtml(c.timeline[c.timeline.length - 1].note) + ` <span style="color:var(--muted)">(${timeAgo(c.timeline[c.timeline.length - 1].at)})</span>`
          : 'No timeline entries yet.'
      }</div>
    </div>
  `;
}

function openCaseFlyout(theCase) {
  openFlyout(theCase.title, caseFlyoutHtml(theCase));
  document.getElementById('flyoutBody').querySelector('[data-fy-opencasepage]').addEventListener('click', () => {
    closeFlyout();
    caseViewState = { mode: 'detail', caseId: theCase.id };
    renderSiemCases();
  });
}

async function renderSiemCases() {
  if (caseViewState.mode === 'detail' && caseViewState.caseId) {
    return renderCaseDetail(caseViewState.caseId);
  }

  siemContent.innerHTML = `
    <h1 class="page-title">Cases & Incidents</h1>
    <div class="page-sub">Click a case for a quick-preview side panel, or open it fully for investigation. Open items follow the retention policy unless saved; saved cases are kept indefinitely.</div>
    <div class="stat-ribbon" id="casesStatRibbon"></div>
    <div id="casesSevBar"></div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">New Case</div>
      </div>
      <div class="field-grid">
        <input class="field-input" id="newCaseTitle" placeholder="Title" />
        <select class="field-select" id="newCaseSeverity">${SEVERITIES.map((s) => `<option value="${s}">${humanize(s)}</option>`).join('')}</select>
        <button class="btn primary" id="createCaseBtn">Create Case</button>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">All Cases</div>
        <div class="toolbar"><button class="btn" id="refreshCasesBtn">Refresh</button></div>
      </div>
      <div id="casesList" class="loading"><span class="spinner"></span>Loading cases...</div>
    </div>
  `;

  document.getElementById('createCaseBtn').addEventListener('click', async () => {
    const title = document.getElementById('newCaseTitle').value.trim();
    if (!title) return;
    const severity = document.getElementById('newCaseSeverity').value;
    const newCase = await window.api.siem.createCase({ title, severity });
    caseViewState = { mode: 'detail', caseId: newCase.id };
    renderSiemCases();
  });
  document.getElementById('refreshCasesBtn').addEventListener('click', loadSiemCasesList);

  await loadSiemCasesList();
}

async function loadSiemCasesList() {
  const listEl = document.getElementById('casesList');
  const cases = await window.api.siem.listCases();

  const ribbon = document.getElementById('casesStatRibbon');
  const sevBarEl = document.getElementById('casesSevBar');
  if (ribbon) {
    const breakdown = {};
    for (const c of cases) if (c.status !== 'closed') breakdown[c.severity] = (breakdown[c.severity] || 0) + 1;
    ribbon.innerHTML = [
      ['Open', cases.filter((c) => c.status === 'open').length],
      ['In Progress', cases.filter((c) => c.status === 'in-progress').length],
      ['Closed', cases.filter((c) => c.status === 'closed').length],
      ['Saved', cases.filter((c) => c.saved).length],
    ]
      .map(([label, value]) => `<div class="stat-card"><div class="label">${escapeHtml(label)}</div><div class="value">${value}</div></div>`)
      .join('');
    if (sevBarEl) sevBarEl.innerHTML = severityBarHtml(breakdown);
  }

  if (!cases.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No cases yet.';
    return;
  }
  listEl.className = '';
  listEl.innerHTML = cases.map((c) => caseRowHtml(c)).join('');
  listEl.querySelectorAll('[data-view-case]').forEach((el) =>
    el.addEventListener('click', () => {
      const theCase = cases.find((c) => c.id === el.dataset.viewCase);
      if (theCase) openCaseFlyout(theCase);
    })
  );
}

// Canned response checklists, attachable to a case. Phases mirror the
// Containment / Eradication / Recovery structure the Incident Report PDF
// already uses, so a playbook worked through here reads the same way there.
const PLAYBOOK_TEMPLATES = {
  'phishing-response': {
    name: 'Phishing Response',
    steps: [
      { phase: 'Containment', text: 'Identify and quarantine the phishing email across all mailboxes' },
      { phase: 'Containment', text: 'Reset credentials for any user who entered them' },
      { phase: 'Containment', text: 'Block sender domain/IP and malicious URLs at the email gateway/firewall' },
      { phase: 'Eradication', text: 'Remove any dropped malware/macros from affected endpoints' },
      { phase: 'Eradication', text: 'Search mail logs for other recipients of the same campaign' },
      { phase: 'Recovery', text: 'Restore affected accounts with new credentials and MFA' },
      { phase: 'Recovery', text: 'Brief affected users and close out monitoring for recurrence' },
    ],
  },
  'malware-containment': {
    name: 'Malware Containment',
    steps: [
      { phase: 'Containment', text: 'Isolate affected host(s) from the network' },
      { phase: 'Containment', text: 'Preserve volatile evidence (memory, running processes) before remediation' },
      { phase: 'Eradication', text: 'Identify the malware family/IOC and remove persistence mechanisms' },
      { phase: 'Eradication', text: 'Patch or close the exploited vector' },
      { phase: 'Recovery', text: 'Reimage or restore the host from a known-clean backup' },
      { phase: 'Recovery', text: 'Monitor for reinfection and confirm the IOC is no longer present' },
    ],
  },
  'account-compromise': {
    name: 'Account Compromise',
    steps: [
      { phase: 'Containment', text: 'Force a password reset and revoke active sessions/tokens' },
      { phase: 'Containment', text: 'Enable or verify MFA on the affected account' },
      { phase: 'Eradication', text: 'Review account activity for unauthorized changes (forwarding rules, OAuth grants, new admins)' },
      { phase: 'Eradication', text: 'Revert any unauthorized changes found' },
      { phase: 'Recovery', text: 'Restore account access to the legitimate user' },
      { phase: 'Recovery', text: 'Review related accounts/systems for lateral movement' },
    ],
  },
};

function playbookChecklistHtml(playbook) {
  const phases = ['Containment', 'Eradication', 'Recovery'];
  const done = playbook.steps.filter((s) => s.done).length;
  return `
    <div class="status-msg">${escapeHtml(playbook.name)} &middot; ${done} / ${playbook.steps.length} steps complete</div>
    ${phases
      .map((phase) => {
        const steps = playbook.steps.map((s, i) => ({ ...s, i })).filter((s) => s.phase === phase);
        if (!steps.length) return '';
        return `
        <div class="playbook-phase">
          <div class="playbook-phase-title">${escapeHtml(phase)}</div>
          ${steps
            .map(
              (s) => `
            <label class="playbook-step ${s.done ? 'done' : ''}">
              <input type="checkbox" data-playbook-step="${s.i}" ${s.done ? 'checked' : ''} />
              <span>${escapeHtml(s.text)}</span>
            </label>`
            )
            .join('')}
        </div>`;
      })
      .join('')}
  `;
}

async function renderCaseDetail(caseId) {
  const [theCase, analysts, allAlerts] = await Promise.all([
    window.api.siem.listCases().then((all) => all.find((c) => c.id === caseId)),
    window.api.siem.listAnalysts(),
    window.api.siem.listAlerts(),
  ]);

  if (!theCase) {
    caseViewState = { mode: 'list', caseId: null };
    return renderSiemCases();
  }

  const analystOptions = ['<option value="">Unassigned</option>']
    .concat(analysts.map((a) => `<option value="${escapeHtml(a.name)}" ${theCase.assignedTo === a.name ? 'selected' : ''}>${escapeHtml(a.name)}</option>`))
    .join('');
  const statusOptions = ['open', 'in-progress', 'closed']
    .map((s) => `<option value="${s}" ${theCase.status === s ? 'selected' : ''}>${humanize(s)}</option>`)
    .join('');
  const severityOptions = SEVERITIES.map((s) => `<option value="${s}" ${theCase.severity === s ? 'selected' : ''}>${humanize(s)}</option>`).join('');

  const relatedAlerts = allAlerts.filter((a) => (theCase.relatedAlertIds || []).includes(a.id));
  const timelineText = (theCase.timeline || []).map((t) => t.note).join(' ');
  const entities = extractEntities(`${theCase.title} ${theCase.description || ''} ${theCase.pathInfo || ''} ${timelineText}`);
  const graphBranches = [
    ...relatedAlerts.map((a) => ({ label: a.title, sub: `Alert · ${humanize(a.severity)}`, glyph: '⚠', color: SEV_COLORS[a.severity] || 'var(--siem-accent)' })),
    ...entities.map((e) => ({ label: e.value, sub: humanize(e.type), glyph: ENTITY_GLYPHS[e.type] || '◆', color: 'var(--warn)' })),
  ];

  siemContent.innerHTML = `
    <div class="breadcrumb"><a data-back-cases>Cases &amp; Incidents</a><span>/</span><span>${escapeHtml(theCase.title)}</span></div>
    <button class="btn" id="backToCasesBtn">&larr; Back to Cases</button>
    <h1 class="page-title" style="margin-top:14px">${escapeHtml(theCase.title)}</h1>
    <div class="list-row-badges" style="margin-bottom:4px">${severityBadge(theCase.severity)}${statusBadge(theCase.status)}${theCase.saved ? badge('SAVED', 'badge-ok') : ''}${theCase.playbook ? badge('PLAYBOOK', 'badge-neutral') : ''}</div>
    <div class="page-sub">Opened ${new Date(theCase.createdAt).toLocaleString()} &middot; ${theCase.saved ? 'Saved (kept indefinitely)' : 'Auto-clears per retention policy unless saved'}</div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Case Details</div>
        <div class="toolbar">
          <button class="btn" id="exportIncidentReportBtn">Generate Incident Report (PDF)</button>
          <button class="btn ${theCase.saved ? 'primary' : ''}" id="togglePinBtn">${theCase.saved ? '&#128204; Saved' : 'Save (keep forever)'}</button>
          <button class="btn" id="deleteCaseBtn" style="color:var(--bad)">Delete</button>
        </div>
      </div>
      <div class="field-grid cols-2">
        <label class="field-label">Title<input class="field-input" id="caseTitle" value="${escapeHtml(theCase.title)}" /></label>
        <label class="field-label">Severity<select class="field-select" id="caseSeverity">${severityOptions}</select></label>
        <label class="field-label">Status<select class="field-select" id="caseStatus">${statusOptions}</select></label>
        <label class="field-label">Assigned To<select class="field-select" id="caseAssignee">${analystOptions}</select></label>
      </div>
      <label class="field-label block">Description<textarea class="field-textarea" id="caseDescription" rows="3">${escapeHtml(theCase.description || '')}</textarea></label>
      <label class="field-label block">Path of execution / attack / logs<textarea class="field-textarea" id="casePathInfo" rows="4" placeholder="File paths, command lines, IOCs, log excerpts...">${escapeHtml(theCase.pathInfo || '')}</textarea></label>
      <button class="btn primary" id="saveCaseBtn">Save Changes</button>
      <span id="caseSaveStatus" class="status-msg"></span>
    </div>

    <div class="detail-grid">
      <div class="detail-rail">
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Evidence</div></div>
          <dl class="flyout-kv">
            <dt>Related alerts</dt><dd>${relatedAlerts.length}</dd>
            <dt>Timeline entries</dt><dd>${(theCase.timeline || []).length}</dd>
            <dt>Updated</dt><dd>${timeAgo(theCase.updatedAt)}</dd>
          </dl>
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Entities</div></div>
          ${entityChipsHtml(entities)}
        </div>
      </div>
      <div class="detail-main">
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Investigation Graph</div></div>
          ${investigationGraphSvg({ label: theCase.title, glyph: '\u{1F4BC}', color: SEV_COLORS[theCase.severity] || 'var(--accent)' }, graphBranches)}
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Related Alerts (${relatedAlerts.length})</div></div>
          <div id="caseRelatedAlerts">${relatedAlerts.length ? relatedAlerts.map((a) => alertRowHtml(a)).join('') : '<div class="empty">No alerts linked to this case yet.</div>'}</div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Timeline</div></div>
      <div class="timeline">
        ${(theCase.timeline || [])
          .slice()
          .reverse()
          .map(
            (t) => `<div class="timeline-item"><div class="timeline-time">${new Date(t.at).toLocaleString()} &middot; ${escapeHtml(t.author)}</div><div>${escapeHtml(t.note)}</div></div>`
          )
          .join('')}
      </div>
      <div class="field-row" style="margin-top:12px">
        <input class="field-input" id="newNoteInput" placeholder="Add an investigation note..." style="flex:1" />
        <button class="btn" id="addNoteBtn">Add Note</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Playbook</div>
        ${theCase.playbook ? '<div class="toolbar"><button class="btn sm" id="clearPlaybookBtn">Remove Playbook</button></div>' : ''}
      </div>
      ${
        theCase.playbook
          ? playbookChecklistHtml(theCase.playbook)
          : `
        <div class="status-msg">Attach a canned response checklist to this case. Steps are grouped by Containment / Eradication / Recovery - the same structure used in the exported Incident Report.</div>
        <div class="field-grid">
          <select class="field-select" id="playbookSelect">${Object.entries(PLAYBOOK_TEMPLATES)
            .map(([k, v]) => `<option value="${k}">${escapeHtml(v.name)}</option>`)
            .join('')}</select>
          <button class="btn primary" id="attachPlaybookBtn">Attach Playbook</button>
        </div>`
      }
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Quick OSINT Lookup</div></div>
      <div class="status-msg">Run an OSINT tool against an IOC from this case without leaving the page. Results can be dropped straight into the timeline above. Keys are configured once on the OSINT Tools page.</div>
      <div class="field-grid cols-2">
        <select class="field-select" id="qoTool">
          <option value="virustotal-url">VirusTotal &middot; URL</option>
          <option value="virustotal-ip">VirusTotal &middot; IP</option>
          <option value="virustotal-domain">VirusTotal &middot; Domain</option>
          <option value="virustotal-hash">VirusTotal &middot; File Hash</option>
          <option value="abuseipdb">AbuseIPDB &middot; IP</option>
          <option value="urlscan">URLScan.io &middot; Domain Search</option>
          <option value="whois">WHOIS &middot; Domain</option>
        </select>
        <input class="field-input" id="qoValue" placeholder="IOC value (IP, domain, URL, hash...)" />
      </div>
      <button class="btn primary" id="qoRunBtn">Run Lookup</button>
      <div id="qoResult"></div>
    </div>
  `;

  document.getElementById('backToCasesBtn').addEventListener('click', () => {
    caseViewState = { mode: 'list', caseId: null };
    renderSiemCases();
  });

  document.getElementById('exportIncidentReportBtn').addEventListener('click', async (e) => {
    const btn = e.target;
    btn.disabled = true;
    const original = btn.textContent;
    btn.textContent = 'Generating...';
    try {
      const result = await window.api.siem.exportIncidentReport(caseId);
      await window.api.openReport(result.name);
    } catch (err) {
      alert(err.message || String(err));
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  });

  document.getElementById('togglePinBtn').addEventListener('click', async () => {
    await window.api.siem.updateCase(caseId, { saved: !theCase.saved });
    renderCaseDetail(caseId);
  });

  document.getElementById('deleteCaseBtn').addEventListener('click', async () => {
    if (!confirm('Delete this case permanently?')) return;
    await window.api.siem.deleteCase(caseId);
    caseViewState = { mode: 'list', caseId: null };
    renderSiemCases();
  });

  document.getElementById('saveCaseBtn').addEventListener('click', async () => {
    const patch = {
      title: document.getElementById('caseTitle').value.trim() || theCase.title,
      severity: document.getElementById('caseSeverity').value,
      status: document.getElementById('caseStatus').value,
      assignedTo: document.getElementById('caseAssignee').value || null,
      description: document.getElementById('caseDescription').value,
      pathInfo: document.getElementById('casePathInfo').value,
    };
    await window.api.siem.updateCase(caseId, patch);
    document.getElementById('caseSaveStatus').textContent = 'Saved.';
    setTimeout(() => {
      const el = document.getElementById('caseSaveStatus');
      if (el) el.textContent = '';
    }, 2000);
  });

  if (document.getElementById('attachPlaybookBtn')) {
    document.getElementById('attachPlaybookBtn').addEventListener('click', async () => {
      const templateId = document.getElementById('playbookSelect').value;
      const template = PLAYBOOK_TEMPLATES[templateId];
      const playbook = { templateId, name: template.name, steps: template.steps.map((s) => ({ ...s, done: false })) };
      await window.api.siem.updateCase(caseId, { playbook });
      await window.api.siem.addCaseNote(caseId, `Attached playbook: ${template.name}`, 'system');
      renderCaseDetail(caseId);
    });
  }
  if (document.getElementById('clearPlaybookBtn')) {
    document.getElementById('clearPlaybookBtn').addEventListener('click', async () => {
      if (!confirm('Remove this playbook from the case?')) return;
      await window.api.siem.updateCase(caseId, { playbook: null });
      renderCaseDetail(caseId);
    });
  }
  document.querySelectorAll('[data-playbook-step]').forEach((cb) =>
    cb.addEventListener('change', async () => {
      const idx = Number(cb.dataset.playbookStep);
      const steps = theCase.playbook.steps.map((s, i) => (i === idx ? { ...s, done: cb.checked } : s));
      await window.api.siem.updateCase(caseId, { playbook: { ...theCase.playbook, steps } });
      renderCaseDetail(caseId);
    })
  );

  document.getElementById('addNoteBtn').addEventListener('click', async () => {
    const input = document.getElementById('newNoteInput');
    const note = input.value.trim();
    if (!note) return;
    await window.api.siem.addCaseNote(caseId, note, 'analyst');
    renderCaseDetail(caseId);
  });

  document.getElementById('qoRunBtn').addEventListener('click', async () => {
    const tool = document.getElementById('qoTool').value;
    const value = document.getElementById('qoValue').value.trim();
    const resultEl = document.getElementById('qoResult');
    if (!value) {
      resultEl.innerHTML = `<span style="color:var(--bad)">Enter a value to look up.</span>`;
      return;
    }
    const btn = document.getElementById('qoRunBtn');
    btn.disabled = true;
    resultEl.innerHTML = '<div class="loading"><span class="spinner"></span>Working...</div>';
    try {
      let data;
      let label;
      if (tool.startsWith('virustotal-')) {
        const kind = tool.split('-')[1];
        data = await window.api.siem.osint.virustotal(kind, value);
        label = `VirusTotal (${kind})`;
      } else if (tool === 'abuseipdb') {
        data = await window.api.siem.osint.abuseipdb(value);
        label = 'AbuseIPDB';
      } else if (tool === 'urlscan') {
        data = await window.api.siem.osint.urlscanSearch(value);
        label = 'URLScan.io search';
      } else if (tool === 'whois') {
        data = await window.api.siem.osint.whois(value);
        label = 'WHOIS';
      }
      resultEl.innerHTML = renderNode(data) + `<button class="btn sm" data-addtotimeline>Add to Timeline</button>`;
      resultEl.querySelector('[data-addtotimeline]').addEventListener('click', async () => {
        const note = `${label} lookup on "${value}":\n${JSON.stringify(data, null, 2).slice(0, 1500)}`;
        await window.api.siem.addCaseNote(caseId, note, 'OSINT');
        renderCaseDetail(caseId);
      });
    } catch (err) {
      resultEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      btn.disabled = false;
    }
  });
}

// ---------------------------------------------------------------------------
// Analysts
// ---------------------------------------------------------------------------
async function renderSiemAnalysts() {
  siemContent.innerHTML = `
    <h1 class="page-title">Analysts</h1>
    <div class="page-sub">Local profiles used for case assignment. No passwords - this is a single-machine, local-only list.</div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Add Analyst</div></div>
      <div class="field-grid">
        <input class="field-input" id="newAnalystName" placeholder="Name" />
        <input class="field-input" id="newAnalystRole" placeholder="Role (optional)" />
        <button class="btn primary" id="addAnalystBtn">Add</button>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Analysts</div></div>
      <div id="analystsList" class="loading"><span class="spinner"></span>Loading...</div>
    </div>
  `;

  document.getElementById('addAnalystBtn').addEventListener('click', async () => {
    const name = document.getElementById('newAnalystName').value.trim();
    if (!name) return;
    const role = document.getElementById('newAnalystRole').value.trim();
    await window.api.siem.createAnalyst({ name, role });
    loadAnalystsList();
  });

  await loadAnalystsList();
}

async function loadAnalystsList() {
  const listEl = document.getElementById('analystsList');
  const analysts = await window.api.siem.listAnalysts();
  if (!analysts.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No analysts added yet.';
    return;
  }
  listEl.className = '';
  listEl.innerHTML = analysts
    .map(
      (a) => `
      <div class="report-row">
        <span class="report-name">${escapeHtml(a.name)}</span>
        <span class="report-meta">${escapeHtml(a.role || '')}</span>
        <button class="btn sm" data-del="${a.id}">Remove</button>
      </div>`
    )
    .join('');
  listEl.querySelectorAll('[data-del]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      await window.api.siem.deleteAnalyst(btn.dataset.del);
      loadAnalystsList();
    })
  );
}

// ---------------------------------------------------------------------------
// MITRE ATT&CK module
// ---------------------------------------------------------------------------
const ATTCK_TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
  'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access',
  'Discovery', 'Lateral Movement', 'Collection', 'Command and Control',
  'Exfiltration', 'Impact',
];

async function renderSiemMitre() {
  siemContent.innerHTML = `
    <h1 class="page-title">MITRE ATT&amp;CK</h1>
    <div class="page-sub">Tactic coverage across your current alerts and cases.</div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Tactics Matrix</div></div>
      <div class="attck-grid" id="attckGrid"><div class="loading"><span class="spinner"></span>Loading...</div></div>
      <div class="status-msg" style="margin-top:14px">
        Automatic technique tagging (mapping an alert's IOCs/behavior to a specific ATT&amp;CK technique ID) is
        <strong>coming soon</strong> &mdash; this view currently tracks only the <code>technique</code> tag on alerts/cases you add yourself.
        Once the AI Triage Assistant integration lands, it will be able to suggest a tactic/technique for a new alert,
        but only a human analyst can confirm it.
      </div>
    </div>
  `;

  const [alerts, cases] = await Promise.all([window.api.siem.listAlerts(), window.api.siem.listCases()]);
  const items = [...alerts, ...cases];
  const grid = document.getElementById('attckGrid');
  grid.innerHTML = ATTCK_TACTICS.map((tactic) => {
    const count = items.filter((i) => (i.tactic || '').toLowerCase() === tactic.toLowerCase()).length;
    return `
      <div class="attck-tactic">
        <div class="at-name">${escapeHtml(tactic)}</div>
        <div class="at-count">${count}</div>
        <div class="at-sub">tagged item${count === 1 ? '' : 's'}</div>
      </div>
    `;
  }).join('');
}

// ---------------------------------------------------------------------------
// OSINT Tools
// ---------------------------------------------------------------------------
async function runOsintAction({ buttonId, resultId, source, fn }) {
  const btn = document.getElementById(buttonId);
  const resultEl = document.getElementById(resultId);
  btn.disabled = true;
  resultEl.innerHTML = '<div class="loading"><span class="spinner"></span>Working...</div>';
  try {
    const data = await fn();
    resultEl.innerHTML = renderNode(data) + `<button class="btn sm" data-addlog>Add to Logs</button>`;
    const addBtn = resultEl.querySelector('[data-addlog]');
    addBtn.addEventListener('click', async () => {
      await window.api.siem.osint.addLogFromResult({ source, severity: 'info', message: JSON.stringify(data).slice(0, 200), raw: data });
      addBtn.textContent = 'Added to Logs';
      addBtn.disabled = true;
    });
  } catch (err) {
    resultEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
  } finally {
    btn.disabled = false;
  }
}

async function renderSiemOsint() {
  siemContent.innerHTML = `
    <h1 class="page-title">OSINT Tools</h1>
    <div class="page-sub">Bring your own API key where one is needed &mdash; keys are encrypted at rest and never leave this machine except to call that service directly. Several of these tools need no key at all.</div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">VirusTotal</div></div>
      <div class="status-msg">Free API key at <a class="link" data-ext="https://www.virustotal.com/gui/join-us">virustotal.com</a>.</div>
      <div class="field-row"><input class="field-input" id="vtKey" type="password" placeholder="VirusTotal API Key" style="flex:1" /><button class="btn" id="vtSaveBtn">Save Key</button></div>
      <div class="field-grid cols-2">
        <select class="field-select" id="vtKind"><option value="url">URL</option><option value="ip">IP Address</option><option value="domain">Domain</option><option value="hash">File Hash</option></select>
        <input class="field-input" id="vtValue" placeholder="Value to look up" />
        <button class="btn primary" id="vtRunBtn">Lookup</button>
      </div>
      <div id="vtResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">AbuseIPDB</div></div>
      <div class="status-msg">Free API key at <a class="link" data-ext="https://www.abuseipdb.com/account/api">abuseipdb.com</a>.</div>
      <div class="field-row"><input class="field-input" id="abKey" type="password" placeholder="AbuseIPDB API Key" style="flex:1" /><button class="btn" id="abSaveBtn">Save Key</button></div>
      <div class="field-row"><input class="field-input" id="abIp" placeholder="IP address" style="flex:1" /><button class="btn primary" id="abRunBtn">Check IP</button></div>
      <div id="abResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">URLScan.io</div></div>
      <div class="status-msg">Searching recent scans is free &amp; keyless. Submitting a new scan needs a free key from <a class="link" data-ext="https://urlscan.io/user/signup">urlscan.io</a>.</div>
      <div class="field-row"><input class="field-input" id="usDomain" placeholder="Domain (e.g. example.com)" style="flex:1" /><button class="btn primary" id="usSearchBtn">Search Recent Scans</button></div>
      <div id="usSearchResult"></div>
      <div class="subheading">Submit a new scan (needs API key)</div>
      <div class="field-row"><input class="field-input" id="usKey" type="password" placeholder="URLScan.io API Key" style="flex:1" /><button class="btn" id="usSaveBtn">Save Key</button></div>
      <div class="field-row"><input class="field-input" id="usUrl" placeholder="https://..." style="flex:1" /><button class="btn" id="usSubmitBtn">Submit Scan</button></div>
      <div id="usSubmitResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">APIVoid (URLVoid)</div></div>
      <div class="status-msg">Free trial credits at <a class="link" data-ext="https://www.apivoid.com/">apivoid.com</a> (URLVoid is now part of APIVoid).</div>
      <div class="field-row"><input class="field-input" id="avKey" type="password" placeholder="APIVoid API Key" style="flex:1" /><button class="btn" id="avSaveBtn">Save Key</button></div>
      <div class="field-row"><input class="field-input" id="avIp" placeholder="IP address" style="flex:1" /><button class="btn primary" id="avRunBtn">Check IP Reputation</button></div>
      <div id="avResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">HaveIBeenPwned</div></div>
      <div class="status-msg">Breach search needs a paid key (<a class="link" data-ext="https://haveibeenpwned.com/API/Key">haveibeenpwned.com/API/Key</a>). Password check is free &amp; keyless &mdash; it uses k-anonymity, so only a 5-character hash prefix ever leaves this machine, never the password itself.</div>
      <div class="field-row"><input class="field-input" id="hibpKey" type="password" placeholder="HIBP API Key (paid)" style="flex:1" /><button class="btn" id="hibpSaveBtn">Save Key</button></div>
      <div class="field-row"><input class="field-input" id="hibpEmail" placeholder="Email address" style="flex:1" /><button class="btn" id="hibpBreachBtn">Check Breaches</button></div>
      <div id="hibpBreachResult"></div>
      <div class="subheading">Check a password (free, no key)</div>
      <div class="field-row"><input class="field-input" id="hibpPass" type="password" placeholder="Password to check" style="flex:1" /><button class="btn primary" id="hibpPassBtn">Check Password</button></div>
      <div id="hibpPassResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">WHOIS / RDAP</div></div>
      <div class="status-msg">Free &amp; keyless domain registration lookup via the RDAP protocol.</div>
      <div class="field-row"><input class="field-input" id="whoisDomain" placeholder="Domain (e.g. example.com)" style="flex:1" /><button class="btn primary" id="whoisRunBtn">Lookup</button></div>
      <div id="whoisResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">QR Code Tools</div></div>
      <div class="status-msg">Free &amp; keyless, via goqr.me.</div>
      <div class="field-row"><input class="field-input" id="qrGenData" placeholder="Text or URL to encode" style="flex:1" /><button class="btn primary" id="qrGenBtn">Generate</button></div>
      <div id="qrGenResult"></div>
      <div class="subheading">Decode a QR code from an image URL</div>
      <div class="field-row"><input class="field-input" id="qrDecodeUrl" placeholder="Image URL containing a QR code" style="flex:1" /><button class="btn" id="qrDecodeBtn">Decode</button></div>
      <div id="qrDecodeResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Site Screenshot</div></div>
      <div class="status-msg">Free &amp; keyless embed (thum.io) &mdash; just an image, like an embedded video thumbnail.</div>
      <div class="field-row"><input class="field-input" id="shotUrl" placeholder="https://..." style="flex:1" /><button class="btn primary" id="shotRunBtn">Capture</button></div>
      <div id="shotResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">CyberCheck360 Sandbox</div></div>
      <div class="status-msg">Free plan API key at <a class="link" data-ext="https://cybercheck360.com/url-sandbox/">cybercheck360.com</a>.</div>
      <div class="field-row"><input class="field-input" id="ccKey" type="password" placeholder="CyberCheck360 API Key" style="flex:1" /><button class="btn" id="ccSaveBtn">Save Key</button></div>
      <div class="field-row"><input class="field-input" id="ccUrl" placeholder="https://..." style="flex:1" /><button class="btn primary" id="ccRunBtn">Scan URL</button></div>
      <div id="ccResult"></div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">TinEye &amp; Browserling</div></div>
      <div class="status-msg">Neither has a free public API &mdash; both open directly in your browser.</div>
      <div class="field-row">
        <input class="field-input" id="tineyeUrl" placeholder="Image URL to reverse-search" style="flex:1" />
        <button class="btn" id="tineyeBtn">Search in TinEye</button>
      </div>
      <div class="field-row">
        <span class="status-msg">Disposable remote browser for testing a URL across OS/browser combos.</span>
        <button class="btn" id="browserlingBtn">Open Browserling</button>
      </div>
    </div>
  `;

  wireOsintPage();
}

function wireOsintPage() {
  siemContent.querySelectorAll('[data-ext]').forEach((el) => el.addEventListener('click', () => window.api.openExternal(el.dataset.ext)));

  document.getElementById('vtSaveBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('vtKey').value.trim();
    if (!apiKey) return;
    await window.api.siem.osint.saveKey({ tool: 'virustotal', label: 'VirusTotal', apiKey });
    document.getElementById('vtResult').innerHTML = '<div class="status-msg">Key saved and encrypted locally.</div>';
  });
  document.getElementById('vtRunBtn').addEventListener('click', () => {
    const kind = document.getElementById('vtKind').value;
    const value = document.getElementById('vtValue').value.trim();
    if (!value) return;
    runOsintAction({ buttonId: 'vtRunBtn', resultId: 'vtResult', source: 'virustotal', fn: () => window.api.siem.osint.virustotal(kind, value) });
  });

  document.getElementById('abSaveBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('abKey').value.trim();
    if (!apiKey) return;
    await window.api.siem.osint.saveKey({ tool: 'abuseipdb', label: 'AbuseIPDB', apiKey });
    document.getElementById('abResult').innerHTML = '<div class="status-msg">Key saved and encrypted locally.</div>';
  });
  document.getElementById('abRunBtn').addEventListener('click', () => {
    const ip = document.getElementById('abIp').value.trim();
    if (!ip) return;
    runOsintAction({ buttonId: 'abRunBtn', resultId: 'abResult', source: 'abuseipdb', fn: () => window.api.siem.osint.abuseipdb(ip) });
  });

  document.getElementById('usSearchBtn').addEventListener('click', () => {
    const domain = document.getElementById('usDomain').value.trim();
    if (!domain) return;
    runOsintAction({ buttonId: 'usSearchBtn', resultId: 'usSearchResult', source: 'urlscan', fn: () => window.api.siem.osint.urlscanSearch(domain) });
  });
  document.getElementById('usSaveBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('usKey').value.trim();
    if (!apiKey) return;
    await window.api.siem.osint.saveKey({ tool: 'urlscan', label: 'URLScan.io', apiKey });
    document.getElementById('usSubmitResult').innerHTML = '<div class="status-msg">Key saved and encrypted locally.</div>';
  });
  document.getElementById('usSubmitBtn').addEventListener('click', () => {
    const url = document.getElementById('usUrl').value.trim();
    if (!url) return;
    runOsintAction({ buttonId: 'usSubmitBtn', resultId: 'usSubmitResult', source: 'urlscan', fn: () => window.api.siem.osint.urlscanSubmit(url) });
  });

  document.getElementById('avSaveBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('avKey').value.trim();
    if (!apiKey) return;
    await window.api.siem.osint.saveKey({ tool: 'apivoid', label: 'APIVoid', apiKey });
    document.getElementById('avResult').innerHTML = '<div class="status-msg">Key saved and encrypted locally.</div>';
  });
  document.getElementById('avRunBtn').addEventListener('click', () => {
    const ip = document.getElementById('avIp').value.trim();
    if (!ip) return;
    runOsintAction({ buttonId: 'avRunBtn', resultId: 'avResult', source: 'apivoid', fn: () => window.api.siem.osint.apivoid(ip) });
  });

  document.getElementById('hibpSaveBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('hibpKey').value.trim();
    if (!apiKey) return;
    await window.api.siem.osint.saveKey({ tool: 'hibp', label: 'HaveIBeenPwned', apiKey });
    document.getElementById('hibpBreachResult').innerHTML = '<div class="status-msg">Key saved and encrypted locally.</div>';
  });
  document.getElementById('hibpBreachBtn').addEventListener('click', () => {
    const email = document.getElementById('hibpEmail').value.trim();
    if (!email) return;
    runOsintAction({ buttonId: 'hibpBreachBtn', resultId: 'hibpBreachResult', source: 'hibp-breach', fn: () => window.api.siem.osint.hibpBreach(email) });
  });
  document.getElementById('hibpPassBtn').addEventListener('click', () => {
    const password = document.getElementById('hibpPass').value;
    if (!password) return;
    runOsintAction({ buttonId: 'hibpPassBtn', resultId: 'hibpPassResult', source: 'hibp-password', fn: () => window.api.siem.osint.hibpPassword(password) });
  });

  document.getElementById('whoisRunBtn').addEventListener('click', () => {
    const domain = document.getElementById('whoisDomain').value.trim();
    if (!domain) return;
    runOsintAction({ buttonId: 'whoisRunBtn', resultId: 'whoisResult', source: 'whois', fn: () => window.api.siem.osint.whois(domain) });
  });

  document.getElementById('qrGenBtn').addEventListener('click', () => {
    const data = document.getElementById('qrGenData').value.trim();
    if (!data) return;
    const url = `https://api.qrserver.com/v1/create-qr-code/?size=240x240&data=${encodeURIComponent(data)}`;
    document.getElementById('qrGenResult').innerHTML = `<img src="${url}" alt="QR code" style="border-radius:8px;margin-top:8px" />`;
  });
  document.getElementById('qrDecodeBtn').addEventListener('click', () => {
    const imageUrl = document.getElementById('qrDecodeUrl').value.trim();
    if (!imageUrl) return;
    runOsintAction({ buttonId: 'qrDecodeBtn', resultId: 'qrDecodeResult', source: 'qr-decode', fn: () => window.api.siem.osint.qrDecode(imageUrl) });
  });

  document.getElementById('shotRunBtn').addEventListener('click', () => {
    const url = document.getElementById('shotUrl').value.trim();
    if (!url) return;
    const safe = url.startsWith('http') ? url : `https://${url}`;
    document.getElementById('shotResult').innerHTML = `<img src="https://image.thum.io/get/width/900/noanimate/${encodeURIComponent(safe)}" alt="Site screenshot" style="max-width:100%;border-radius:8px;margin-top:8px;border:1px solid var(--border)" />`;
  });

  document.getElementById('ccSaveBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('ccKey').value.trim();
    if (!apiKey) return;
    await window.api.siem.osint.saveKey({ tool: 'cybercheck360', label: 'CyberCheck360', apiKey });
    document.getElementById('ccResult').innerHTML = '<div class="status-msg">Key saved and encrypted locally.</div>';
  });
  document.getElementById('ccRunBtn').addEventListener('click', () => {
    const url = document.getElementById('ccUrl').value.trim();
    if (!url) return;
    runOsintAction({ buttonId: 'ccRunBtn', resultId: 'ccResult', source: 'cybercheck360', fn: () => window.api.siem.osint.cybercheck360(url) });
  });

  document.getElementById('tineyeBtn').addEventListener('click', () => {
    const url = document.getElementById('tineyeUrl').value.trim();
    if (!url) return;
    window.api.openExternal(`https://tineye.com/search?url=${encodeURIComponent(url)}`);
  });
  document.getElementById('browserlingBtn').addEventListener('click', () => window.api.openExternal('https://www.browserling.com/'));
}

// ---------------------------------------------------------------------------
// Public Threat Intel (free, keyless feeds)
// ---------------------------------------------------------------------------
const THREAT_INTEL_SOURCES = [
  { key: 'cisakev', label: 'CISA Known Exploited Vulnerabilities', cols: ['cveID', 'vendorProject', 'product', 'dateAdded', 'ransomwareUse'], article: true, category: 'Vulnerabilities (CVEs)' },
  { key: 'thehackernews', label: 'The Hacker News', cols: ['title', 'createdAt'], article: true, category: 'Industry & Geopolitical News' },
  { key: 'geopolitics', label: 'Geopolitical News (GDELT)', cols: ['title', 'domain', 'sourcecountry', 'seendate'], article: true, category: 'Industry & Geopolitical News' },
];

const TI_CATEGORIES = ['Vulnerabilities (CVEs)', 'Industry & Geopolitical News'];

function tiFmtDate(v) {
  if (!v) return '';
  if (/^\d{8}T\d{6}Z$/.test(v)) {
    const iso = `${v.slice(0, 4)}-${v.slice(4, 6)}-${v.slice(6, 8)}T${v.slice(9, 11)}:${v.slice(11, 13)}:${v.slice(13, 15)}Z`;
    const d = new Date(iso);
    return isNaN(d) ? v : d.toLocaleString();
  }
  const d = new Date(v);
  return isNaN(d) ? v : d.toLocaleString();
}

function tiArticleList(items) {
  if (!items.length) return '<div class="empty">No items returned.</div>';
  return `<div class="ti-article-list">${items
    .map((item) => {
      const title = item.title || item.cveID || 'Untitled';
      const meta = [];
      if (item.vendorProject) meta.push(escapeHtml(item.vendorProject));
      if (item.ransomwareUse && item.ransomwareUse !== 'Unknown') meta.push(`Ransomware use: ${escapeHtml(item.ransomwareUse)}`);
      if (item.domain) meta.push(escapeHtml(item.domain));
      if (item.sourcecountry) meta.push(escapeHtml(item.sourcecountry));
      if (item.points !== undefined) meta.push(`${item.points} pts`);
      const dateStr = tiFmtDate(item.seendate || item.dateAdded || item.createdAt);
      if (dateStr) meta.push(escapeHtml(dateStr));
      return `
      <div class="ti-article">
        <div class="ti-article-body">
          <div class="ti-article-title">${escapeHtml(title)}</div>
          <div class="ti-article-meta">${meta.join(' &middot; ')}</div>
        </div>
        ${item.url ? `<button class="btn sm" data-ti-open="${escapeHtml(item.url)}" data-ti-open-title="${escapeHtml(title)}">Read Article</button>` : ''}
      </div>`;
    })
    .join('')}</div>`;
}

async function renderSiemThreatIntel() {
  const cache = {};
  const grouped = TI_CATEGORIES.map((cat) => ({ cat, sources: THREAT_INTEL_SOURCES.filter((s) => s.category === cat) }));

  siemContent.innerHTML = `
    <h1 class="page-title">Public Threat Intel</h1>
    <div class="page-sub">Free, fully keyless public feeds, auto-fetched on open &mdash; read an article in a collapsible side panel via <b>Read Article</b> without leaving the page, or pull a feed into Logs to drive the alert pipeline.</div>
    ${grouped
      .map(
        ({ cat, sources }) => `
      <details class="ti-category" open>
        <summary>${escapeHtml(cat)}</summary>
        ${sources
          .map(
            (s) => `
          <div class="panel">
            <div class="panel-header">
              <div class="panel-title">${escapeHtml(s.label)}</div>
              <div class="toolbar">
                <button class="btn" data-ti-refresh="${s.key}">Refresh</button>
                <button class="btn" data-ti-pull="${s.key}">Pull into Logs</button>
                <button class="btn" data-ti-export="${s.key}">Export JSON</button>
              </div>
            </div>
            <div id="ti-${s.key}" class="loading"><span class="spinner"></span>Fetching latest...</div>
          </div>
        `
          )
          .join('')}
      </details>
    `
      )
      .join('')}
  `;

  async function loadSource(key) {
    const source = THREAT_INTEL_SOURCES.find((s) => s.key === key);
    const el = document.getElementById(`ti-${key}`);
    el.className = 'loading';
    el.innerHTML = '<span class="spinner"></span>Fetching latest...';
    try {
      const items = await window.api.siem.threatintel.fetch(key);
      cache[key] = items;
      el.className = '';
      el.innerHTML = source.article ? tiArticleList(items) : items.length ? renderTable(items, source.cols) : '<div class="empty">No items returned.</div>';
      el.querySelectorAll('[data-ti-open]').forEach((btn) =>
        btn.addEventListener('click', () => openArticleDrawer(btn.dataset.tiOpen, btn.dataset.tiOpenTitle))
      );
    } catch (e) {
      el.className = 'error-box';
      el.textContent = e.message || String(e);
    }
  }

  siemContent.querySelectorAll('[data-ext]').forEach((el) => el.addEventListener('click', () => window.api.openExternal(el.dataset.ext)));

  siemContent.querySelectorAll('[data-ti-refresh]').forEach((btn) =>
    btn.addEventListener('click', () => loadSource(btn.dataset.tiRefresh))
  );

  siemContent.querySelectorAll('[data-ti-pull]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      const key = btn.dataset.tiPull;
      btn.disabled = true;
      const original = btn.textContent;
      try {
        const inserted = await window.api.siem.threatintel.pull(key);
        btn.textContent = `Pulled ${inserted.length}`;
        setTimeout(() => (btn.textContent = original), 2500);
      } catch (e) {
        alert(e.message || String(e));
      } finally {
        btn.disabled = false;
      }
    })
  );

  siemContent.querySelectorAll('[data-ti-export]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      const key = btn.dataset.tiExport;
      const items = cache[key] || (await window.api.siem.threatintel.fetch(key));
      cache[key] = items;
      const result = await window.api.exportReport(`threat-intel-${key}`, items, 'json', 'siem');
      await window.api.openReport(result.name);
    })
  );

  // Auto-fetch every source as soon as the page opens, instead of waiting for
  // a manual "Load" click per feed.
  THREAT_INTEL_SOURCES.forEach((s) => loadSource(s.key));
}

// ---------------------------------------------------------------------------
// Connections (integrations + API key vault)
// ---------------------------------------------------------------------------
const COMING_SOON = [
  ['Azure & Windows Environment', 'Cloud hosting of the SIEM and Azure log sources', 'https://learn.microsoft.com/azure/azure-monitor/'],
];
const SIEM_AI_IDEAS = [
  ['Context-aware SOC copilot', 'Read selected local alerts, cases and logs to answer analyst questions with citations.'],
  ['Natural-language investigation', 'Turn plain-language questions into saved searches across local telemetry.'],
  ['AI alert summaries', 'Create concise summaries with evidence, uncertainty and recommended checks.'],
  ['Alert triage suggestions', 'Suggest severity and disposition with a human approval step.'],
  ['Cross-source alert correlation', 'Find related events across connected integrations and local logs.'],
  ['Case timeline synthesis', 'Build a sourced incident timeline from alerts, logs and analyst notes.'],
  ['IOC extraction', 'Extract domains, IPs, URLs, hashes and emails from case artifacts.'],
  ['OSINT enrichment bundles', 'Run selected public lookups for an IOC and combine results locally.'],
  ['Source citations for AI answers', 'Link every AI claim to the exact local event or public source.'],
  ['Local model provider support', 'Connect Ollama or another OpenAI-compatible local inference endpoint.'],
  ['Local embeddings and search', 'Semantic search over cases, logs and notes without cloud indexing.'],
  ['Private retrieval augmented chat', 'Retrieve only analyst-selected local records for a question.'],
  ['AI detection rule drafts', 'Propose rules from example logs and explain their matching behavior.'],
  ['Rule testing and replay', 'Replay saved logs against draft rules before enabling them.'],
  ['Detection coverage mapping', 'Map enabled detections and observed events to MITRE ATT&CK.'],
  ['Threat report to detection', 'Draft local rules from a selected public advisory or vendor report.'],
  ['AI-assisted hunt builder', 'Translate a hunt question into filters, query logic and an explanation.'],
  ['IOC relationship graph', 'Explore linked infrastructure, certificates, domains and indicators.'],
  ['Entity resolution', 'Suggest when different indicators or names may describe one entity.'],
  ['WHOIS and RDAP history', 'Track registration and registrar changes for investigated domains.'],
  ['Passive DNS connectors', 'Bring in historical DNS observations from a configured provider.'],
  ['Certificate transparency search', 'Discover certificates and related hostnames for an investigation.'],
  ['URL screenshot and detonation links', 'Open safe, isolated analysis services selected by the analyst.'],
  ['Public breach and leak monitoring', 'Check approved public sources for exposure signals and citations.'],
  ['Threat actor profile cards', 'Summarize sourced aliases, behaviors, campaigns and confidence.'],
  ['Ransomware campaign tracker', 'Connect public disclosures, exploited vulnerabilities and indicators.'],
  ['Advisory change tracking', 'Highlight meaningful changes in CISA KEV and vendor advisories.'],
  ['Feed deduplication and clustering', 'Group repeated stories and indicators across subscribed OSINT feeds.'],
  ['AI relevance ranking', 'Prioritize OSINT items using the organization’s local assets and interests.'],
  ['Analyst watchlists', 'Track selected indicators, actors, products and vulnerability families.'],
  ['Custom RSS and Atom feeds', 'Add keyless public feeds to the local threat intelligence workspace.'],
  ['STIX and TAXII support', 'Import and export structured threat intelligence from configured servers.'],
  ['MISP connector', 'Sync selected events and attributes with a self-hosted MISP instance.'],
  ['OpenCTI connector', 'Enrich investigations from a self-hosted OpenCTI knowledge graph.'],
  ['Sigma rule import', 'Import community Sigma rules and map supported fields to local sources.'],
  ['Syslog and CEF ingestion', 'Receive common security event formats through an optional local collector.'],
  ['Windows event subscriptions', 'Ingest selected Windows event channels with source and retention controls.'],
  ['Endpoint inventory snapshots', 'Track local device and software inventory for investigation context.'],
  ['YARA scan handoff', 'Create a reviewable YARA scan task for analyst-selected files or folders.'],
  ['Honey Nest activity analytics', 'Chart token activity, trigger patterns and outcomes as integrations mature.'],
  ['Honey Nest placement planner', 'Suggest decoy placement based on analyst-entered network zones and roles.'],
  ['Playbook recommendations', 'Suggest a response checklist based on evidence while leaving actions to analysts.'],
  ['Safe response action proposals', 'Prepare reversible response steps for explicit analyst review and approval.'],
  ['Local audit trail', 'Record searches, exports, AI prompts and approved changes on the device.'],
  ['Evidence integrity manifests', 'Hash exported evidence and create a verifiable local manifest.'],
  ['Encrypted case evidence vault', 'Attach artifacts to cases with local encryption and retention controls.'],
  ['Portable encrypted backups', 'Back up SIEM data and configuration to an analyst-selected encrypted archive.'],
  ['Integration health diagnostics', 'Explain connector failures, permissions needed and last successful collection.'],
  ['AI-generated incident reports', 'Draft sourced reports with confidence notes and analyst-editable conclusions.'],
  ['AI hunt prompt library', 'Create reusable investigation prompts for common local SOC workflows.'],
];

function renderSiemAiRoadmap() {
  siemContent.innerHTML = `
    <div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> CONFIGURE</div>
    <h1 class="page-title">Feature Lab</h1>
    <div class="page-sub">A clear split between workflows you can use in this build and ideas planned for future development.</div>
    <div class="siem-feature-section"><div><h2>Working in this build</h2><p>Local SIEM workflows available now</p></div><span class="badge badge-ok">AVAILABLE</span></div>
    <div class="siem-feature-grid" id="siemAvailableFeatures">
      ${[
        ['Threat Center', 'Review local signal flow, severity and recent investigations.', 'overview'],
        ['Detection Queue', 'Filter, acknowledge, dismiss and promote alerts into cases.', 'alerts'],
        ['Case workflow', 'Assign analysts, track status, add notes and export reports.', 'cases'],
        ['Search & Hunt', 'Search locally collected events and promote evidence to alerts.', 'logs'],
        ['OSINT feeds', 'Review The Hacker News, CISA KEV and geopolitical headlines.', 'threatintel'],
        ['Honey Nest', 'Manage canary tokens and review locally recorded triggers.', 'deception'],
        ['Detection rules', 'Create and manage local rules that process incoming events.', 'rules'],
        ['MITRE coverage', 'Review tactic coverage from your current alerts and cases.', 'mitre'],
        ['Integrations', 'Configure connectors and encrypted local credentials.', 'connections'],
      ].map(([name, description, page]) => `<button class="siem-feature-card" data-feature-page="${page}"><span class="feature-state"><i></i>AVAILABLE NOW</span><strong>${escapeHtml(name)}</strong><span>${escapeHtml(description)}</span><em>Open workflow &rarr;</em></button>`).join('')}
    </div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Planned capabilities</div><span class="badge badge-neutral">50 IDEAS</span></div>
      <p class="siem-roadmap-note">These concepts are not implemented yet. Their inclusion here does not imply that the app currently supports them.</p>
      <input class="field-input" id="aiRoadmapSearch" placeholder="Search ideas..." aria-label="Search AI roadmap ideas" />
      <div class="coming-soon-grid" id="aiRoadmapIdeas" style="margin-top:14px">
        ${SIEM_AI_IDEAS.map(([name, description], i) => `
          <div class="coming-soon-card" data-idea-search="${escapeHtml(`${name} ${description}`.toLowerCase())}">
            <span class="feature-state planned"><i></i>PLANNED</span>
            <div class="cs-name">${String(i + 1).padStart(2, '0')}. ${escapeHtml(name)}</div>
            <div class="cs-desc">${escapeHtml(description)}</div>
          </div>`).join('')}
      </div>
      <div id="aiRoadmapNoResults" class="empty" style="display:none;margin-top:14px">No ideas match that search.</div>
    </div>
  `;
  const search = document.getElementById('aiRoadmapSearch');
  document.querySelectorAll('[data-feature-page]').forEach((button) => button.addEventListener('click', () => window.navigateTo(button.dataset.featurePage)));
  search.addEventListener('input', () => {
    const query = search.value.trim().toLowerCase();
    const cards = [...document.querySelectorAll('#aiRoadmapIdeas .coming-soon-card')];
    let visible = 0;
    cards.forEach((card) => {
      const matches = card.dataset.ideaSearch.includes(query);
      card.hidden = !matches;
      if (matches) visible++;
    });
    document.getElementById('aiRoadmapNoResults').style.display = visible ? 'none' : '';
  });
}

async function renderSiemConnections() {
  siemContent.innerHTML = `
    <h1 class="page-title">Integrations</h1>
    <div class="page-sub">API keys and service credentials are encrypted at rest with your OS's credential store and never leave this machine except to call the service directly.</div>

    <div class="conn-section-title">Status</div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Connections Overview</div></div>
      <div id="connStatusTable" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="conn-section-title">AI Assistant</div>
    <div class="panel" id="aiConfigPanel">
      <div class="panel-header"><div class="panel-title">Syscan AI Assistant (bring your own key)</div></div>
      <div class="status-msg">Syscan AI is shared across Syscan CLI, SIEM and ATTK. The assistant sends the active app and page names as context; it does not automatically read or send page contents. Your key is encrypted at rest and sent directly to the provider you choose.</div>
      <div class="field-grid cols-2">
        <label class="field-label">Provider<select class="field-select" id="aiProvider">
          <option value="claude">Claude (Anthropic)</option>
          <option value="openai-compatible">OpenAI-compatible (ChatGPT, DeepSeek, Gemini...)</option>
        </select></label>
        <input class="field-input" id="aiModel" placeholder="Model (e.g. claude-opus-5-5)" />
      </div>
      <div class="field-row" id="aiBaseUrlRow" style="display:none">
        <input class="field-input" id="aiBaseUrl" placeholder="API base URL (e.g. https://api.openai.com/v1)" style="flex:1" />
      </div>
      <div class="field-row">
        <input class="field-input" id="aiApiKey" type="password" placeholder="API Key" style="flex:1" />
        <button class="btn primary" id="saveAiConfigBtn">Save</button>
      </div>
      <div id="aiConfigStatus" class="status-msg"></div>
    </div>

    <div class="conn-section-title">Notification Channels</div>
    <div class="panel" id="notifySettingsPanel">
      <div class="panel-header"><div class="panel-title">Alert Notification Settings</div></div>
      <div class="status-msg">Controls when Syscan SIEM pushes a desktop notification and/or sends an email as new alerts come in. Applies to every severity at or above the threshold you pick.</div>
      <div class="field-grid cols-2">
        <label class="field-label">Minimum severity to notify on<select class="field-select" id="notifyMinSeverity">
          <option value="info">Informational</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select></label>
        <label class="field-label" style="display:flex;align-items:center;gap:8px;margin-top:22px">
          <input type="checkbox" id="notifyDesktopEnabled" /> Desktop notifications
        </label>
        <label class="field-label" style="display:flex;align-items:center;gap:8px">
          <input type="checkbox" id="notifyEmailEnabled" /> Email notifications (via Resend or SMTP below)
        </label>
        <label class="field-label" style="display:flex;align-items:center;gap:8px">
          <input type="checkbox" id="notifyDiscordEnabled" /> Discord notifications (via webhook below)
        </label>
      </div>
      <button class="btn primary" id="saveNotifySettingsBtn">Save Notification Settings</button>
      <span id="notifySettingsStatus" class="status-msg"></span>
    </div>

    <div class="conn-section-title">Data Retention</div>
    <div class="panel" id="retentionPanel">
      <div class="panel-header"><div class="panel-title">Auto-Retention</div></div>
      <div class="status-msg">Logs, alerts and cases are automatically cleared after this many days, unless saved/pinned. Checked once an hour.</div>
      <div class="field-row">
        <input class="field-input" id="retentionDays" type="number" min="1" style="max-width:120px" />
        <span style="align-self:center;color:var(--muted);font-size:13px">days</span>
        <button class="btn primary" id="saveRetentionBtn">Save</button>
      </div>
      <span id="retentionStatus" class="status-msg"></span>
    </div>

    <div class="conn-section-title">Secrets Export</div>
    <div class="panel" id="secretsExportPanel">
      <div class="panel-header"><div class="panel-title">Export All Integration Secrets</div></div>
      <div class="status-msg">Writes every saved API key, token and webhook URL below &mdash; decrypted &mdash; to a <code>.env</code> file you choose the location for. Keep it somewhere private.</div>
      <div class="field-row">
        <button class="btn" id="exportEnvBtn">Export as .env</button>
        <span id="exportEnvStatus" class="status-msg"></span>
      </div>
    </div>

    <div class="panel" id="notifyPanel">
      <div class="panel-header"><div class="panel-title">Email Alerts &mdash; Resend</div></div>
      <div class="status-msg">Use a <a class="link" data-ext="https://resend.com/api-keys">Resend</a> API key to send case/alert notifications. No SMTP setup needed.</div>
      <div class="field-row">
        <input class="field-input" id="resendApiKey" type="password" placeholder="Resend API Key (re_...)" style="flex:1" />
        <input class="field-input" id="resendFrom" placeholder="From address (e.g. alerts@yourdomain.com)" style="flex:1" />
      </div>
      <div class="field-row">
        <button class="btn" id="testResendBtn">Test Connection</button>
        <button class="btn primary" id="saveResendBtn">Save</button>
        <input class="field-input" id="resendTestTo" placeholder="Send test to..." style="max-width:220px" />
        <button class="btn" id="sendResendTestBtn">Send Test Email</button>
      </div>
      <div id="resendStatus" class="status-msg"></div>

      <div class="subheading">Email Alerts &mdash; Gmail / Outlook (SMTP)</div>
      <div class="status-msg">Requires an <strong>app password</strong>, not your normal login password &mdash; Gmail: Google Account &rarr; Security &rarr; App Passwords. Outlook: Account &rarr; Security &rarr; Advanced security options &rarr; App passwords.</div>
      <div class="field-grid cols-2">
        <select class="field-select" id="smtpProvider">
          <option value="gmail">Gmail</option>
          <option value="outlook">Outlook / Microsoft 365</option>
        </select>
        <input class="field-input" id="smtpUser" placeholder="Full email address" />
        <input class="field-input" id="smtpPass" type="password" placeholder="App password" />
        <button class="btn" id="testSmtpBtn">Test Connection</button>
      </div>
      <div class="field-row">
        <button class="btn primary" id="saveSmtpBtn">Save</button>
        <input class="field-input" id="smtpTestTo" placeholder="Send test to..." style="max-width:220px" />
        <button class="btn" id="sendSmtpTestBtn">Send Test Email</button>
      </div>
      <div id="smtpStatus" class="status-msg"></div>
    </div>

    <div class="conn-section-title">Honeytokens</div>
    <div class="panel" id="canaryPanel">
      <div class="panel-header"><div class="panel-title">Canary Tokens</div></div>
      <div class="status-msg">Not sure what a canary token is or how it works? See the <a class="link" data-ext="https://canarytokens.org/nest/">Canary Tokens docs</a>.</div>
      <div class="field-grid cols-2">
        <input class="field-input" id="canaryMemo" placeholder="Memo (e.g. 'Finance folder honeyfile')" />
        <select class="field-select" id="canaryType">
          <option value="web">Web / HTTP bug</option>
          <option value="dns">DNS token</option>
        </select>
        <input class="field-input" id="canaryEmail" placeholder="Alert email (optional)" />
        <input class="field-input" id="canaryWebhook" placeholder="Alert webhook URL (optional)" />
        <button class="btn primary" id="createCanaryBtn">Create Token</button>
      </div>
      <div id="canaryCreateStatus" class="status-msg"></div>
      <div class="subheading">Add an existing token</div>
      <div class="field-grid cols-2">
        <input class="field-input" id="canaryManualMemo" placeholder="Memo" />
        <input class="field-input" id="canaryManualType" placeholder="Type (e.g. web, dns)" />
        <input class="field-input" id="canaryManualUrl" placeholder="Token URL / hostname" />
        <button class="btn" id="addManualCanaryBtn">Add Existing</button>
      </div>
      <div class="status-msg">Setting a webhook URL at creation delivers triggers straight to that endpoint (e.g. a Discord webhook) without needing an inbox watcher. Email-based triggers still need the Email (IMAP) integration (coming soon) to become Syscan SIEM alerts automatically.</div>
      <div class="subheading">Your Tokens</div>
      <div id="canaryList" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="conn-section-title">Cloud Platforms</div>
    <div class="panel" id="firebasePanel">
      <div class="panel-header"><div class="panel-title">Firebase / Firestore / Identity</div></div>
      <details class="tutorial">
        <summary>How do I connect this? (tutorial)</summary>
        <ol>
          <li>Open the <a class="link" data-ext="https://console.firebase.google.com/">Firebase Console</a> and select your project (or create one).</li>
          <li>Go to Project Settings (gear icon) &rarr; <strong>Service Accounts</strong> tab.</li>
          <li>Click <strong>Generate new private key</strong>. This downloads a JSON file &mdash; keep it secret, it grants API access to your project.</li>
          <li>For Firestore data: make sure Firestore is created (Build &rarr; Firestore Database).</li>
          <li>For Authentication data: make sure Authentication is enabled with the sign-in methods you use.</li>
          <li>Click "Choose Service Account File" below and select the JSON you downloaded, then Test Connection and Save.</li>
        </ol>
        <p class="status-msg">Security tip: for tighter scope than the default key, create a dedicated service account in IAM with only the roles you need (e.g. "Firebase Authentication Viewer", "Cloud Datastore Viewer", "Logs Viewer") instead of using the project-wide default. Full docs: <a class="link" data-ext="https://firebase.google.com/docs/admin/setup">Firebase Admin SDK setup</a>.</p>
      </details>
      <div class="field-row">
        <button class="btn" id="pickServiceAccountBtn">Choose Service Account File</button>
        <span id="serviceAccountFileName" class="status-msg"></span>
      </div>
      <div class="field-row">
        <button class="btn" id="testFirebaseBtn">Test Connection</button>
        <button class="btn primary" id="saveFirebaseBtn">Save</button>
      </div>
      <div id="firebaseStatus" class="status-msg"></div>
      <div class="field-row">
        <button class="btn" id="pullFirebaseUsersBtn">Pull Recent Sign-ins &rarr; Logs</button>
        <input class="field-input" id="firestoreCollection" placeholder="Firestore collection name" style="max-width:220px" />
        <button class="btn" id="pullFirestoreBtn">Pull Firestore Docs &rarr; Logs</button>
      </div>
    </div>

    <div class="panel" id="gcloudPanel">
      <div class="panel-header"><div class="panel-title">Google Cloud Logging</div></div>
      <div class="status-msg">Uses the same service account credential as Firebase above (a Firebase project is a Google Cloud project). Docs: <a class="link" data-ext="https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list">Cloud Logging entries.list</a>.</div>
      <div class="field-row">
        <input class="field-input" id="gcloudFilter" placeholder='Optional filter (e.g. severity>=WARNING)' style="flex:1" />
        <button class="btn" id="testGcloudBtn">Test Connection</button>
        <button class="btn primary" id="pullGcloudBtn">Pull Logs &rarr; Logs</button>
      </div>
      <div id="gcloudStatus" class="status-msg"></div>
    </div>

    <div class="panel" id="vercelPanel">
      <div class="panel-header"><div class="panel-title">Vercel</div></div>
      <div class="status-msg">Create a token at <a class="link" data-ext="https://vercel.com/account/tokens">Vercel &rarr; Account Settings &rarr; Tokens</a>.</div>
      <div class="field-row">
        <input class="field-input" id="vercelToken" type="password" placeholder="Personal Access Token" style="flex:1" />
        <button class="btn" id="testVercelBtn">Test Connection</button>
        <button class="btn primary" id="saveVercelBtn">Save</button>
      </div>
      <div id="vercelStatus" class="status-msg"></div>
      <div class="field-row">
        <button class="btn" id="pullVercelBtn">Pull Recent Deployments &rarr; Logs</button>
      </div>
    </div>

    <div class="conn-section-title">Alert Sources</div>
    <div class="panel" id="discordPanel">
      <div class="panel-header"><div class="panel-title">Discord (webhook notifications)</div></div>
      <div class="status-msg">Create a webhook under a channel's Settings &rarr; Integrations &rarr; Webhooks, then paste its URL here. Syscan SIEM will post new alerts there, same as the email channel above.</div>
      <div class="field-row">
        <input class="field-input" id="discordWebhook" type="password" placeholder="https://discord.com/api/webhooks/..." style="flex:1" />
        <button class="btn" id="testDiscordBtn">Test Connection</button>
        <button class="btn primary" id="saveDiscordBtn">Save</button>
        <button class="btn" id="sendDiscordTestBtn">Send Test Message</button>
      </div>
      <div id="discordStatus" class="status-msg"></div>
    </div>

    <div class="panel" id="steamPanel">
      <div class="panel-header"><div class="panel-title">Steam / Anti-Cheat (ban-status polling)</div></div>
      <div class="status-msg">Get a Web API key at <a class="link" data-ext="https://steamcommunity.com/dev/apikey">steamcommunity.com/dev/apikey</a>. Enter the 17-digit SteamID64s to watch, comma or space separated.</div>
      <div class="field-grid cols-2">
        <input class="field-input" id="steamApiKey" type="password" placeholder="Steam Web API Key" />
        <input class="field-input" id="steamIds" placeholder="SteamID64s to watch (e.g. 76561198000000000)" />
      </div>
      <div class="field-row">
        <button class="btn" id="testSteamBtn">Test Connection</button>
        <button class="btn primary" id="saveSteamBtn">Save</button>
        <button class="btn" id="pullSteamBtn">Pull Ban Status &rarr; Logs</button>
      </div>
      <div id="steamStatus" class="status-msg"></div>
    </div>

    <div class="panel" id="imapPanel">
      <div class="panel-header"><div class="panel-title">Email (IMAP) &mdash; inbox watcher</div></div>
      <div class="status-msg">Watches an inbox for new mail (e.g. a Canary Token email trigger) and logs each one. Uses an <strong>app password</strong>, not your normal login password. Polls automatically every 5 minutes once saved, or pull on demand below.</div>
      <div class="field-grid cols-2">
        <select class="field-select" id="imapProvider">
          <option value="gmail">Gmail</option>
          <option value="outlook">Outlook / Microsoft 365</option>
        </select>
        <input class="field-input" id="imapUser" placeholder="Full email address" />
        <input class="field-input" id="imapPass" type="password" placeholder="App password" />
        <button class="btn" id="testImapBtn">Test Connection</button>
      </div>
      <div class="field-row">
        <button class="btn primary" id="saveImapBtn">Save</button>
        <button class="btn" id="pullImapBtn">Pull New Mail &rarr; Logs</button>
      </div>
      <div id="imapStatus" class="status-msg"></div>
    </div>

    <div class="panel" id="superwallPanel">
      <div class="panel-header"><div class="panel-title">Superwall</div></div>
      <div class="status-msg">Superwall webhooks need a public HTTPS endpoint this local-first app can't host. Instead, paste an event payload from Superwall's dashboard (Settings &rarr; Webhooks &rarr; Send test event) and ingest it directly.</div>
      <textarea class="field-input" id="superwallPayload" rows="4" style="width:100%;resize:vertical;font-family:monospace" placeholder='{"name": "transaction_complete", "app_user_id": "...", "product_id": "..."}'></textarea>
      <div class="field-row">
        <button class="btn primary" id="ingestSuperwallBtn">Ingest Pasted Event(s) &rarr; Logs</button>
      </div>
      <div id="superwallStatus" class="status-msg"></div>
    </div>

    <div class="conn-section-title">AI Roadmap</div>
    <div class="status-msg">Explore all 50 AI-generated SIEM ideas on the <button class="btn sm" id="openAiRoadmapBtn">AI Roadmap page</button>.</div>
    <div class="conn-section-title">Integration Roadmap</div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Planned Integrations</div></div>
      <div class="coming-soon-grid">
        ${COMING_SOON.map(
          ([name, desc, link], i) => `
          <div class="coming-soon-card">
            <div class="cs-name">${escapeHtml(name)} <span class="badge badge-neutral">Soon</span></div>
            <div class="cs-desc">${escapeHtml(desc)}</div>
            ${link ? `<button class="btn sm" style="margin-top:8px" data-cs-link="${i}">Docs &rarr;</button>` : ''}
          </div>`
        ).join('')}
      </div>
    </div>
  `;

  wireConnectionsPage();
  document.getElementById('openAiRoadmapBtn').addEventListener('click', () => navigateTo('airoadmap'));
  siemContent.querySelectorAll('[data-cs-link]').forEach((btn) =>
    btn.addEventListener('click', () => window.api.openExternal(COMING_SOON[Number(btn.dataset.csLink)][2]))
  );
  await Promise.all([loadCanaryList(), loadConnectionsStatusTable(), loadNotificationSettings(), loadRetentionSettings(), loadAiConfig()]);
}

async function loadRetentionSettings() {
  const { days } = await window.api.siem.settings.getRetention();
  document.getElementById('retentionDays').value = days;
  document.getElementById('saveRetentionBtn').addEventListener('click', async () => {
    const value = Number(document.getElementById('retentionDays').value) || 30;
    await window.api.siem.settings.saveRetention({ days: value });
    const statusEl = document.getElementById('retentionStatus');
    statusEl.textContent = 'Saved.';
    setTimeout(() => {
      if (statusEl) statusEl.textContent = '';
    }, 2000);
  });
}

const CONNECTION_TYPE_LABELS = {
  resend: 'Resend (Email)',
  smtp: 'SMTP (Email)',
  canarytoken: 'Canary Token',
  firebase: 'Firebase / Google Cloud',
  vercel: 'Vercel',
  osint: 'OSINT API Key',
  ai: 'AI Assistant',
};

async function loadConnectionsStatusTable() {
  const tableEl = document.getElementById('connStatusTable');
  if (!tableEl) return;
  const connections = (await window.api.siem.listConnections()).filter((c) => c.type !== 'settings');
  if (!connections.length) {
    tableEl.className = 'empty';
    tableEl.textContent = 'No integrations configured yet — set one up below.';
    return;
  }
  tableEl.className = '';
  const rows = connections
    .slice()
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
    .map((c) => {
      const typeLabel = CONNECTION_TYPE_LABELS[c.type] || c.type;
      const name = c.label || c.tool || c.projectId || typeLabel;
      return `
        <tr>
          <td><span class="status-dot ${c.configured ? 'on' : 'off'}"></span></td>
          <td>${escapeHtml(name)}</td>
          <td>${escapeHtml(typeLabel)}</td>
          <td>${c.updatedAt ? new Date(c.updatedAt).toLocaleString() : '-'}</td>
        </tr>`;
    })
    .join('');
  tableEl.innerHTML = `
    <table class="data-table dense">
      <thead><tr><th></th><th>Connection</th><th>Type</th><th>Last Updated</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
}

async function loadAiConfig() {
  const providerEl = document.getElementById('aiProvider');
  if (!providerEl) return;
  const cfg = await window.api.siem.ai.getConfig();
  providerEl.value = cfg.provider || 'claude';
  document.getElementById('aiModel').value = cfg.model || '';
  document.getElementById('aiBaseUrl').value = cfg.baseUrl || '';
  document.getElementById('aiBaseUrlRow').style.display = providerEl.value === 'openai-compatible' ? '' : 'none';
  const statusEl = document.getElementById('aiConfigStatus');
  statusEl.textContent = cfg.configured ? 'A key is saved.' : 'No key saved yet.';
}

async function loadNotificationSettings() {
  const settings = await window.api.siem.settings.getNotifications();
  const sevEl = document.getElementById('notifyMinSeverity');
  const deskEl = document.getElementById('notifyDesktopEnabled');
  const emailEl = document.getElementById('notifyEmailEnabled');
  const discordEl = document.getElementById('notifyDiscordEnabled');
  if (!sevEl) return;
  sevEl.value = settings.minSeverity;
  deskEl.checked = settings.desktopEnabled;
  emailEl.checked = settings.emailEnabled;
  discordEl.checked = settings.discordEnabled;
}

let pickedServiceAccountJson = null;

function wireConnectionsPage() {
  siemContent.querySelectorAll('[data-ext]').forEach((el) => el.addEventListener('click', () => window.api.openExternal(el.dataset.ext)));

  document.getElementById('aiProvider').addEventListener('change', (e) => {
    document.getElementById('aiBaseUrlRow').style.display = e.target.value === 'openai-compatible' ? '' : 'none';
  });

  document.getElementById('saveAiConfigBtn').addEventListener('click', async () => {
    const statusEl = document.getElementById('aiConfigStatus');
    const apiKey = document.getElementById('aiApiKey').value.trim();
    if (!apiKey) {
      statusEl.textContent = 'Enter an API key first.';
      return;
    }
    await window.api.siem.ai.saveConfig({
      provider: document.getElementById('aiProvider').value,
      model: document.getElementById('aiModel').value.trim(),
      baseUrl: document.getElementById('aiBaseUrl').value.trim(),
      apiKey,
    });
    document.getElementById('aiApiKey').value = '';
    statusEl.textContent = 'Saved.';
    loadConnectionsStatusTable();
    setTimeout(() => (statusEl.textContent = 'A key is saved.'), 2000);
  });

  document.getElementById('saveNotifySettingsBtn').addEventListener('click', async () => {
    const statusEl = document.getElementById('notifySettingsStatus');
    await window.api.siem.settings.saveNotifications({
      minSeverity: document.getElementById('notifyMinSeverity').value,
      desktopEnabled: document.getElementById('notifyDesktopEnabled').checked,
      emailEnabled: document.getElementById('notifyEmailEnabled').checked,
      discordEnabled: document.getElementById('notifyDiscordEnabled').checked,
    });
    statusEl.textContent = 'Saved.';
    setTimeout(() => (statusEl.textContent = ''), 2000);
  });

  document.getElementById('createCanaryBtn').addEventListener('click', async () => {
    const memo = document.getElementById('canaryMemo').value.trim() || 'Syscan SIEM token';
    const type = document.getElementById('canaryType').value;
    const email = document.getElementById('canaryEmail').value.trim();
    const webhookUrl = document.getElementById('canaryWebhook').value.trim();
    const statusEl = document.getElementById('canaryCreateStatus');
    statusEl.textContent = 'Creating...';
    try {
      const conn = await window.api.siem.canary.create({ type, memo, email, webhookUrl });
      statusEl.innerHTML = `Created: <code>${escapeHtml(conn.url || conn.hostname || '(see token list below)')}</code>`;
      loadCanaryList();
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });

  document.getElementById('addManualCanaryBtn').addEventListener('click', async () => {
    const memo = document.getElementById('canaryManualMemo').value.trim() || 'Manual token';
    const type = document.getElementById('canaryManualType').value.trim() || 'web';
    const url = document.getElementById('canaryManualUrl').value.trim();
    if (!url) return;
    await window.api.siem.canary.addManual({ memo, type, url });
    loadCanaryList();
  });

  document.getElementById('pickServiceAccountBtn').addEventListener('click', async () => {
    const result = await window.api.pickServiceAccountFile();
    if (result && result.content) {
      pickedServiceAccountJson = result.content;
      document.getElementById('serviceAccountFileName').textContent = `Loaded: ${result.fileName}`;
    }
  });

  document.getElementById('testFirebaseBtn').addEventListener('click', async () => {
    const statusEl = document.getElementById('firebaseStatus');
    if (!pickedServiceAccountJson) {
      statusEl.innerHTML = '<span style="color:var(--bad)">Choose a service account file first.</span>';
      return;
    }
    statusEl.textContent = 'Testing...';
    try {
      const result = await window.api.siem.firebase.test(pickedServiceAccountJson);
      statusEl.innerHTML = `Connected to project <strong>${escapeHtml(result.projectId)}</strong>.`;
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });

  document.getElementById('saveFirebaseBtn').addEventListener('click', async () => {
    const statusEl = document.getElementById('firebaseStatus');
    if (!pickedServiceAccountJson) {
      statusEl.innerHTML = '<span style="color:var(--bad)">Choose a service account file first.</span>';
      return;
    }
    try {
      await window.api.siem.firebase.save({ serviceAccountJson: pickedServiceAccountJson });
      statusEl.innerHTML = 'Saved and encrypted locally.';
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });

  document.getElementById('pullFirebaseUsersBtn').addEventListener('click', async (e) => {
    const btn = e.target;
    btn.disabled = true;
    try {
      await window.api.siem.firebase.pullUsers();
      document.getElementById('firebaseStatus').textContent = 'Pulled recent sign-ins into Logs.';
    } catch (err) {
      document.getElementById('firebaseStatus').innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('pullFirestoreBtn').addEventListener('click', async (e) => {
    const collectionPath = document.getElementById('firestoreCollection').value.trim();
    if (!collectionPath) return;
    const btn = e.target;
    btn.disabled = true;
    try {
      await window.api.siem.firebase.pullFirestore(collectionPath);
      document.getElementById('firebaseStatus').textContent = `Pulled documents from "${collectionPath}" into Logs.`;
    } catch (err) {
      document.getElementById('firebaseStatus').innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('testGcloudBtn').addEventListener('click', async () => {
    const statusEl = document.getElementById('gcloudStatus');
    statusEl.textContent = 'Testing...';
    try {
      const result = await window.api.siem.gcloud.test();
      statusEl.innerHTML = `Connected to project <strong>${escapeHtml(result.projectId)}</strong>.`;
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });

  document.getElementById('pullGcloudBtn').addEventListener('click', async (e) => {
    const filter = document.getElementById('gcloudFilter').value.trim();
    const statusEl = document.getElementById('gcloudStatus');
    e.target.disabled = true;
    try {
      await window.api.siem.gcloud.pullLogs(filter);
      statusEl.textContent = 'Pulled log entries into Logs.';
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  document.getElementById('testVercelBtn').addEventListener('click', async () => {
    const token = document.getElementById('vercelToken').value.trim();
    const statusEl = document.getElementById('vercelStatus');
    if (!token) return;
    statusEl.textContent = 'Testing...';
    try {
      const result = await window.api.siem.vercel.test(token);
      statusEl.innerHTML = `Connected as <strong>${escapeHtml(result.username)}</strong>.`;
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });

  document.getElementById('saveVercelBtn').addEventListener('click', async () => {
    const token = document.getElementById('vercelToken').value.trim();
    const statusEl = document.getElementById('vercelStatus');
    if (!token) return;
    await window.api.siem.vercel.save({ token });
    statusEl.textContent = 'Saved and encrypted locally.';
  });

  document.getElementById('pullVercelBtn').addEventListener('click', async (e) => {
    const statusEl = document.getElementById('vercelStatus');
    e.target.disabled = true;
    try {
      await window.api.siem.vercel.pullDeployments();
      statusEl.textContent = 'Pulled recent deployments into Logs.';
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // Resend
  document.getElementById('testResendBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('resendApiKey').value.trim();
    const statusEl = document.getElementById('resendStatus');
    if (!apiKey) return;
    statusEl.textContent = 'Testing...';
    try {
      const result = await window.api.siem.notify.resendTest(apiKey);
      statusEl.innerHTML = `Connected. ${result.domainCount} verified domain(s) on this account.`;
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('saveResendBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('resendApiKey').value.trim();
    const from = document.getElementById('resendFrom').value.trim();
    const statusEl = document.getElementById('resendStatus');
    if (!apiKey || !from) {
      statusEl.innerHTML = '<span style="color:var(--bad)">API key and From address are both required.</span>';
      return;
    }
    await window.api.siem.notify.resendSave({ apiKey, from });
    statusEl.textContent = 'Saved and encrypted locally.';
  });
  document.getElementById('sendResendTestBtn').addEventListener('click', async (e) => {
    const to = document.getElementById('resendTestTo').value.trim();
    const statusEl = document.getElementById('resendStatus');
    if (!to) return;
    e.target.disabled = true;
    try {
      await window.api.siem.notify.resendSend({ to, subject: 'Syscan SIEM test notification', body: 'This is a test notification from Syscan SIEM.' });
      statusEl.textContent = `Test email sent to ${to}.`;
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // SMTP (Gmail / Outlook)
  document.getElementById('testSmtpBtn').addEventListener('click', async () => {
    const config = {
      provider: document.getElementById('smtpProvider').value,
      user: document.getElementById('smtpUser').value.trim(),
      pass: document.getElementById('smtpPass').value,
    };
    const statusEl = document.getElementById('smtpStatus');
    if (!config.user || !config.pass) return;
    statusEl.textContent = 'Testing...';
    try {
      await window.api.siem.notify.smtpTest(config);
      statusEl.textContent = 'Connected.';
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('saveSmtpBtn').addEventListener('click', async () => {
    const config = {
      provider: document.getElementById('smtpProvider').value,
      user: document.getElementById('smtpUser').value.trim(),
      pass: document.getElementById('smtpPass').value,
    };
    const statusEl = document.getElementById('smtpStatus');
    if (!config.user || !config.pass) {
      statusEl.innerHTML = '<span style="color:var(--bad)">Email address and app password are both required.</span>';
      return;
    }
    await window.api.siem.notify.smtpSave(config);
    statusEl.textContent = 'Saved and encrypted locally.';
  });
  document.getElementById('sendSmtpTestBtn').addEventListener('click', async (e) => {
    const to = document.getElementById('smtpTestTo').value.trim();
    const statusEl = document.getElementById('smtpStatus');
    if (!to) return;
    e.target.disabled = true;
    try {
      await window.api.siem.notify.smtpSend({ to, subject: 'Syscan SIEM test notification', body: 'This is a test notification from Syscan SIEM.' });
      statusEl.textContent = `Test email sent to ${to}.`;
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // Discord
  document.getElementById('testDiscordBtn').addEventListener('click', async () => {
    const webhookUrl = document.getElementById('discordWebhook').value.trim();
    const statusEl = document.getElementById('discordStatus');
    if (!webhookUrl) return;
    statusEl.textContent = 'Testing...';
    try {
      const result = await window.api.siem.discord.test(webhookUrl);
      statusEl.innerHTML = `Connected to webhook <strong>${escapeHtml(result.name)}</strong>.`;
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('saveDiscordBtn').addEventListener('click', async () => {
    const webhookUrl = document.getElementById('discordWebhook').value.trim();
    const statusEl = document.getElementById('discordStatus');
    if (!webhookUrl) return;
    try {
      await window.api.siem.discord.save({ webhookUrl });
      statusEl.textContent = 'Saved and encrypted locally.';
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('sendDiscordTestBtn').addEventListener('click', async (e) => {
    const statusEl = document.getElementById('discordStatus');
    e.target.disabled = true;
    try {
      await window.api.siem.discord.sendTest();
      statusEl.textContent = 'Test message sent.';
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // Steam / Anti-Cheat
  document.getElementById('testSteamBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('steamApiKey').value.trim();
    const statusEl = document.getElementById('steamStatus');
    if (!apiKey) return;
    statusEl.textContent = 'Testing...';
    try {
      await window.api.siem.steam.test(apiKey);
      statusEl.textContent = 'Key is valid.';
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('saveSteamBtn').addEventListener('click', async () => {
    const apiKey = document.getElementById('steamApiKey').value.trim();
    const steamIds = document.getElementById('steamIds').value.trim();
    const statusEl = document.getElementById('steamStatus');
    if (!apiKey || !steamIds) {
      statusEl.innerHTML = '<span style="color:var(--bad)">API key and at least one SteamID64 are both required.</span>';
      return;
    }
    await window.api.siem.steam.save({ apiKey, steamIds });
    statusEl.textContent = 'Saved and encrypted locally.';
  });
  document.getElementById('pullSteamBtn').addEventListener('click', async (e) => {
    const statusEl = document.getElementById('steamStatus');
    e.target.disabled = true;
    try {
      const inserted = await window.api.siem.steam.pullBans();
      statusEl.textContent = `Pulled ban status for ${inserted.length} player(s) into Logs.`;
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // Email (IMAP)
  document.getElementById('testImapBtn').addEventListener('click', async () => {
    const config = {
      provider: document.getElementById('imapProvider').value,
      user: document.getElementById('imapUser').value.trim(),
      pass: document.getElementById('imapPass').value,
    };
    const statusEl = document.getElementById('imapStatus');
    if (!config.user || !config.pass) return;
    statusEl.textContent = 'Testing...';
    try {
      await window.api.siem.imap.test(config);
      statusEl.textContent = 'Connected.';
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('saveImapBtn').addEventListener('click', async () => {
    const config = {
      provider: document.getElementById('imapProvider').value,
      user: document.getElementById('imapUser').value.trim(),
      pass: document.getElementById('imapPass').value,
    };
    const statusEl = document.getElementById('imapStatus');
    if (!config.user || !config.pass) {
      statusEl.innerHTML = '<span style="color:var(--bad)">Email address and app password are both required.</span>';
      return;
    }
    try {
      await window.api.siem.imap.save(config);
      statusEl.textContent = 'Saved and encrypted locally. Watching for new mail every 5 minutes.';
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(e.message || String(e))}</span>`;
    }
  });
  document.getElementById('pullImapBtn').addEventListener('click', async (e) => {
    const statusEl = document.getElementById('imapStatus');
    e.target.disabled = true;
    try {
      const inserted = await window.api.siem.imap.pull();
      statusEl.textContent = inserted.length ? `Pulled ${inserted.length} new message(s) into Logs.` : 'No new mail since last pull.';
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // Superwall
  document.getElementById('ingestSuperwallBtn').addEventListener('click', async (e) => {
    const payload = document.getElementById('superwallPayload').value.trim();
    const statusEl = document.getElementById('superwallStatus');
    if (!payload) return;
    e.target.disabled = true;
    try {
      const inserted = await window.api.siem.superwall.ingest(payload);
      statusEl.textContent = `Ingested ${inserted.length} event(s) into Logs.`;
      document.getElementById('superwallPayload').value = '';
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });

  // Secrets export
  document.getElementById('exportEnvBtn').addEventListener('click', async (e) => {
    const statusEl = document.getElementById('exportEnvStatus');
    e.target.disabled = true;
    try {
      const result = await window.api.siem.settings.exportEnv();
      statusEl.textContent = result.canceled ? '' : `Exported to ${result.path}`;
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });
}

async function loadCanaryList() {
  const listEl = document.getElementById('canaryList');
  if (!listEl) return;
  const connections = await window.api.siem.listConnections();
  const tokens = connections.filter((c) => c.type === 'canarytoken');
  if (!tokens.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No canary tokens yet.';
    return;
  }
  listEl.className = '';
  listEl.innerHTML = tokens
    .map(
      (t) => `
      <div class="report-row">
        <span class="report-name">${escapeHtml(t.label || 'Token')} <span class="badge badge-neutral">${escapeHtml(t.tokenType || '')}</span></span>
        <span class="report-meta" style="flex:2;overflow:hidden;text-overflow:ellipsis">${escapeHtml(t.url || t.hostname || '')}</span>
        <button class="btn sm" data-delconn="${t.id}">Remove</button>
      </div>`
    )
    .join('');
  listEl.querySelectorAll('[data-delconn]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      await window.api.siem.deleteConnection(btn.dataset.delconn);
      loadCanaryList();
    })
  );
}

// ---------------------------------------------------------------------------
// Detection Rules — "if message matches X and source = Y -> create alert at
// severity Z", applied automatically to every newly ingested log.
// ---------------------------------------------------------------------------
async function renderSiemRules() {
  siemContent.innerHTML = `
    <h1 class="page-title">Detection Rules</h1>
    <div class="page-sub">Applied automatically to every new log. Replaces having to manually promote each one to an alert.</div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">New Rule</div></div>
      <div class="status-msg">Pattern is a case-insensitive "contains" match by default. Wrap it in slashes, e.g. <code>/fail(ed)? ?login/i</code>, to use a regular expression instead. Leave the source filter blank to match any source.</div>
      <div class="field-grid cols-2">
        <input class="field-input" id="ruleName" placeholder="Rule name (becomes the alert title)" />
        <input class="field-input" id="ruleSource" placeholder="Source filter (optional, e.g. 'firebase-auth')" />
        <input class="field-input" id="rulePattern" placeholder="Pattern to match in the log message" />
        <select class="field-select" id="ruleSeverity">${SEVERITIES.map((s) => `<option value="${s}" ${s === 'medium' ? 'selected' : ''}>${humanize(s)}</option>`).join('')}</select>
      </div>
      <button class="btn primary" id="createRuleBtn">Create Rule</button>
      <div id="ruleCreateStatus" class="status-msg"></div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Rules</div>
        <div class="toolbar"><button class="btn" id="refreshRulesBtn">Refresh</button></div>
      </div>
      <div id="rulesList" class="loading"><span class="spinner"></span>Loading...</div>
    </div>
  `;

  document.getElementById('createRuleBtn').addEventListener('click', async () => {
    const name = document.getElementById('ruleName').value.trim();
    const pattern = document.getElementById('rulePattern').value.trim();
    const statusEl = document.getElementById('ruleCreateStatus');
    if (!name || !pattern) {
      statusEl.innerHTML = '<span style="color:var(--bad)">Name and pattern are both required.</span>';
      return;
    }
    await window.api.siem.rules.create({
      name,
      sourceFilter: document.getElementById('ruleSource').value.trim(),
      pattern,
      severity: document.getElementById('ruleSeverity').value,
    });
    document.getElementById('ruleName').value = '';
    document.getElementById('ruleSource').value = '';
    document.getElementById('rulePattern').value = '';
    statusEl.textContent = 'Rule created.';
    loadRulesList();
  });
  document.getElementById('refreshRulesBtn').addEventListener('click', loadRulesList);

  await loadRulesList();
}

async function loadRulesList() {
  const listEl = document.getElementById('rulesList');
  if (!listEl) return;
  const rules = await window.api.siem.rules.list();
  if (!rules.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No detection rules yet — logs are only turned into alerts manually until you add one.';
    return;
  }
  listEl.className = '';
  listEl.innerHTML = rules
    .map(
      (r) => `
    <div class="list-row">
      <div class="list-row-main">
        <div class="list-row-title">${escapeHtml(r.name)}</div>
        <div class="list-row-sub">${r.sourceFilter ? `source contains "${escapeHtml(r.sourceFilter)}" &middot; ` : 'any source &middot; '}message matches <code>${escapeHtml(r.pattern)}</code></div>
      </div>
      <div class="list-row-badges">${severityBadge(r.severity)}${badge(r.enabled !== false ? 'ENABLED' : 'DISABLED', r.enabled !== false ? 'badge-ok' : 'badge-neutral')}</div>
      <div class="list-row-actions">
        <button class="btn sm" data-toggle="${r.id}" data-enabled="${r.enabled !== false}">${r.enabled !== false ? 'Disable' : 'Enable'}</button>
        <button class="btn sm" data-delrule="${r.id}" style="color:var(--bad)">Delete</button>
      </div>
    </div>`
    )
    .join('');
  listEl.querySelectorAll('[data-toggle]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      await window.api.siem.rules.update(btn.dataset.toggle, { enabled: btn.dataset.enabled !== 'true' });
      loadRulesList();
    })
  );
  listEl.querySelectorAll('[data-delrule]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      if (!confirm('Delete this rule?')) return;
      await window.api.siem.rules.delete(btn.dataset.delrule);
      loadRulesList();
    })
  );
}

// ---------------------------------------------------------------------------
// Honey Nest — canary token inventory, trigger history, and evolving analytics
// ---------------------------------------------------------------------------
function deceptionTopologyHtml(tokens, triggers) {
  if (!tokens.length) {
    return '<div class="empty">Add a canary token (Integrations &rarr; Canary Tokens) to see it mapped here.</div>';
  }
  const countByToken = {};
  for (const t of triggers) countByToken[t.tokenId] = (countByToken[t.tokenId] || 0) + 1;
  const total = triggers.length;
  return `
    <div class="deception-topology">
      <div class="topo-row">
        ${tokens
          .map((t) => {
            const count = countByToken[t.id] || 0;
            return `
            <div class="topo-node ${count ? 'triggered' : ''}">
              <div class="topo-bubble">${count}</div>
              <div class="topo-label">${escapeHtml(t.label || 'Token')}</div>
            </div>`;
          })
          .join('')}
      </div>
      <div class="topo-arrow">&darr;</div>
      <div class="topo-node topo-sink ${total ? 'triggered' : ''}">
        <div class="topo-bubble">${total}</div>
        <div class="topo-label">Alerts &amp; Cases</div>
      </div>
    </div>
  `;
}

async function renderSiemDeception() {
  siemContent.innerHTML = `
    <h1 class="page-title">Honey Nest</h1>
    <div class="page-sub">A home for canary tokens and deception signals. Charts and deeper activity views will grow as integrations are added.</div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Topology</div></div>
      <div id="deceptionTopology" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Token Inventory</div></div>
      <div class="status-msg">Create or remove tokens from <a class="link" id="deceptionToConnections" href="#">Integrations &rarr; Canary Tokens</a>.</div>
      <div id="deceptionTokenList" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Log a Trigger</div></div>
      <div class="status-msg">canarytokens.org has no documented API for this app to poll, and this app doesn't host a public endpoint for its webhook &mdash; so record a real-world trigger (from its alert email or webhook payload) here. It's added to the history below and raised as a high-severity alert.</div>
      <div class="field-grid cols-2">
        <select class="field-select" id="triggerTokenSelect"></select>
        <input class="field-input" id="triggerSourceIp" placeholder="Source IP (optional)" />
      </div>
      <input class="field-input" id="triggerDetail" placeholder="Detail (optional - what the alert said)" style="margin-top:8px" />
      <button class="btn primary" id="recordTriggerBtn" style="margin-top:8px">Record Trigger</button>
      <div id="triggerRecordStatus" class="status-msg"></div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Trigger History</div>
        <div class="toolbar"><button class="btn" id="refreshTriggersBtn">Refresh</button></div>
      </div>
      <div id="triggerHistoryList" class="loading"><span class="spinner"></span>Loading...</div>
    </div>
  `;

  document.getElementById('deceptionToConnections').addEventListener('click', (e) => {
    e.preventDefault();
    navigateTo('connections');
  });
  document.getElementById('refreshTriggersBtn').addEventListener('click', loadDeceptionData);
  document.getElementById('recordTriggerBtn').addEventListener('click', async () => {
    const select = document.getElementById('triggerTokenSelect');
    const option = select.selectedOptions[0];
    const statusEl = document.getElementById('triggerRecordStatus');
    if (!option || !select.value) {
      statusEl.innerHTML = '<span style="color:var(--bad)">Add a canary token first.</span>';
      return;
    }
    await window.api.siem.canary.recordTrigger({
      tokenId: select.value,
      label: option.textContent,
      detail: document.getElementById('triggerDetail').value.trim(),
      sourceIp: document.getElementById('triggerSourceIp').value.trim(),
    });
    document.getElementById('triggerDetail').value = '';
    document.getElementById('triggerSourceIp').value = '';
    statusEl.textContent = 'Trigger recorded and raised as an alert.';
    loadDeceptionData();
  });

  await loadDeceptionData();
}

async function loadDeceptionData() {
  const [connections, triggers] = await Promise.all([window.api.siem.listConnections(), window.api.siem.canary.listTriggers()]);
  const tokens = connections.filter((c) => c.type === 'canarytoken');

  const topoEl = document.getElementById('deceptionTopology');
  if (topoEl) topoEl.innerHTML = deceptionTopologyHtml(tokens, triggers);

  const tokenListEl = document.getElementById('deceptionTokenList');
  if (tokenListEl) {
    if (!tokens.length) {
      tokenListEl.className = 'empty';
      tokenListEl.textContent = 'No canary tokens yet.';
    } else {
      tokenListEl.className = '';
      tokenListEl.innerHTML = tokens
        .map(
          (t) => `
        <div class="report-row">
          <span class="report-name">${escapeHtml(t.label || 'Token')} <span class="badge badge-neutral">${escapeHtml(t.tokenType || '')}</span></span>
          <span class="report-meta" style="flex:2;overflow:hidden;text-overflow:ellipsis">${escapeHtml(t.url || t.hostname || '')}</span>
        </div>`
        )
        .join('');
    }
  }

  const select = document.getElementById('triggerTokenSelect');
  if (select) {
    select.innerHTML = tokens.length
      ? tokens.map((t) => `<option value="${t.id}">${escapeHtml(t.label || 'Token')}</option>`).join('')
      : '<option value="">No tokens yet</option>';
  }

  const historyEl = document.getElementById('triggerHistoryList');
  if (historyEl) {
    if (!triggers.length) {
      historyEl.className = 'empty';
      historyEl.textContent = 'No triggers recorded yet.';
    } else {
      historyEl.className = '';
      historyEl.innerHTML = triggers
        .map(
          (t) => `
        <div class="list-row">
          <div class="list-row-main">
            <div class="list-row-title">${escapeHtml(t.label)}</div>
            <div class="list-row-sub">${t.sourceIp ? `from ${escapeHtml(t.sourceIp)} &middot; ` : ''}${timeAgo(t.createdAt)}${t.detail ? ` &middot; ${escapeHtml(t.detail)}` : ''}</div>
          </div>
          <div class="list-row-actions"><button class="btn sm" data-deltrigger="${t.id}">Remove</button></div>
        </div>`
        )
        .join('');
      historyEl.querySelectorAll('[data-deltrigger]').forEach((btn) =>
        btn.addEventListener('click', async () => {
          await window.api.siem.canary.deleteTrigger(btn.dataset.deltrigger);
          loadDeceptionData();
        })
      );
    }
  }
}
