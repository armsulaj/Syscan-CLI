// ---------------------------------------------------------------------------
// Syscan SIEM pages
// ---------------------------------------------------------------------------
const SIEM_NAV = [
  { key: 'overview', label: 'Overview', icon: 'overview', group: 'Dashboard' },
  { key: 'alerts', label: 'Alerts', icon: 'alerts', group: 'Alerts & Investigations' },
  { key: 'human-review', label: 'Needs Your Review', icon: 'alerts', group: 'Alerts & Investigations' },
  { key: 'cases', label: 'Cases', icon: 'cases', group: 'Alerts & Investigations' },
  { key: 'logs', label: 'Logs & Search', icon: 'logs', group: 'Alerts & Investigations' },
  { key: 'saved-hunts', label: 'Saved Searches & Evidence', icon: 'bookmark', group: 'Alerts & Investigations' },
  { key: 'attack-signal', label: 'Threat Signals', icon: 'overview', group: 'Alerts & Investigations' },
  { key: 'entities', label: 'Entities & Indicators', icon: 'search', group: 'Alerts & Investigations' },
  { key: 'connections', label: 'Integrations', icon: 'connections', group: 'Data & Integrations' },
  { key: 'source-health', label: 'Data Source Health', icon: 'radar', group: 'Data & Integrations' },
  { key: 'pipelines', label: 'Pipelines', icon: 'pipeline', group: 'Data & Integrations' },
  { key: 'threatintel', label: 'Threat News', icon: 'threatintel', group: 'Threat Intelligence' },
  { key: 'osint', label: 'OSINT Tools', icon: 'osint', group: 'Threat Intelligence' },
  { key: 'mitre', label: 'MITRE ATT&CK', icon: 'mitre', group: 'Threat Intelligence' },
  { key: 'vuln-scan', label: 'AI Vulnerability Scanner', icon: 'search', group: 'Threat Intelligence' },
  { key: 'rules', label: 'Detection Rules', icon: 'rules', group: 'Detection & Response' },
  { key: 'enrichment', label: 'Lookup Tables', icon: 'connections', group: 'Detection & Response' },
  { key: 'playbooks', label: 'Response Playbooks', icon: 'tools', group: 'Detection & Response' },
  { key: 'deception', label: 'Honey Nest', icon: 'deception', group: 'Detection & Response' },
  { key: 'analysts', label: 'Analysts & Users', icon: 'analysts', group: 'Administration' },
  { key: 'siem-health', label: 'System Health & Audit', icon: 'security', group: 'Administration' },
];

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
let caseViewState = { mode: 'list', caseId: null };
let alertViewState = { mode: 'list', alertId: null };
let logInvestigationId = null;
let activeCaseEditor = null;
document.addEventListener('keydown', (event) => { if (event.key === 'Escape' && activeCaseEditor?.isConnected && !activeCaseEditor.hidden) activeCaseEditor.hidden = true; });
const siemContent = document.getElementById('content');

const SIEM_ACTION_GLYPHS = [
  [/refresh|sync|reload/i, '↻'], [/create|new case|add/i, '+'], [/save|bookmark/i, '▣'], [/delete|remove/i, '×'],
  [/export|download|report/i, '↓'], [/search|hunt|filter/i, '⌕'], [/run|start|assess|scan/i, '✦'], [/open|view|details/i, '↗'],
  [/close|dismiss/i, '×'], [/acknowledge|resolve|confirm/i, '✓'], [/back|return/i, '←'], [/edit|change/i, '✎'], [/attach|upload|choose/i, '＋'],
];
function decorateSiemActionButtons(root = siemContent) {
  root?.querySelectorAll('.btn').forEach((button) => {
    if (button.dataset.actionGlyph) return;
    const label = String(button.innerText || button.getAttribute('aria-label') || button.title || '').trim();
    if (!label || /^[↻+▣×↓⌕✦↗✓←✎＋⚙☰]/.test(label)) return;
    const glyph = SIEM_ACTION_GLYPHS.find(([pattern]) => pattern.test(label))?.[1];
    if (!glyph) return;
    button.dataset.actionGlyph = glyph;
  });
}
function wireInteractiveGraphs(root = siemContent) {
  root?.querySelectorAll('.graph-wrap[data-interactive="true"]:not([data-graph-wired])').forEach((wrap) => {
    wrap.dataset.graphWired = 'true';
    const svg = wrap.querySelector('svg'); const canvas = wrap.querySelector('[data-graph-canvas]');
    if (!svg || !canvas) return;
    const viewBox = svg.viewBox.baseVal; let scale = 1; let x = 0; let y = 0; let drag = null;
    const paint = () => canvas.setAttribute('transform', `translate(${x} ${y}) scale(${scale})`);
    const zoom = (factor) => { scale = Math.max(.6, Math.min(2.8, scale * factor)); paint(); };
    wrap.querySelector('[data-graph-zoom="in"]')?.addEventListener('click', () => zoom(1.2));
    wrap.querySelector('[data-graph-zoom="out"]')?.addEventListener('click', () => zoom(1 / 1.2));
    wrap.querySelector('[data-graph-zoom="reset"]')?.addEventListener('click', () => { scale = 1; x = 0; y = 0; paint(); });
    svg.addEventListener('pointerdown', (event) => {
      if (event.target.closest('.graph-node')) return;
      drag = { pointerId: event.pointerId, x: event.clientX, y: event.clientY };
      svg.setPointerCapture(event.pointerId); svg.classList.add('is-panning');
    });
    svg.addEventListener('pointermove', (event) => {
      if (!drag || drag.pointerId !== event.pointerId) return;
      x += ((event.clientX - drag.x) / Math.max(1, svg.clientWidth)) * viewBox.width / scale;
      y += ((event.clientY - drag.y) / Math.max(1, svg.clientHeight)) * viewBox.height / scale;
      drag.x = event.clientX; drag.y = event.clientY; paint();
    });
    const endPan = () => { drag = null; svg.classList.remove('is-panning'); };
    svg.addEventListener('pointerup', endPan); svg.addEventListener('pointercancel', endPan);
    svg.addEventListener('wheel', (event) => { event.preventDefault(); zoom(event.deltaY < 0 ? 1.1 : 1 / 1.1); }, { passive: false });
  });
}
if (siemContent) new MutationObserver(() => { decorateSiemActionButtons(); wireInteractiveGraphs(); }).observe(siemContent, { childList: true, subtree: true });

function renderSiemPage(page) {
  if (siemLiveTailTimer) {
    clearInterval(siemLiveTailTimer);
    siemLiveTailTimer = null;
  }
  window.syscanInvestigationContext = null;
  window.syscanInvestigationContextPending = null;
  if (page === 'overview') renderSiemOverview();
  else if (page === 'attack-signal') renderSiemAttackSignal();
  else if (page === 'entities') renderSiemEntityExplorer();
  else if (page === 'saved-hunts') renderSavedHuntsAndEvidence();
  else if (page === 'source-health') renderSiemSourceHealth();
  else if (page === 'pipelines') renderSiemPipelines();
  else if (page === 'vuln-scan') renderVulnerabilityReview();
  else if (page === 'logs') logInvestigationId ? renderLogInvestigation(logInvestigationId) : renderSiemLogs();
  else if (page === 'alerts') {
    alertViewState = { mode: 'list', alertId: null };
    renderSiemAlerts();
  } else if (page === 'human-review') renderHumanReviewQueue();
  else if (page === 'cases') {
    caseViewState = { mode: 'list', caseId: null };
    renderSiemCases();
  } else if (page === 'analysts') renderSiemAnalysts();
  else if (page === 'connections') renderSiemConnections();
  else if (page === 'mitre') renderSiemMitre();
  else if (page === 'osint') renderSiemOsint();
  else if (page === 'threatintel') renderSiemThreatIntel();
  else if (page === 'deception') renderSiemDeception();
  else if (page === 'rules') renderSiemRules();
  else if (page === 'enrichment') renderSiemEnrichment();
  else if (page === 'playbooks') renderSiemPlaybooks();
  else if (page === 'siem-health') renderSiemHealth();
}

function wireStatLinks(container) {
  container?.querySelectorAll('[data-stat-page]').forEach((card) => card.addEventListener('click', () => window.navigateTo(card.dataset.statPage)));
}

let siemLiveTailTimer = null;
let pendingSavedHuntFilters = null;
let evidenceBookmarkByLog = new Map();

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
      const seg = `<circle class="donut-segment" role="button" tabindex="0" aria-label="${escapeHtml(humanize(sev))}: ${v} alerts. Click to filter alerts" data-donut-severity="${escapeHtml(sev)}" cx="75" cy="75" r="${r}" fill="none" stroke="${SEV_COLORS[sev]}" stroke-width="18" stroke-dasharray="${len} ${circumference - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 75 75)"><title>${escapeHtml(humanize(sev))}: ${v} alerts · Click to filter</title></circle>`;
      offset += len;
      return seg;
    })
    .join('');
  const legend = entries
    .map(([sev, v]) => `<button class="donut-legend-item" data-donut-severity="${escapeHtml(sev)}"><span class="dot" style="background:${SEV_COLORS[sev]}"></span>${humanize(sev)}: <strong>${v}</strong><span class="sr-only">Filter alerts</span></button>`)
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
    .map((e) => `<button class="entity-chip entity-chip-button" type="button" data-entity-pivot="${escapeHtml(e.type)}" data-entity-value="${escapeHtml(e.value)}" title="Open ${escapeHtml(humanize(e.type))} profile">${ENTITY_GLYPHS[e.type] || ''} ${escapeHtml(e.value)}</button>`)
    .join('')}</div>`;
}

// Transparent, local heuristic based only on evidence the SIEM already stores.
// This is a prioritization aid, not a trained Vectra score or a detection verdict.
const ENTITY_SEVERITY_BASE = { critical: 78, high: 64, medium: 48, low: 32, info: 18 };
async function buildLocalEntitySignals() {
  const [logs, alerts, cases] = await Promise.all([
    window.api.siem.listLogs(), window.api.siem.listAlerts(), window.api.siem.listCases(),
  ]);
  const map = new Map();
  const ensure = (entity) => {
    const key = `${entity.type}:${entity.value.toLowerCase()}`;
    if (!map.has(key)) map.set(key, { type: entity.type, value: entity.value, logs: new Map(), alerts: new Map(), sources: new Set(), severity: 'info' });
    return map.get(key);
  };
  const addText = (text, { log, alert, source, severity } = {}) => {
    for (const entity of extractEntities(text)) {
      const row = ensure(entity);
      if (log) row.logs.set(log.id, { id: log.id, createdAt: log.createdAt, source: log.source, severity: log.severity, message: String(log.message || '').slice(0, 500) });
      if (alert) row.alerts.set(alert.id, { id: alert.id, title: String(alert.title || '').slice(0, 200), description: String(alert.description || '').slice(0, 400), severity: alert.severity, status: alert.status, source: alert.source, createdAt: alert.createdAt });
      if (source) row.sources.add(source);
      if ((ENTITY_SEVERITY_BASE[severity] || 0) > (ENTITY_SEVERITY_BASE[row.severity] || 0)) row.severity = severity;
    }
  };
  for (const log of logs) addText(log.message, { log, source: log.source, severity: log.severity });
  for (const alert of alerts) {
    const linkedLogs = logs.filter((log) => (alert.relatedLogIds || []).includes(log.id));
    addText(`${alert.title || ''} ${alert.description || ''}`, { alert, source: alert.source, severity: alert.severity });
    for (const log of linkedLogs) addText(log.message, { alert, log, source: log.source, severity: alert.severity || log.severity });
  }
  return [...map.values()].map((row) => {
    const linkedCases = cases.filter((c) => (c.relatedAlertIds || []).some((id) => row.alerts.has(id)))
      .map((c) => ({ id: c.id, title: String(c.title || '').slice(0, 180), status: c.status, severity: c.severity, assignedTo: c.assignedTo || null, createdAt: c.createdAt }));
    const logCount = row.logs.size;
    const alertCount = row.alerts.size;
    const threat = Math.min(99, (ENTITY_SEVERITY_BASE[row.severity] || 18) + Math.min(15, Math.max(0, alertCount - 1) * 5) + Math.min(10, Math.max(0, logCount - 1) * 2));
    const certainty = Math.min(99, 22 + Math.min(36, alertCount * 12) + Math.min(25, logCount * 5) + Math.min(16, row.sources.size * 6));
    return { type: row.type, value: row.value, severity: row.severity, threat, certainty,
      logs: [...row.logs.values()], alerts: [...row.alerts.values()], cases: linkedCases,
      sources: [...row.sources], evidenceCount: logCount + alertCount };
  }).sort((a, b) => b.threat - a.threat || b.certainty - a.certainty || b.evidenceCount - a.evidenceCount);
}

function openEntitySignal(entity) {
  const topAlerts = entity.alerts.slice(0, 6);
  const topLogs = entity.logs.slice(0, 8);
  openFlyout(entity.value, `
    <div class="entity-profile-score"><div><small>THREAT</small><strong>${entity.threat}</strong></div><div><small>CERTAINTY</small><strong>${entity.certainty}</strong></div><span>${escapeHtml(humanize(entity.type))}</span></div>
    <p class="status-msg">Local heuristic from highest linked severity, repeated evidence, and source diversity. These scores are not a trained model verdict.</p>
    <div class="flyout-section"><div class="flyout-section-title">Evidence summary</div><dl class="flyout-kv"><dt>Severity</dt><dd>${severityBadge(entity.severity)}</dd><dt>Sources</dt><dd>${escapeHtml(entity.sources.join(', ') || 'None')}</dd><dt>Linked alerts</dt><dd>${entity.alerts.length}</dd><dt>Linked logs</dt><dd>${entity.logs.length}</dd><dt>Linked cases</dt><dd>${entity.cases.length}</dd></dl></div>
    <div class="flyout-section"><div class="flyout-section-title">Related alerts</div>${topAlerts.length ? topAlerts.map((a) => `<div class="report-row"><span class="report-name">${escapeHtml(a.title)}</span>${severityBadge(a.severity)}<button class="btn sm" data-entity-alert="${escapeHtml(a.id)}">Open</button></div>`).join('') : '<div class="empty">No linked alerts.</div>'}</div>
    <div class="flyout-section"><div class="flyout-section-title">Related cases</div>${entity.cases.length ? entity.cases.slice(0, 6).map((c) => `<div class="report-row"><span class="report-name">${escapeHtml(c.title)}</span>${statusBadge(c.status)}<button class="btn sm" data-entity-case="${escapeHtml(c.id)}">Open</button></div>`).join('') : '<div class="empty">No linked cases.</div>'}</div>
    <div class="flyout-section"><div class="flyout-section-title">Recent log evidence</div>${topLogs.length ? topLogs.map((l) => `<div class="entity-evidence-row"><span>${escapeHtml(l.source || 'Unknown source')} · ${escapeHtml(humanize(l.severity || 'info'))}</span><div>${escapeHtml(truncate(l.message, 240))}</div></div>`).join('') : '<div class="empty">No linked logs.</div>'}</div>
  `);
  document.querySelectorAll('[data-entity-alert]').forEach((button) => button.addEventListener('click', () => {
    const alertId = button.dataset.entityAlert;
    closeFlyout(); window.navigateTo('alerts');
    alertViewState = { mode: 'detail', alertId };
    renderSiemAlerts();
  }));
  document.querySelectorAll('[data-entity-case]').forEach((button) => button.addEventListener('click', () => {
    const caseId = button.dataset.entityCase;
    closeFlyout(); window.navigateTo('cases');
    caseViewState = { mode: 'detail', caseId };
    renderSiemCases();
  }));
}

document.addEventListener('click', async (event) => {
  const chip = event.target.closest?.('[data-entity-pivot]');
  if (!chip) return;
  const type = chip.dataset.entityPivot;
  const value = chip.dataset.entityValue;
  const entity = (await buildLocalEntitySignals()).find((item) => item.type === type && item.value.toLowerCase() === value.toLowerCase());
  if (entity) openEntitySignal(entity);
  else openFlyout(value, `<div class="panel"><div class="panel-header"><div class="panel-title">${escapeHtml(humanize(type))}</div></div><div class="flyout-desc">This indicator is part of the current investigation but has no matching record in the local signal index.</div></div>`);
});

function entityQuadrantSvg(entities) {
  const width = 800, height = 430, left = 66, top = 25, plotW = 690, plotH = 340;
  const x = (score) => left + (score / 100) * plotW;
  const y = (score) => top + plotH - (score / 100) * plotH;
  const points = entities.map((entity) => {
    const px = x(entity.certainty), py = y(entity.threat), radius = Math.min(14, 5 + Math.log2(entity.evidenceCount + 1) * 1.5);
    const payload = escapeHtml(JSON.stringify(entity));
    const color = entity.threat >= 70 && entity.certainty >= 70 ? '#f87171' : entity.threat >= 50 || entity.certainty >= 60 ? '#fbbf24' : '#55d6c2';
    return `<g class="entity-signal-point" role="button" tabindex="0" data-entity-profile="${payload}" aria-label="${escapeHtml(entity.value)}, threat ${entity.threat}, certainty ${entity.certainty}"><circle cx="${px}" cy="${py}" r="${radius + 4}" fill="${color}" opacity=".1"/><circle cx="${px}" cy="${py}" r="${radius}" fill="${color}" fill-opacity=".8" stroke="#dce7ee" stroke-opacity=".5"><title>${escapeHtml(entity.value)} · T ${entity.threat} · C ${entity.certainty} · ${entity.evidenceCount} evidence records</title></circle></g>`;
  }).join('');
  return `<div class="entity-quadrant"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Local entity threat and evidence strength quadrant">
    <rect x="${x(50)}" y="${top}" width="${plotW / 2}" height="${plotH / 2}" fill="rgba(248,113,113,.07)"/><rect x="${left}" y="${top}" width="${plotW / 2}" height="${plotH / 2}" fill="rgba(251,191,36,.04)"/><rect x="${x(50)}" y="${y(50)}" width="${plotW / 2}" height="${plotH / 2}" fill="rgba(251,191,36,.04)"/>
    <path d="M${x(50)} ${top}V${top + plotH} M${left} ${y(50)}H${left + plotW}" stroke="rgba(165,184,199,.25)" stroke-dasharray="4 5"/><rect x="${left}" y="${top}" width="${plotW}" height="${plotH}" fill="none" stroke="rgba(165,184,199,.2)"/>
    <text x="${left + 8}" y="${top + 18}" class="quadrant-label">ELEVATED SIGNAL</text><text x="${x(50) + 8}" y="${top + 18}" class="quadrant-label critical">HIGH THREAT / HIGH EVIDENCE</text>
    <text x="${left}" y="${top + plotH + 17}" class="quadrant-tick">0</text><text x="${x(50)}" y="${top + plotH + 17}" class="quadrant-tick">50</text><text x="${left + plotW}" y="${top + plotH + 17}" text-anchor="end" class="quadrant-tick">100</text>
    <text x="${left - 12}" y="${y(0) + 3}" text-anchor="end" class="quadrant-tick">0</text><text x="${left - 12}" y="${y(50) + 3}" text-anchor="end" class="quadrant-tick">50</text><text x="${left - 12}" y="${y(100) + 3}" text-anchor="end" class="quadrant-tick">100</text>
    <text x="${left + plotW / 2}" y="${height - 10}" class="quadrant-axis">EVIDENCE CONFIDENCE →</text><text x="16" y="${top + plotH / 2}" class="quadrant-axis" transform="rotate(-90 16 ${top + plotH / 2})">THREAT SEVERITY →</text>${points}</svg></div>`;
}

async function renderSiemAttackSignal() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> COMMAND</div><h1 class="page-title">Attack Signal</h1><div class="page-sub">Entity-centric view of IPs, domains, email addresses, and hashes found in your local alerts and logs. Scores use a transparent local heuristic.</div><div id="attackSignalStats" class="stat-ribbon"></div><div class="panel"><div class="panel-header"><div class="panel-title">Threat × Evidence Confidence</div><button class="btn sm" id="refreshAttackSignal">Refresh</button></div><div class="status-msg">Bubble size represents the number of linked records. Select a bubble for its profile. No network-flow or endpoint telemetry is assumed.</div><div id="attackQuadrant" class="loading"><span class="spinner"></span>Building local entity view…</div></div><div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Highest local signal</div></div><div id="attackSignalTop"></div></div><div class="panel"><div class="panel-header"><div class="panel-title">Scoring method</div></div><div class="status-msg">Threat combines highest linked severity with bounded alert and log recurrence. Evidence confidence rises with linked alerts, log volume, and distinct sources. It is a triage aid only; validate against source evidence.</div></div></div>`;
  const load = async () => {
    const entities = await buildLocalEntitySignals();
    const high = entities.filter((e) => e.threat >= 70 && e.certainty >= 70);
    document.getElementById('attackSignalStats').innerHTML = [['Tracked entities', entities.length, 'entities'], ['High signal', high.length, 'alerts'], ['Linked alerts', entities.reduce((n, e) => n + e.alerts.length, 0), 'alerts'], ['Evidence records', entities.reduce((n, e) => n + e.evidenceCount, 0), 'logs']]
      .map(([label, value, page]) => `<button class="stat-card" data-stat-page="${page}" title="Open ${escapeHtml(label)}"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span><span class="stat-open-hint">Open view →</span></button>`).join('');
    wireStatLinks(document.getElementById('attackSignalStats'));
    const chart = document.getElementById('attackQuadrant');
    chart.className = entities.length ? '' : 'empty';
    chart.innerHTML = entities.length ? entityQuadrantSvg(entities) : 'No IPs, domains, email addresses, or hashes found in local alerts or logs.';
    chart.querySelectorAll('[data-entity-profile]').forEach((point) => point.addEventListener('click', () => openEntitySignal(JSON.parse(point.dataset.entityProfile))));
    chart.querySelectorAll('[data-entity-profile]').forEach((point) => point.addEventListener('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); point.click(); } }));
    document.getElementById('attackSignalTop').innerHTML = entities.slice(0, 8).map((e) => `<div class="report-row"><button class="entity-table-value" data-entity-profile="${escapeHtml(JSON.stringify(e))}">${escapeHtml(e.value)}</button><span class="mono-score">T:${e.threat} · C:${e.certainty}</span><span>${e.evidenceCount} records</span></div>`).join('') || '<div class="empty">No entities to rank yet.</div>';
    document.querySelectorAll('#attackSignalTop [data-entity-profile]').forEach((button) => button.addEventListener('click', () => openEntitySignal(JSON.parse(button.dataset.entityProfile))));
  };
  document.getElementById('refreshAttackSignal').addEventListener('click', load);
  await load();
}

async function renderSiemEntityExplorer() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> COMMAND</div><h1 class="page-title">Entity Explorer</h1><div class="page-sub">Pivot from an indicator to its local alert, log, and case evidence.</div><div class="filter-bar"><input class="field-input" id="entitySearch" placeholder="Search IP, domain, hash, or email…"/><select class="field-select" id="entityTypeFilter"><option value="">All entity types</option><option value="ip">IP</option><option value="domain">Domain</option><option value="email">Email</option><option value="hash">Hash</option></select><span id="entityCount" class="filter-count"></span></div><div class="panel"><div class="panel-header"><div class="panel-title">Observed Entities</div><button class="btn sm" id="refreshEntityExplorer">Refresh</button></div><div id="entityExplorerList" class="loading"><span class="spinner"></span>Loading entities…</div></div>`;
  let entities = await buildLocalEntitySignals();
  const paint = () => {
    const query = document.getElementById('entitySearch').value.trim().toLowerCase();
    const type = document.getElementById('entityTypeFilter').value;
    const filtered = entities.filter((e) => (!type || e.type === type) && (!query || e.value.toLowerCase().includes(query)));
    document.getElementById('entityCount').textContent = `${filtered.length} / ${entities.length} entities`;
    const list = document.getElementById('entityExplorerList');
    list.className = filtered.length ? '' : 'empty';
    list.innerHTML = filtered.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Entity</th><th>Type</th><th>Threat</th><th>Confidence</th><th>Alerts</th><th>Logs</th><th>Sources</th></tr></thead><tbody>${filtered.map((e) => `<tr class="clickable" data-entity-profile="${escapeHtml(JSON.stringify(e))}"><td class="entity-table-value">${escapeHtml(e.value)}</td><td>${escapeHtml(humanize(e.type))}</td><td><span class="mono-score">${e.threat}</span></td><td><span class="mono-score">${e.certainty}</span></td><td>${e.alerts.length}</td><td>${e.logs.length}</td><td>${escapeHtml(e.sources.slice(0, 3).join(', '))}</td></tr>`).join('')}</tbody></table></div>` : 'No entities match these filters.';
    list.querySelectorAll('[data-entity-profile]').forEach((row) => row.addEventListener('click', () => openEntitySignal(JSON.parse(row.dataset.entityProfile))));
  };
  document.getElementById('entitySearch').addEventListener('input', paint);
  document.getElementById('entityTypeFilter').addEventListener('change', paint);
  document.getElementById('refreshEntityExplorer').addEventListener('click', async () => { entities = await buildLocalEntitySignals(); paint(); });
  paint();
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
    <div class="graph-wrap" data-interactive="true" aria-label="Interactive investigation graph">
      <div class="graph-controls" aria-label="Graph controls"><button type="button" data-graph-zoom="in" aria-label="Zoom in" title="Zoom in">+</button><button type="button" data-graph-zoom="out" aria-label="Zoom out" title="Zoom out">−</button><button type="button" data-graph-zoom="reset" title="Reset view">Reset</button><span>Drag to pan · Scroll to zoom</span></div>
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;min-height:${Math.min(height, 420)}px">
        <g data-graph-canvas>
        ${nodes}
        <g class="graph-node" role="button" tabindex="0" data-graph-detail="${escapeHtml(JSON.stringify({ title: center.label, type: 'Investigation subject', value: center.label }))}" aria-label="View ${escapeHtml(center.label)} details">
        <circle cx="${cx}" cy="${cy}" r="24" fill="${center.color || 'var(--accent)'}" fill-opacity="0.22" stroke="${center.color || 'var(--accent)'}" stroke-width="2.5" />
        <text x="${cx}" y="${cy + 6}" text-anchor="middle" font-size="17">${center.glyph || '●'}</text>
        <title>${escapeHtml(center.label)}</title>
        <text x="${cx}" y="${cy + 42}" text-anchor="middle" font-size="12" font-weight="700" fill="var(--text)">${escapeHtml(truncate(center.label, 20))}</text>
        </g>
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
        <button type="button" class="funnel-node" data-stat-page="${['logs','alerts','cases'][i]}" title="Open ${escapeHtml(n.label)}">
          <div class="funnel-circle">${n.value}</div>
          <div class="funnel-label"><strong>${escapeHtml(n.label)}</strong>${escapeHtml(n.sub)}</div>
        </button>
      `
        )
        .join('')}
    </div>
  `;
}

function hourlyBarChart(logsByHour, rangeHours = 24) {
  const max = Math.max(1, ...logsByHour.map((h) => h.count));
  const bucket = rangeHours / 24;
  const agoLabel = (hours) => hours < 24 ? `${Math.round(hours)}h` : `${(hours / 24).toFixed(1)}d`;
  return `
    <div class="bar-chart">
      ${logsByHour
        .map(
          (h, i) => `
        <button type="button" class="bar-col" data-stat-page="logs" title="${h.count} events, about ${agoLabel((23 - i) * bucket)} ago · Open Search & Hunt">
          <div class="bar" style="height:${Math.max(2, (h.count / max) * 100)}%"></div>
          ${i % 4 === 0 ? `<div class="bar-hour">-${agoLabel((23 - i) * bucket)}</div>` : ''}
        </button>`
        )
        .join('')}
    </div>
  `;
}

async function renderSiemOverview() {
  const rangeHours = Number(window.siemTimeRangeHours) || 24;
  const rangeLabel = rangeHours < 24 ? `${rangeHours}h` : rangeHours % 24 ? `${rangeHours}h` : `${rangeHours / 24}d`;
  siemContent.innerHTML = `
    <div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> INVESTIGATE</div>
    <div class="siem-overview-head"><div><h1 class="page-title">Threat Center</h1></div><div class="toolbar"><button class="btn" id="loadDemoData">Load demo workspace</button><button class="btn" id="clearDemoData" hidden>Clear demo data</button></div></div>
    <div class="page-sub">One workspace for detection triage, investigation, and response recommendations. Your SIEM records stay on this device.</div>
    <div class="demo-banner" id="demoBanner" hidden><strong>DEMO DATA ACTIVE</strong><span>Sample events, alerts, and cases are mixed into this workspace and visibly tagged “DEMO”. Clear them anytime from here.</span></div>
    <div class="stat-ribbon" id="siemStats"><div class="loading"><span class="spinner"></span>Loading...</div></div>
    <section class="dashboard-view active" data-dashboard-panel="operations">
      <div class="panel"><div class="panel-header"><div class="panel-title">Signal Flow &middot; ${rangeLabel}</div><span class="dashboard-panel-hint">Logs → alerts → cases</span></div><div id="ovFunnel" class="loading"><span class="spinner"></span>Loading...</div></div>
    </section>
    <section class="dashboard-view" data-dashboard-panel="analytics">
      <div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Alerts by Severity</div></div><div id="ovDonut" class="loading"><span class="spinner"></span>Loading...</div></div><div class="panel"><div class="panel-header"><div class="panel-title">Log Volume &mdash; Last ${rangeLabel}</div></div><div id="ovBars" class="loading"><span class="spinner"></span>Loading...</div></div></div>
    </section>
    <section class="dashboard-view" data-dashboard-panel="investigations">
      <div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Recent Alerts</div><button class="btn sm" data-dashboard-open="alerts">View all</button></div><div id="ovRecentAlerts" class="loading"><span class="spinner"></span>Loading...</div></div><div class="panel"><div class="panel-header"><div class="panel-title">Recent Cases</div><button class="btn sm" data-dashboard-open="cases">View all</button></div><div id="ovRecentCases" class="loading"><span class="spinner"></span>Loading...</div></div></div>
    </section>
    <section class="dashboard-view" data-dashboard-panel="sources">
      <div class="panel"><div class="panel-header"><div class="panel-title">Top Log Sources</div><button class="btn sm" data-dashboard-open="source-health">Source health</button></div><div id="ovTopSources" class="loading"><span class="spinner"></span>Loading...</div></div>
    </section>
  `;

  siemContent.querySelectorAll('[data-dashboard-open]').forEach((button) => button.addEventListener('click', () => window.navigateTo(button.dataset.dashboardOpen)));

  const demoStatus = await window.api.siem.demo.status();
  const demoButton = document.getElementById('loadDemoData');
  const clearDemoButton = document.getElementById('clearDemoData');
  const demoBanner = document.getElementById('demoBanner');
  if (demoStatus.active) { clearDemoButton.hidden = false; demoBanner.hidden = false; demoButton.textContent = 'Demo workspace loaded'; demoButton.disabled = true; }
  demoButton.addEventListener('click', async () => { const result = await window.api.siem.demo.seed(); if (result.added) await renderSiemOverview(); });
  clearDemoButton.addEventListener('click', async () => { if (!confirm('Remove only Syscan demo logs, alerts, and cases from this device?')) return; await window.api.siem.demo.clear(); await renderSiemOverview(); });
  const data = await window.api.siem.overview(rangeHours);
  const entitySignals = await buildLocalEntitySignals();
  const criticalEntityCount = entitySignals.filter((entity) => entity.threat >= 70 && entity.certainty >= 70).length;
  const statsEl = document.getElementById('siemStats');
  if (statsEl) {
    statsEl.innerHTML = [
      [`Logs (${rangeLabel})`, data.logsToday, 'logs'],
      ['New Alerts', data.newAlerts, 'human-review'],
      ['Open Cases', data.openCases, 'cases'],
      ['High Signal Entities', criticalEntityCount, 'attack-signal'],
      ['Connected Integrations', data.totalConnections, 'connections'],
    ]
      .map(([label, value, page]) => `<button class="stat-card" data-stat-page="${page}" title="Open ${escapeHtml(label)}"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span><span class="stat-open-hint">Open view →</span></button>`)
      .join('');
    wireStatLinks(statsEl);
  }

  const funnelEl = document.getElementById('ovFunnel');
  if (funnelEl) {
    funnelEl.className = '';
    funnelEl.innerHTML = funnelWidget(data.logsToday, data.totalAlerts, data.openCases);
    wireStatLinks(funnelEl);
  }

  const donutEl = document.getElementById('ovDonut');
  if (donutEl) {
    donutEl.className = '';
    donutEl.innerHTML = donutChart(data.severityBreakdown || {});
    donutEl.querySelectorAll('[data-donut-severity]').forEach((item) => item.addEventListener('click', () => {
      pendingAlertSeverity = item.dataset.donutSeverity;
      window.navigateTo('alerts');
    }));
  }

  const barsEl = document.getElementById('ovBars');
  if (barsEl) {
    barsEl.className = '';
    barsEl.innerHTML = hourlyBarChart(data.logsByHour || [], rangeHours);
    wireStatLinks(barsEl);
  }

  const sourcesEl = document.getElementById('ovTopSources');
  if (sourcesEl) {
    const hasSources = (data.topSources || []).length > 0;
    sourcesEl.className = hasSources ? '' : 'empty';
    sourcesEl.innerHTML = hasSources
      ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Source</th><th>Events</th><th></th></tr></thead><tbody>${data.topSources.map((source) => `<tr><td>${escapeHtml(source.source)}</td><td>${source.count}</td><td><button class="btn sm" data-overview-source="${escapeHtml(source.source)}">View logs</button></td></tr>`).join('')}</tbody></table></div>`
      : 'No log sources yet. Connect an integration to start ingesting data.';
    sourcesEl.querySelectorAll('[data-overview-source]').forEach((button) => button.addEventListener('click', () => { pendingSavedHuntFilters = { source: button.dataset.overviewSource, query: '', severity: '' }; window.navigateTo('logs'); }));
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

function tagChipsHtml(kind, record) {
  const tags = Array.isArray(record.tags) ? record.tags : [];
  return `<span class="tag-chip-row">${tags.map((tag) => `<button class="tag-chip" data-remove-tag-kind="${kind}" data-remove-tag-id="${escapeHtml(record.id)}" data-remove-tag-value="${escapeHtml(tag)}" title="Remove tag">#${escapeHtml(tag)} ×</button>`).join('')}<button class="tag-add" data-add-tag-kind="${kind}" data-add-tag-id="${escapeHtml(record.id)}">+ tag</button></span>`;
}

function wireTagActions(container, callback) {
  container.querySelectorAll('[data-add-tag-kind]').forEach((button) => button.addEventListener('click', async (event) => {
    event.stopPropagation(); const tag = prompt('Add a tag (up to 32 characters):'); if (!tag?.trim()) return;
    try { await window.api.siem.tags.add(button.dataset.addTagKind, button.dataset.addTagId, tag.trim()); callback?.(); }
    catch (error) { alert(error.message); }
  }));
  container.querySelectorAll('[data-remove-tag-kind]').forEach((button) => button.addEventListener('click', async (event) => {
    event.stopPropagation(); await window.api.siem.tags.remove(button.dataset.removeTagKind, button.dataset.removeTagId, button.dataset.removeTagValue); callback?.();
  }));
}

async function renderLogInvestigation(logId) {
  const [logs, alerts] = await Promise.all([window.api.siem.listLogs(), window.api.siem.listAlerts()]);
  const log = logs.find((item) => item.id === logId);
  if (!log) { logInvestigationId = null; return renderSiemLogs(); }
  const linkedAlerts = alerts.filter((alert) => (alert.relatedLogIds || []).includes(log.id));
  const entities = extractEntities(`${log.source || ''} ${log.message || ''}`);
  window.syscanInvestigationContext = { surface: 'detail', kind: 'log', id: log.id, title: `Log investigation · ${String(log.source || '').slice(0, 100)}`, severity: log.severity, description: String(log.message || '').slice(0, 2000), linkedAlerts: linkedAlerts.map((alert) => ({ title: alert.title, severity: alert.severity, status: alert.status })), indicators: entities.slice(0, 20) };
  const graphNodes = [...linkedAlerts.slice(0, 3).map((alert) => ({ id: alert.id, label: truncate(alert.title, 28), kind: 'alert' })), ...entities.slice(0, 4).map((entity) => ({ id: entity.value, label: truncate(entity.value, 28), kind: 'entity' }))];
  const graphSvg = graphNodes.length ? `<div class="relationship-map"><svg viewBox="0 0 900 230" role="img" aria-label="Local relationship map connecting this log to alerts and extracted entities"><defs><filter id="mapGlow"><feGaussianBlur stdDeviation="4" result="blur"/><feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>${graphNodes.map((node, index) => { const side = index < linkedAlerts.slice(0, 3).length ? 'left' : 'right'; const idx = side === 'left' ? index : index - linkedAlerts.slice(0, 3).length; const x = side === 'left' ? 155 : 745; const y = 42 + idx * 52; const textAttrs = side === 'left' ? 'x="16" text-anchor="start"' : 'x="-16" text-anchor="end"'; return `<path d="M450 115 C ${side === 'left' ? 330 : 570} 115 ${side === 'left' ? 270 : 630} ${y} ${x} ${y}" class="relationship-edge"/><g class="relationship-node ${node.kind}" tabindex="0" role="button" data-map-kind="${node.kind}" data-map-id="${escapeHtml(node.id)}" transform="translate(${x},${y})"><circle r="9"/><text ${textAttrs} y="4">${escapeHtml(node.label)}</text></g>`; }).join('')}<g class="relationship-node event" transform="translate(450,115)"><circle r="24"/><text text-anchor="middle" y="4">EVENT</text></g></svg><div class="relationship-legend"><span>Event</span><span>Related alert</span><span>Extracted entity</span></div></div>` : '<div class="empty">Add linked alerts or entities to map relationships for this event.</div>';
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> INVESTIGATION</div><button class="btn sm" id="backToLogSearch">← Search & Hunt</button><div class="detail-header"><div><h1 class="page-title">Log Investigation</h1><div class="page-sub">${escapeHtml(log.source || 'Unknown source')} · ${new Date(log.createdAt).toLocaleString()}</div></div><div class="toolbar">${severityBadge(log.severity)}<button class="btn primary" id="promoteInvestigatedLog">Promote to Alert</button></div></div><div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Event evidence</div></div><p class="investigation-message">${escapeHtml(log.message || '')}</p><div class="investigation-tags">${tagChipsHtml('log', log)}</div><details class="raw-json" open><summary>Raw event</summary><pre>${escapeHtml(JSON.stringify(log.raw, null, 2))}</pre></details></div><div class="panel"><div class="panel-header"><div class="panel-title">Linked alerts · ${linkedAlerts.length}</div></div><div id="logInvestigationAlerts">${linkedAlerts.length ? linkedAlerts.map((alert) => `<div class="list-row clickable" data-open-linked-alert="${alert.id}"><div class="list-row-main"><strong>${escapeHtml(alert.title)}</strong><div class="list-row-sub">${escapeHtml(alert.source || '')}</div></div>${severityBadge(alert.severity)}${statusBadge(alert.status)}</div>`).join('') : '<div class="empty">No alert is linked to this event yet.</div>'}</div></div></div><div class="panel"><div class="panel-header"><div class="panel-title">Evidence relationship map</div><span class="badge badge-neutral">LOCAL RECORDS</span></div>${graphSvg}<div class="entity-chip-list">${entities.length ? entities.map((entity) => `<button class="entity-chip" data-pivot-entity="${escapeHtml(entity.value)}">${escapeHtml(entity.type)} · ${escapeHtml(entity.value)}</button>`).join('') : '<span class="muted">No recognized entities in this event.</span>'}</div><div class="investigation-footer"><span>Local event ID · <code>${escapeHtml(log.id)}</code></span><span>Human analyst executes any response action.</span></div></div>`;
  document.getElementById('backToLogSearch').addEventListener('click', () => { logInvestigationId = null; renderSiemLogs(); });
  document.getElementById('promoteInvestigatedLog').addEventListener('click', async () => { if (!confirm('Create an alert from this log entry?')) return; const alertRecord = await window.api.siem.promoteLogToAlert(log.id); window.navigateTo('alerts'); if (alertRecord) openAlertFlyout(alertRecord); });
  wireTagActions(siemContent, () => renderLogInvestigation(logId));
  siemContent.querySelectorAll('[data-open-linked-alert]').forEach((item) => item.addEventListener('click', () => { window.navigateTo('alerts'); alertViewState = { mode: 'detail', alertId: item.dataset.openLinkedAlert }; renderSiemAlerts(); }));
  siemContent.querySelectorAll('[data-map-kind="alert"]').forEach((item) => item.addEventListener('click', () => { window.navigateTo('alerts'); alertViewState = { mode: 'detail', alertId: item.dataset.mapId }; renderSiemAlerts(); }));
  siemContent.querySelectorAll('[data-map-kind="entity"]').forEach((item) => item.addEventListener('click', () => { window.navigateTo('entities'); setTimeout(() => { const search = document.getElementById('entitySearch'); if (search) { search.value = item.dataset.mapId; search.dispatchEvent(new Event('input')); } }, 0); }));
  siemContent.querySelectorAll('.relationship-node[role="button"]').forEach((item) => item.addEventListener('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); item.click(); } }));
  siemContent.querySelectorAll('[data-pivot-entity]').forEach((item) => item.addEventListener('click', () => { window.navigateTo('entities'); setTimeout(() => { const search = document.getElementById('entitySearch'); if (search) { search.value = item.dataset.pivotEntity; search.dispatchEvent(new Event('input')); } }, 0); }));
}

async function renderSiemLogs() {
  if (logInvestigationId) return renderLogInvestigation(logInvestigationId);
  siemContent.innerHTML = `
    <h1 class="page-title">Threat Hunting</h1>
    <div class="page-sub">Events from configured sources refresh automatically while the app is open. Filter, inspect the raw payload, and promote anything relevant to an Alert.</div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Log Stream</div>
        <div class="toolbar"><button class="btn" id="importLogsBtn">Import CSV / JSON</button><input type="file" id="importLogsFile" accept=".csv,.json,.jsonl,.ndjson,application/json,text/csv" hidden/><button class="btn" id="saveCurrentHuntBtn">Save Hunt</button><button class="btn" id="toggleLogLiveTail">Pause auto-refresh</button><button class="btn" id="refreshLogsBtn">Refresh</button></div>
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
  document.getElementById('toggleLogLiveTail').addEventListener('click', (event) => {
    if (siemLiveTailTimer) {
      clearInterval(siemLiveTailTimer);
      siemLiveTailTimer = null;
      event.currentTarget.textContent = 'Resume auto-refresh';
      event.currentTarget.classList.remove('live-tail-active');
    } else {
      loadSiemLogs();
      siemLiveTailTimer = setInterval(loadSiemLogs, 30000);
      event.currentTarget.textContent = 'Pause auto-refresh';
      event.currentTarget.classList.add('live-tail-active');
    }
  });
  document.getElementById('refreshLogsBtn').addEventListener('click', loadSiemLogs);
  const importPicker = document.getElementById('importLogsFile');
  document.getElementById('importLogsBtn').addEventListener('click', () => importPicker.click());
  importPicker.addEventListener('change', async () => {
    const file = importPicker.files?.[0]; if (!file) return;
    try {
      if (file.size > 8 * 1024 * 1024) throw new Error('Please keep imports below 8 MB per file.');
      const text = await file.text(); let entries;
      if (/\.csv$/i.test(file.name)) entries = parseSiemCsvEvents(text);
      else {
        try { const parsed = JSON.parse(text); entries = Array.isArray(parsed) ? parsed : Array.isArray(parsed.events) ? parsed.events : [parsed]; }
        catch (_) { entries = text.split(/\r?\n/).filter((line) => line.trim()).map((line) => JSON.parse(line)); }
      }
      if (!entries.length) throw new Error('No event rows were found in that file.');
      const accepted = entries.slice(0, 5000);
      if (!confirm(`Import ${accepted.length} local event rows from “${file.name}”? Enabled detection rules will run, and configured alert notifications may be sent.`)) return;
      const result = await window.api.siem.importLogs({ source: file.name.slice(0, 150), entries: accepted });
      alert(`Imported ${result.count} local log records.`); await loadSiemLogs();
    } catch (error) { alert(`Import failed: ${error.message || String(error)}`); }
    finally { importPicker.value = ''; }
  });
  document.getElementById('saveCurrentHuntBtn').addEventListener('click', async () => {
    const filters = {
      query: document.getElementById('logFilterText').value.trim(),
      severity: document.getElementById('logFilterSeverity').value,
      source: document.getElementById('logFilterSource').value,
    };
    if (!filters.query && !filters.severity && !filters.source) {
      alert('Set at least one search, severity, or source filter before saving a hunt.');
      return;
    }
    const name = prompt('Name this saved hunt:', filters.query ? truncate(filters.query, 70) : 'Filtered log hunt');
    if (!name?.trim()) return;
    await window.api.siem.savedHunts.save({ name: name.trim(), filters });
    alert('Hunt saved locally.');
  });
  document.getElementById('logFilterText').addEventListener('input', renderFilteredLogs);
  document.getElementById('logFilterSeverity').addEventListener('change', renderFilteredLogs);
  document.getElementById('logFilterSource').addEventListener('change', renderFilteredLogs);
  await loadSiemLogs();
  siemLiveTailTimer = setInterval(loadSiemLogs, 30000);
}

async function loadSiemLogs() {
  const [logs, bookmarks] = await Promise.all([window.api.siem.listLogs(), window.api.siem.evidenceBookmarks.list()]);
  allLogsCache = logs;
  evidenceBookmarkByLog = new Map(bookmarks.map((bookmark) => [bookmark.logId, bookmark]));
  const sourceSel = document.getElementById('logFilterSource');
  if (sourceSel) {
    const sources = [...new Set(allLogsCache.map((l) => l.source))].sort();
    const current = sourceSel.value;
    sourceSel.innerHTML = '<option value="">All sources</option>' + sources.map((s) => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`).join('');
    sourceSel.value = current;
  }
  if (pendingSavedHuntFilters) {
    document.getElementById('logFilterText').value = pendingSavedHuntFilters.query || '';
    document.getElementById('logFilterSeverity').value = pendingSavedHuntFilters.severity || '';
    if (sourceSel) sourceSel.value = pendingSavedHuntFilters.source || '';
    pendingSavedHuntFilters = null;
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
    if (text && !(`${l.message} ${l.source} ${(l.tags || []).join(' ')}`.toLowerCase().includes(text))) return false;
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
              ${tagChipsHtml('log', l)}
              <details class="raw-json"><summary>raw</summary><pre>${escapeHtml(JSON.stringify(l.raw, null, 2))}</pre></details>
            </td>
            <td class="log-actions-cell"><div class="log-row-actions">
              <button class="btn sm primary" data-investigate-log="${l.id}">Investigate</button>
              ${evidenceBookmarkByLog.has(l.id) ? `<button class="btn sm primary" data-remove-bookmark="${evidenceBookmarkByLog.get(l.id).id}">Bookmarked</button>` : `<button class="btn sm" data-add-bookmark="${l.id}">Bookmark</button>`}
              <button class="btn sm" data-promote="${l.id}">Promote to Alert</button>
              <button class="btn sm" data-del="${l.id}">Delete</button>
            </div></td>
          </tr>`
          )
          .join('')}
      </tbody>
    </table></div>
  `;
  listEl.querySelectorAll('[data-promote]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      if (!confirm('Create an alert from this log entry?')) return;
      await window.api.siem.promoteLogToAlert(btn.dataset.promote);
      loadSiemLogs();
    })
  );
  listEl.querySelectorAll('[data-investigate-log]').forEach((btn) => btn.addEventListener('click', () => { logInvestigationId = btn.dataset.investigateLog; renderLogInvestigation(logInvestigationId); }));
  wireTagActions(listEl, loadSiemLogs);
  listEl.querySelectorAll('[data-add-bookmark]').forEach((btn) => btn.addEventListener('click', async () => {
    await window.api.siem.evidenceBookmarks.add(btn.dataset.addBookmark);
    await loadSiemLogs();
  }));
  listEl.querySelectorAll('[data-remove-bookmark]').forEach((btn) => btn.addEventListener('click', async () => {
    await window.api.siem.evidenceBookmarks.delete(btn.dataset.removeBookmark);
    await loadSiemLogs();
  }));
  listEl.querySelectorAll('[data-del]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      await window.api.siem.deleteLog(btn.dataset.del);
      loadSiemLogs();
    })
  );
}

async function renderSavedHuntsAndEvidence() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> INVESTIGATE</div><h1 class="page-title">Saved Hunts & Evidence</h1><div class="page-sub">Keep useful filter combinations and bookmark local log evidence for later case work. Bookmarks store a message snapshot without the raw event payload.</div><div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Saved Hunts</div><button class="btn sm" id="refreshSavedHunts">Refresh</button></div><div id="savedHuntsList" class="loading"><span class="spinner"></span>Loading hunts…</div></div><div class="panel"><div class="panel-header"><div class="panel-title">Evidence Bookmarks</div><button class="btn sm" id="openLogHunt">Search & Hunt</button></div><div id="evidenceBookmarksList" class="loading"><span class="spinner"></span>Loading evidence…</div></div></div>`;
  const load = async () => {
    const [hunts, bookmarks] = await Promise.all([window.api.siem.savedHunts.list(), window.api.siem.evidenceBookmarks.list()]);
    const huntsEl = document.getElementById('savedHuntsList');
    const bookmarksEl = document.getElementById('evidenceBookmarksList');
    huntsEl.className = hunts.length ? '' : 'empty';
    huntsEl.innerHTML = hunts.length ? hunts.map((hunt) => {
      const f = hunt.filters || {};
      const description = [f.query && `Query: ${f.query}`, f.severity && `Severity: ${humanize(f.severity)}`, f.source && `Source: ${f.source}`].filter(Boolean).join(' · ');
      return `<div class="saved-hunt-row"><div><strong>${escapeHtml(hunt.name)}</strong><small>${escapeHtml(description || 'No filters')}</small><small>Saved ${timeAgo(hunt.createdAt)}</small></div><div class="toolbar"><button class="btn sm primary" data-run-hunt="${escapeHtml(hunt.id)}">Run</button><button class="btn sm" data-delete-hunt="${escapeHtml(hunt.id)}">Delete</button></div></div>`;
    }).join('') : 'No saved hunts yet. Add filters in Search & Hunt, then choose Save Hunt.';
    bookmarksEl.className = bookmarks.length ? '' : 'empty';
    bookmarksEl.innerHTML = bookmarks.length ? bookmarks.map((bookmark) => `<div class="saved-hunt-row"><div><strong>${escapeHtml(bookmark.source || 'Unknown source')} · ${escapeHtml(humanize(bookmark.severity || 'info'))}</strong><small>${new Date(bookmark.observedAt).toLocaleString()}</small><span>${escapeHtml(truncate(bookmark.message, 320))}</span></div><div class="toolbar"><button class="btn sm" data-hunt-bookmark="${escapeHtml(bookmark.id)}">Hunt</button><button class="btn sm" data-delete-bookmark="${escapeHtml(bookmark.id)}">Remove</button></div></div>`).join('') : 'No evidence bookmarked yet. Use Bookmark on a log row to keep a message snapshot here.';
    huntsEl.querySelectorAll('[data-run-hunt]').forEach((button) => button.addEventListener('click', () => {
      const hunt = hunts.find((item) => item.id === button.dataset.runHunt);
      pendingSavedHuntFilters = { query: hunt?.filters?.query || '', severity: hunt?.filters?.severity || '', source: hunt?.filters?.source || '' };
      window.navigateTo('logs');
    }));
    huntsEl.querySelectorAll('[data-delete-hunt]').forEach((button) => button.addEventListener('click', async () => {
      await window.api.siem.savedHunts.delete(button.dataset.deleteHunt);
      await load();
    }));
    bookmarksEl.querySelectorAll('[data-hunt-bookmark]').forEach((button) => button.addEventListener('click', () => {
      const item = bookmarks.find((entry) => entry.id === button.dataset.huntBookmark);
      pendingSavedHuntFilters = { query: item?.message || '', severity: item?.severity || '', source: item?.source || '' };
      window.navigateTo('logs');
    }));
    bookmarksEl.querySelectorAll('[data-delete-bookmark]').forEach((button) => button.addEventListener('click', async () => {
      await window.api.siem.evidenceBookmarks.delete(button.dataset.deleteBookmark);
      await load();
    }));
  };
  document.getElementById('refreshSavedHunts').addEventListener('click', load);
  document.getElementById('openLogHunt').addEventListener('click', () => window.navigateTo('logs'));
  await load();
}

async function renderSiemSourceHealth() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> CONNECTORS</div><h1 class="page-title">Source Health</h1><div class="page-sub">Observed activity calculated from locally stored events. “Quiet” means no event arrived in the last 24 hours; it does not prove a connector is broken.</div><div id="sourceHealthStats" class="stat-ribbon"></div><div class="panel"><div class="panel-header"><div class="panel-title">Observed Log Sources</div><button class="btn sm" id="refreshSourceHealth">Refresh</button></div><div id="sourceHealthTable" class="loading"><span class="spinner"></span>Calculating source activity…</div></div>`;
  const load = async () => {
    const logs = await window.api.siem.listLogs();
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    const sources = new Map();
    for (const log of logs) {
      const name = String(log.source || 'Unknown source');
      if (!sources.has(name)) sources.set(name, { source: name, total: 0, lastSeen: 0, recent24h: 0, severity: {} });
      const row = sources.get(name);
      row.total++;
      row.lastSeen = Math.max(row.lastSeen, Number(log.createdAt) || 0);
      if ((Number(log.createdAt) || 0) >= cutoff) row.recent24h++;
      const severity = log.severity || 'info';
      row.severity[severity] = (row.severity[severity] || 0) + 1;
    }
    const rows = [...sources.values()].sort((a, b) => b.lastSeen - a.lastSeen);
    const active = rows.filter((row) => row.lastSeen >= cutoff).length;
    const stats = document.getElementById('sourceHealthStats');
    stats.innerHTML = [['Observed sources', rows.length, 'connections'], ['Active · 24h', active, 'logs'], ['Quiet · 24h', rows.length - active, 'connections'], ['Events · 24h', rows.reduce((sum, row) => sum + row.recent24h, 0), 'logs']]
      .map(([label, value, page]) => `<button class="stat-card" data-stat-page="${page}"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span><span class="stat-open-hint">Open view →</span></button>`).join('');
    wireStatLinks(stats);
    const table = document.getElementById('sourceHealthTable');
    table.className = rows.length ? '' : 'empty';
    table.innerHTML = rows.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Source</th><th>Observed status</th><th>Events · 24h</th><th>Total retained</th><th>Last event</th><th>Severity mix</th><th></th></tr></thead><tbody>${rows.map((row) => `<tr><td>${escapeHtml(row.source)}</td><td>${row.lastSeen >= cutoff ? '<span class="badge badge-ok">ACTIVE</span>' : '<span class="badge badge-warn">QUIET</span>'}</td><td>${row.recent24h}</td><td>${row.total}</td><td>${row.lastSeen ? timeAgo(row.lastSeen) : '—'}</td><td>${Object.entries(row.severity).map(([severity, count]) => `${escapeHtml(humanize(severity))} ${count}`).join(' · ')}</td><td><button class="btn sm" data-open-source-logs="${escapeHtml(row.source)}">View logs</button></td></tr>`).join('')}</tbody></table></div>` : 'No source activity has been recorded yet. Ingest events through an available integration to build a local baseline.';
    table.querySelectorAll('[data-open-source-logs]').forEach((button) => button.addEventListener('click', () => { pendingSavedHuntFilters = { source: button.dataset.openSourceLogs, query: '', severity: '' }; window.navigateTo('logs'); }));
  };
  document.getElementById('refreshSourceHealth').addEventListener('click', load);
  await load();
}

async function renderSiemPipelines() {
  siemContent.innerHTML = `
    <div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> CONNECTORS</div>
    <div class="siem-overview-head"><div><h1 class="page-title">Pipelines</h1><div class="page-sub">Development, deployment and platform logs are kept in this local queue, separate from security incidents.</div></div><button class="btn primary" id="pipelineSyncBtn">↻ Sync GitHub failures</button></div>
    <div class="stat-ribbon" id="pipelineStats"></div>
    <div class="siem-grid-2">
      <section class="panel"><div class="panel-header"><div class="panel-title">${brandLogoHtml('GitHub', 'integration-provider-logo')}GitHub Actions connection</div><span id="githubConnectionState" class="badge badge-neutral">NOT CONNECTED</span></div>
        <p class="status-msg">Use a fine-grained personal access token with Actions read access and repository metadata read access. The token is encrypted in the local credential vault. Sync only retrieves failed workflow runs; it does not create cases or notify anyone.</p>
        <label class="field-label block">Personal access token<input class="field-input" id="githubPipelineToken" type="password" autocomplete="new-password" placeholder="ghp_… (leave blank to keep saved token)" /></label>
        <label class="field-label block">Repositories <span class="case-panel-hint">One owner/repository per line; up to 30</span><textarea class="field-textarea" id="githubPipelineRepos" rows="4" placeholder="owner/repository"></textarea></label>
        <div class="toolbar"><button class="btn" id="githubPipelineTest">✓ Test connection</button><button class="btn primary" id="githubPipelineSave">▣ Save connection</button></div><div id="githubPipelineMessage" class="status-msg"></div>
      </section>
      <section class="panel"><div class="panel-header"><div class="panel-title">Failure queue policy</div></div>
        <div class="pipeline-policy-list"><div><span class="pipeline-policy-icon">1</span><p><strong>Failure only</strong><br/>Successful and in-progress runs stay out of this queue.</p></div><div><span class="pipeline-policy-icon">2</span><p><strong>Separate workflow</strong><br/>A build or deploy failure is not automatically a security incident.</p></div><div><span class="pipeline-policy-icon">3</span><p><strong>Human state changes</strong><br/>Acknowledge or resolve after reviewing the run in GitHub.</p></div></div>
      </section>
    </div>
    <section class="panel"><div class="panel-header"><div class="panel-title">${brandLogoHtml('Vercel', 'integration-provider-logo')}Vercel deployment, build and runtime events</div><button class="btn primary" id="vercelPipelineSync">↻ Sync Vercel events</button></div><p class="status-msg">Connected projects poll recent deployment states, build events, and function runtime logs every minute and write deduplicated records to Logs and this queue. Configure a Vercel Log Drain for static, edge, firewall/WAF and request records; Syscan can import its JSON/NDJSON delivery export here.</p><div class="toolbar"><label class="btn" for="vercelDrainFile">＋ Import Log Drain JSON/NDJSON</label><input id="vercelDrainFile" type="file" accept=".json,.ndjson,.jsonl,.log,text/*,application/json" hidden /><span id="vercelPipelineMessage" class="status-msg"></span></div></section>
    <section class="panel"><div class="panel-header"><div class="panel-title">Pipeline events</div><div class="toolbar"><select class="field-select" id="pipelineStateFilter"><option value="">All states</option><option value="new">New</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option></select><button class="btn sm" id="pipelineRefresh">↻ Refresh</button></div></div><div id="pipelineRunsList" class="loading"><span class="spinner"></span>Loading pipeline events…</div></section>`;
  const config = await window.api.siem.pipelines.github.config();
  const tokenField = document.getElementById('githubPipelineToken');
  const reposField = document.getElementById('githubPipelineRepos');
  const connectionState = document.getElementById('githubConnectionState');
  reposField.value = (config.repositories || []).join('\n');
  if (config.configured) { connectionState.className = 'badge badge-ok'; connectionState.textContent = 'CONFIGURED'; }
  const message = document.getElementById('githubPipelineMessage');
  const data = () => ({ token: tokenField.value.trim(), repositories: reposField.value.trim() });
  const withMessage = async (callback) => { message.textContent = 'Working…'; message.className = 'status-msg'; try { const result = await callback(); message.textContent = result.message || 'Done.'; message.className = 'status-msg pipeline-success'; return result; } catch (error) { message.textContent = error.message || String(error); message.className = 'status-msg pipeline-error'; return null; } };
  document.getElementById('githubPipelineTest').addEventListener('click', async () => withMessage(async () => { const input = data(); const result = await window.api.siem.pipelines.github.test(input.token); return { ...result, message: `Connected to GitHub as ${result.username}.` }; }));
  document.getElementById('githubPipelineSave').addEventListener('click', async () => withMessage(async () => { const input = data(); if (input.token) await window.api.siem.pipelines.github.test(input.token); else if (!config.configured) throw new Error('Enter a GitHub token first.'); await window.api.siem.pipelines.github.save(input); config.configured = true; config.repositories = input.repositories.split(/[\s,;]+/).filter(Boolean); connectionState.className = 'badge badge-ok'; connectionState.textContent = 'CONFIGURED'; tokenField.value = ''; await paint(); return { message: 'Connection settings saved to the encrypted local vault.' }; }));
  const sync = () => withMessage(async () => { const input = data(); if (input.token) { await window.api.siem.pipelines.github.test(input.token); await window.api.siem.pipelines.github.save(input); config.configured = true; config.repositories = input.repositories.split(/[\s,;]+/).filter(Boolean); connectionState.className = 'badge badge-ok'; connectionState.textContent = 'CONFIGURED'; tokenField.value = ''; } const result = await window.api.siem.pipelines.github.sync(); await paint(); return { message: `Sync complete: ${result.count} failed runs found, ${result.added} new.` }; });
  document.getElementById('pipelineSyncBtn').addEventListener('click', sync);
  const vercelMessage = document.getElementById('vercelPipelineMessage');
  document.getElementById('vercelPipelineSync').addEventListener('click', async (event) => {
    const button = event.currentTarget; button.disabled = true; vercelMessage.textContent = 'Fetching runtime logs…';
    try { const result = await window.api.siem.pipelines.vercel.sync(); vercelMessage.textContent = `Read ${result.count} build/runtime records from ${result.deployments} deployments; ${result.added} new${result.errors ? `; ${result.errors} deployment requests unavailable` : ''}.`; await paint(); }
    catch (error) { vercelMessage.textContent = error.message || String(error); }
    finally { button.disabled = false; }
  });
  document.getElementById('vercelDrainFile').addEventListener('change', async (event) => {
    const file = event.target.files?.[0]; event.target.value = ''; if (!file) return;
    if (file.size > 8 * 1024 * 1024) { vercelMessage.textContent = 'Choose a file smaller than 8 MB.'; return; }
    try { const result = await window.api.siem.pipelines.vercel.import(await file.text()); vercelMessage.textContent = `Imported ${result.count} records; ${result.added} new.`; await paint(); }
    catch (error) { vercelMessage.textContent = error.message || String(error); }
  });
  document.getElementById('pipelineRefresh').addEventListener('click', paint);
  document.getElementById('pipelineStateFilter').addEventListener('change', paint);
  async function paint() {
    const runs = await window.api.siem.pipelines.list();
    const state = document.getElementById('pipelineStateFilter').value;
    const visible = runs.filter((run) => !state || run.state === state);
    const counts = ['new', 'acknowledged', 'resolved'].map((key) => runs.filter((run) => run.state === key).length);
    document.getElementById('pipelineStats').innerHTML = [['New failures', counts[0], 'new'], ['Acknowledged', counts[1], 'acknowledged'], ['Resolved', counts[2], 'resolved'], ['Repositories', config.repositories.length, '']].map(([label, value, key]) => `<button class="stat-card" data-pipeline-stat="${key}" title="Filter pipeline failures"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span><span class="stat-open-hint">${key ? 'Filter queue →' : 'Configured sources'}</span></button>`).join('');
    document.querySelectorAll('[data-pipeline-stat]').forEach((button) => button.addEventListener('click', () => { document.getElementById('pipelineStateFilter').value = button.dataset.pipelineStat; paint(); }));
    const list = document.getElementById('pipelineRunsList');
    list.className = visible.length ? '' : 'empty';
    list.innerHTML = visible.length ? `<div class="table-wrap"><table class="data-table pipeline-table"><thead><tr><th>State</th><th>Provider / project</th><th>Workflow / source</th><th>Details</th><th>Observed at</th><th>Actions</th></tr></thead><tbody>${visible.map((run) => { const isVercel = run.provider === 'vercel'; const detail = isVercel ? [run.wafAction && `WAF ${run.wafAction}`, run.clientIp && `IP ${run.clientIp}`, run.statusCode && `HTTP ${run.statusCode}`, run.requestPath].filter(Boolean).join(' · ') || run.message : `${run.branch || '—'} · ${humanize(run.conclusion)} · #${run.runNumber || ''}`; return `<tr><td><span class="badge ${run.state === 'resolved' ? 'badge-ok' : run.state === 'acknowledged' ? 'badge-neutral' : 'badge-high'}">${escapeHtml(humanize(run.state))}</span></td><td><strong>${escapeHtml(run.provider || 'github')}</strong><div class="pipeline-workflow">${escapeHtml(run.repository || '—')}</div></td><td>${escapeHtml(run.workflow || '—')}</td><td title="${escapeHtml(run.message || '')}">${escapeHtml(String(detail).slice(0, 360))}</td><td>${new Date(run.updatedAt).toLocaleString()}</td><td class="pipeline-actions">${run.url ? `<button class="btn sm" data-open-pipeline="${escapeHtml(run.url)}" title="Open source">↗ Open</button>` : ''}${run.state === 'new' ? `<button class="btn sm" data-pipeline-state="acknowledged" data-pipeline-id="${escapeHtml(run.id)}">✓ Acknowledge</button>` : ''}${run.state !== 'resolved' ? `<button class="btn sm" data-pipeline-state="resolved" data-pipeline-id="${escapeHtml(run.id)}">✓ Resolve</button>` : `<button class="btn sm" data-pipeline-state="new" data-pipeline-id="${escapeHtml(run.id)}">↺ Reopen</button>`}</td></tr>`; }).join('')}</tbody></table></div>` : (runs.length ? 'No pipeline events match this state filter.' : 'No pipeline events recorded. Sync GitHub or Vercel, or import a Vercel Log Drain export.');
    list.querySelectorAll('[data-open-pipeline]').forEach((button) => button.addEventListener('click', () => window.api.openExternal(button.dataset.openPipeline)));
    list.querySelectorAll('[data-pipeline-state]').forEach((button) => button.addEventListener('click', async () => { await window.api.siem.pipelines.update(button.dataset.pipelineId, button.dataset.pipelineState); await paint(); }));
  }
  await paint();
}

async function renderVulnerabilityReview() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> INTELLIGENCE</div><h1 class="page-title">AI Vulnerability Review</h1><div class="page-sub">Assess a CVE against an advisory and code you provide. Syscan reads only the selected files, sends supplied text to your configured AI provider, and drafts a report or patch for analyst review.</div>
    <div class="vuln-scope-banner"><span>✦</span><div><strong>AI-assisted review, not a dynamic security scan</strong><p>No code is executed and no patch is applied or pushed automatically. Review generated recommendations and test them in your own workflow.</p></div></div>
    <div class="siem-grid-2"><section class="panel"><div class="panel-header"><div class="panel-title">1 · Vulnerability source</div></div><label class="field-label block">CVE ID, advisory text, or article URL and relevant excerpt<textarea class="field-textarea" id="vulnSource" rows="8" placeholder="CVE-2026-XXXXX\n\nPaste the advisory details or relevant Public Threat Intel article excerpt here…"></textarea></label><div class="toolbar"><button class="btn" id="vulnPickAdvisory">▣ Choose advisory/PDF</button><button class="btn" id="vulnEnrichCve">↻ Enrich CVE · NVD + EPSS</button><select class="field-select" id="vulnIntelSelect"><option value="">Use a Public Threat Intel item…</option></select></div><div id="vulnAdvisoryFile" class="status-msg"></div></section>
    <section class="panel"><div class="panel-header"><div class="panel-title">2 · Optional affected code</div></div><label class="field-label block">Local file path<input class="field-input" id="vulnCodePath" placeholder="C:\\project\\src\\affected-file.js" /></label><button class="btn" id="vulnLoadCode">▣ Read selected file</button><div id="vulnCodeStatus" class="status-msg">Only the file you select is read; maximum 2 MB. Code is sent to the configured AI provider for assessment.</div><label class="field-label block">Or paste a small relevant code excerpt<textarea class="field-textarea" id="vulnCodeText" rows="5" placeholder="Paste only code relevant to the affected component…"></textarea></label></section></div>
    <section class="panel"><div class="vuln-run-row"><div><strong>Run AI assessment</strong><p>Review the source and code context before continuing. The assessment sends these contents to your configured AI provider.</p></div><button class="btn primary" id="runVulnerabilityReview">✦ Assess vulnerability</button></div><div id="vulnProgress" class="status-msg"></div></section>
    <section class="panel" id="vulnReportPanel" hidden><div class="panel-header"><div class="panel-title">Assessment report &amp; remediation draft</div><div class="toolbar"><button class="btn" id="vulnExportPdf">▣ Export PDF</button></div></div><div class="vuln-report-note">AI-generated findings can be incorrect. Verify affected versions and validate proposed changes against the original advisory and your code.</div><pre id="vulnReport" class="vuln-report"></pre><div class="vuln-remediation-note"><strong>Patch handoff</strong><span>Syscan does not apply or git-push AI changes in this workflow. Copy the reviewed diff into a branch, run tests, and use the existing GitHub connection for workflow status. An authenticated, branch-limited write integration with a per-push confirmation flow is required before direct push can be enabled.</span></div></section>`;
  let loadedAdvisoryName = '';
  let lastReport = '';
  const source = document.getElementById('vulnSource');
  const intelSelect = document.getElementById('vulnIntelSelect');
  try {
    const [kevItems, newsItems] = await Promise.all([window.api.siem.threatintel.fetch('cisakev'), window.api.siem.threatintel.fetch('thehackernews')]);
    const option = (item, detail) => `<option value="${escapeHtml(JSON.stringify({ title: item.title || item.cveID || '', detail, url: item.url || '' }))}">${escapeHtml(item.cveID || item.title || 'CVE')}</option>`;
    intelSelect.innerHTML += `<optgroup label="CISA Known Exploited Vulnerabilities">${kevItems.slice(0, 200).map((item) => option(item, `${item.cveID || ''} · ${item.vendorProject || ''} · ${item.product || ''} · ${item.vulnerabilityName || ''} · Added ${item.dateAdded || ''} · Ransomware use ${item.ransomwareUse || 'Unknown'}`)).join('')}</optgroup><optgroup label="The Hacker News">${newsItems.slice(0, 30).map((item) => option(item, `Article: ${item.title || ''}. Published: ${item.createdAt || ''}. Paste the relevant article excerpt below before assessment.`)).join('')}</optgroup>`;
  } catch (_) { /* Selecting a public-feed item is optional. */ }
  intelSelect.addEventListener('change', async () => { if (!intelSelect.value) return; try { const item = JSON.parse(intelSelect.value); source.value = `${item.title}\n${item.detail}${item.url ? `\nSource: ${item.url}` : ''}`; if (item.url && item.url.includes('thehackernews.com')) { const status = document.getElementById('vulnAdvisoryFile'); status.textContent = 'Loading the selected Public Threat Intel article…'; try { const article = await window.api.siem.vulnerability.fetchIntelArticle(item.url); source.value = `${item.title}\nSource: ${item.url}\n\n${article}`; status.textContent = 'Article text loaded. Review the excerpt before sending it to AI.'; } catch (error) { status.textContent = `${error.message || String(error)} Paste a relevant excerpt into the source field.`; } } } catch (_) {} });
  document.getElementById('vulnEnrichCve').addEventListener('click', async (event) => {
    const match = source.value.match(/CVE-\d{4}-\d+/i); if (!match) { document.getElementById('vulnAdvisoryFile').textContent = 'Enter a CVE ID in the source field first.'; return; }
    const button = event.currentTarget; button.disabled = true; document.getElementById('vulnAdvisoryFile').textContent = `Looking up ${match[0].toUpperCase()} in NVD and FIRST EPSS…`;
    try { const [nvd, epss] = await Promise.all([window.api.siem.osint.nvdSearch(match[0]), window.api.siem.osint.epssLookup(match[0])]); const details = nvd[0]; source.value += `\n\n[NVD vulnerability data — source: ${details?.url || 'NVD API'}]\n${JSON.stringify(details || { note: 'No NVD record found.' }, null, 2)}\n\n[FIRST EPSS exploitation probability — source: https://www.first.org/epss/]\n${JSON.stringify(epss, null, 2)}`; document.getElementById('vulnAdvisoryFile').textContent = 'NVD and EPSS data added. Review the source text before sending it to AI.'; }
    catch (error) { document.getElementById('vulnAdvisoryFile').textContent = error.message || String(error); }
    finally { button.disabled = false; }
  });
  document.getElementById('vulnPickAdvisory').addEventListener('click', async () => {
    try { const filePath = await window.api.siem.pickVulnerabilityFile(); if (!filePath) return; const file = await window.api.siem.vulnerability.readFile(filePath); loadedAdvisoryName = file.name; source.value = `${file.name}\n\n${file.content}`; document.getElementById('vulnAdvisoryFile').textContent = `Loaded ${file.name}${file.truncated ? ' (first 50,000 characters)' : ''}.`; }
    catch (error) { document.getElementById('vulnAdvisoryFile').textContent = error.message || String(error); }
  });
  document.getElementById('vulnLoadCode').addEventListener('click', async () => { try { const file = await window.api.siem.vulnerability.readFile(document.getElementById('vulnCodePath').value.trim()); document.getElementById('vulnCodeText').value = file.content; document.getElementById('vulnCodeStatus').textContent = `Loaded ${file.name}${file.truncated ? ' (truncated to 50,000 characters)' : ''}. This content will be sent to your configured AI provider when you assess.`; } catch (error) { document.getElementById('vulnCodeStatus').textContent = error.message || String(error); } });
  document.getElementById('runVulnerabilityReview').addEventListener('click', async (event) => {
    if (!source.value.trim()) { alert('Enter a CVE/advisory or choose an item from Public Threat Intel.'); return; }
    if (!confirm('Send the advisory and supplied code excerpt to your configured AI provider for analysis? No code will be executed or changed.')) return;
    const button = event.currentTarget; button.disabled = true; button.textContent = 'Assessing…'; document.getElementById('vulnProgress').textContent = 'Sending the supplied material for AI analysis…';
    try { lastReport = await window.api.siem.vulnerability.assess({ source: source.value, codeContext: document.getElementById('vulnCodeText').value }); document.getElementById('vulnReport').textContent = lastReport; document.getElementById('vulnReportPanel').hidden = false; document.getElementById('vulnProgress').textContent = `Assessment draft ready${loadedAdvisoryName ? ` for ${loadedAdvisoryName}` : ''}. No dynamic scan or patch application was performed.`; document.getElementById('vulnReportPanel').scrollIntoView({ behavior: 'smooth' }); }
    catch (error) { document.getElementById('vulnProgress').textContent = error.message || String(error); }
    finally { button.disabled = false; button.textContent = '✦ Assess vulnerability'; }
  });
  document.getElementById('vulnExportPdf').addEventListener('click', async () => { try { const result = await window.api.siem.vulnerability.exportPdf({ title: `Vulnerability assessment ${new Date().toISOString().slice(0, 10)}`, report: lastReport }); await window.api.openReport(result.name); } catch (error) { alert(error.message || String(error)); } });
}

async function renderSiemHealth() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> ADMIN & INSIGHTS</div><h1 class="page-title">System Health & Audit</h1><div class="page-sub">Device-local store counts, file sizes, configured connector inventory, retention setting, and a bounded audit history for key alert, case, tagging, and demo changes. Secrets are never included in this view.</div><div id="healthStats" class="stat-ribbon"></div><div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Local Storage</div><button class="btn sm" id="refreshHealth">Refresh</button></div><div id="healthStorage"></div></div><div class="panel"><div class="panel-header"><div class="panel-title">Configured Integration Inventory</div></div><div id="healthConnections"></div></div></div><div class="panel"><div class="panel-header"><div class="panel-title">Recent Local Audit Events</div><span class="badge badge-neutral">LAST 500</span></div><div id="auditTable" class="loading"><span class="spinner"></span>Loading audit events…</div></div>`;
  const load = async () => {
    const [summary, audit] = await Promise.all([window.api.siem.health.summary(), window.api.siem.audit.list()]);
    document.getElementById('healthStats').innerHTML = [['Logs', summary.counts.logs, 'logs'], ['Alerts', summary.counts.alerts, 'alerts'], ['Cases', summary.counts.cases, 'cases'], ['Rules', summary.counts.rules, 'rules'], ['Store size', formatBytes(summary.totalBytes), 'siem-health'], ['Retention', `${summary.retentionDays} days`, 'siem-health']].map(([label, value, page]) => `<button class="stat-card" data-stat-page="${page}"><span class="label">${escapeHtml(label)}</span><span class="value">${escapeHtml(String(value))}</span><span class="stat-open-hint">Open view →</span></button>`).join('');
    wireStatLinks(document.getElementById('healthStats'));
    document.getElementById('healthStorage').innerHTML = `<div class="health-summary"><strong>${formatBytes(summary.totalBytes)}</strong><span>Total local SIEM files</span><span>${summary.counts.auditEvents} recorded audit events · ${summary.retentionDays}-day retention</span></div><div class="table-wrap"><table class="data-table"><thead><tr><th>Local file</th><th>Size</th></tr></thead><tbody>${summary.storage.map((file) => `<tr><td class="mono">${escapeHtml(file.name)}</td><td>${formatBytes(file.bytes)}</td></tr>`).join('')}</tbody></table></div>`;
    const connections = document.getElementById('healthConnections');
    connections.innerHTML = summary.connections.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Integration</th><th>Type</th><th>Credential state</th></tr></thead><tbody>${summary.connections.map((item) => `<tr><td>${escapeHtml(item.label || item.id)}</td><td>${escapeHtml(humanize(item.type || 'integration'))}</td><td>${item.configured ? '<span class="badge badge-ok">CONFIGURED</span>' : '<span class="badge badge-neutral">NOT CONFIGURED</span>'}</td></tr>`).join('')}</tbody></table></div><div class="status-msg">Configured means credentials/settings exist locally; it does not claim the provider endpoint is currently reachable.</div>` : '<div class="empty">No integrations configured.</div>';
    const auditEl = document.getElementById('auditTable'); auditEl.className = audit.length ? '' : 'empty';
    auditEl.innerHTML = audit.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Record</th><th>Details</th></tr></thead><tbody>${audit.map((item) => `<tr><td>${new Date(item.createdAt).toLocaleString()}</td><td>${escapeHtml(item.actor)}</td><td><code>${escapeHtml(item.action)}</code></td><td>${escapeHtml(item.recordType)} ${escapeHtml(item.recordId)}</td><td>${escapeHtml(item.detail)}</td></tr>`).join('')}</tbody></table></div>` : 'No audited analyst changes yet.';
  };
  document.getElementById('refreshHealth').addEventListener('click', load); await load();
}

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB']; const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  return `${(bytes / (1024 ** index)).toFixed(index ? 1 : 0)} ${units[index]}`;
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------
function isDeceptionSource(source) {
  return /canary|honeytoken|deception/i.test(source || '');
}

function alertRowHtml(a) {
  const deception = isDeceptionSource(a.source);
  const triage = a.triage || { needsHuman: ['medium', 'high', 'critical'].includes(a.severity), queue: 'review', score: null, reasons: [] };
  return `
    <div class="list-row sev-row sev-${escapeHtml(a.severity || 'info')} clickable" data-view-alert="${a.id}">
      <div class="list-row-main">
        <div class="list-row-title">${deception ? '&#127794; ' : ''}${escapeHtml(a.title)}${a.count > 1 ? ` <span class="badge badge-neutral" title="Correlated/deduped repeats">&times;${a.count}</span>` : ''}</div>
        <div class="list-row-sub">${escapeHtml(a.source)} &middot; ${timeAgo(a.createdAt)}${triage.score !== null ? ` · Triage ${triage.score}/100` : ''}</div>
        ${tagChipsHtml('alert', a)}
      </div>
      <div class="list-row-badges">${deception ? badge('HONEY NEST', 'badge-deception') : ''}${severityBadge(a.severity)}${badge(triage.needsHuman ? 'HUMAN REVIEW' : 'MONITOR', triage.needsHuman ? 'badge-warn' : 'badge-neutral')}${statusBadge(a.status)}</div>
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
  const needsHuman = a.triage ? a.triage.needsHuman : ['medium', 'high', 'critical'].includes(a.severity);
  return `
    <div class="flyout-section">
      <div class="flyout-section-title">Status</div>
      <div class="list-row-badges" style="margin-bottom:10px">${deception ? badge('HONEY NEST', 'badge-deception') : ''}${severityBadge(a.severity)}${badge(needsHuman ? 'HUMAN REVIEW' : 'MONITOR', needsHuman ? 'badge-warn' : 'badge-neutral')}${statusBadge(a.status)}</div>
      <div class="triage-explanation"><strong>Local triage · ${a.triage?.score ?? '—'}/100</strong><ul>${(a.triage?.reasons || ['Review using severity and available evidence.']).map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')}</ul></div>
      ${tagChipsHtml('alert', a)}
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
  window.syscanInvestigationContext = {
    surface: 'preview', kind: 'alert', id: alert.id, title: String(alert.title || '').slice(0, 240),
    severity: alert.severity, status: alert.status, triage: alert.triage || null, source: String(alert.source || '').slice(0, 100),
    description: String(alert.description || '').slice(0, 1000), occurrences: alert.count || 1,
    linkedLogs: [], indicators: extractEntities(`${alert.title || ''} ${alert.description || ''}`).slice(0, 12),
  };
  window.refreshAiAssistantContext?.();
  window.syscanInvestigationContextPending = window.api.siem.listLogs().then((logs) => {
    const current = window.syscanInvestigationContext;
    if (!current || current.surface !== 'preview' || current.kind !== 'alert' || current.id !== alert.id || !document.getElementById('siemFlyout').classList.contains('open')) return;
    const linkedLogs = logs.filter((log) => (alert.relatedLogIds || []).includes(log.id));
    current.linkedLogs = linkedLogs.slice(0, 8).map((log) => ({ time: log.createdAt, source: String(log.source || '').slice(0, 80), severity: log.severity, summary: String(log.message || '').slice(0, 400) }));
    current.indicators = extractEntities(`${alert.title || ''} ${alert.description || ''} ${linkedLogs.map((log) => log.message).join(' ')}`).slice(0, 12);
    window.refreshAiAssistantContext?.();
  }).catch(() => {});
  wireAlertRowActions(document.getElementById('flyoutBody'), { ack: 'fy-ack', dismiss: 'fy-dismiss', opencase: 'fy-opencase' }, onChange);
  wireTagActions(document.getElementById('flyoutBody'), onChange || (() => renderSiemPage(window.currentPage)));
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
      if (!confirm('Acknowledge this alert and record that it has been reviewed?')) return;
      await window.api.siem.updateAlert(btn.dataset[toCamel(attrs.ack)], { status: 'acknowledged' });
      closeFlyout();
      refresh();
    })
  );
  container.querySelectorAll(`[data-${attrs.dismiss}]`).forEach((btn) =>
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!confirm('Dismiss this alert? It will remain in local records as dismissed.')) return;
      await window.api.siem.updateAlert(btn.dataset[toCamel(attrs.dismiss)], { status: 'dismissed' });
      closeFlyout();
      refresh();
    })
  );
  container.querySelectorAll(`[data-${attrs.opencase}]`).forEach((btn) =>
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!confirm('Open a case from this alert?')) return;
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
let pendingAlertSeverity = '';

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
  if (pendingAlertSeverity) { document.getElementById('alertFilterSeverity').value = pendingAlertSeverity; pendingAlertSeverity = ''; }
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
    ['Open Alerts', open.length, 'alerts'],
    ['Needs Human Review', allAlertsCache.filter((a) => a.triage?.needsHuman && a.status === 'new').length, 'human-review'],
    ['Monitor', allAlertsCache.filter((a) => !a.triage?.needsHuman).length, 'alerts'],
    ['Escalated to Case', allAlertsCache.filter((a) => a.linkedCaseId).length, 'cases'],
  ]
    .map(([label, value, page]) => `<button class="stat-card" data-stat-page="${page}" title="Open ${escapeHtml(label)}"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span><span class="stat-open-hint">Open view →</span></button>`)
    .join('');
  wireStatLinks(ribbon);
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
    if (text && !(`${a.title} ${a.source} ${(a.tags || []).join(' ')}`.toLowerCase().includes(text))) return false;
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
  wireTagActions(listEl, loadSiemAlerts);
}

async function renderHumanReviewQueue() {
  siemContent.innerHTML = `<div class="siem-page-kicker"><span class="siem-live-dot"></span>SYSCAN SIEM <span>/</span> INVESTIGATE</div><h1 class="page-title">Human Review Queue</h1><div class="page-sub">Transparent local triage prioritizes analyst attention. Scores are explanations and queue ordering; Syscan never silently closes or suppresses an alert.</div><div id="triageStats" class="stat-ribbon"></div><div class="panel"><div class="panel-header"><div class="panel-title">Alerts that need an analyst</div><button class="btn sm" id="refreshTriage">Refresh</button></div><div id="triageQueue" class="loading"><span class="spinner"></span>Scoring local alerts…</div></div><div class="panel"><div class="panel-header"><div class="panel-title">Triage policy</div></div><div class="status-msg">Base priority follows severity. Repeated correlated occurrences add priority; indicator strings and corroboration from multiple log sources add context. Medium and above normally enter human review. Low and informational findings remain visible in Detection Queue as monitor items. This is a deterministic local policy, not a trained verdict.</div></div>`;
  const load = async () => {
    allAlertsCache = await window.api.siem.listAlerts();
    const human = allAlertsCache.filter((alert) => alert.triage?.needsHuman).sort((a, b) => (b.triage?.score || 0) - (a.triage?.score || 0));
    document.getElementById('triageStats').innerHTML = [['Needs human review', human.filter((alert) => alert.status === 'new').length, 'alerts'], ['Urgent · 85+', human.filter((alert) => alert.triage?.queue === 'urgent').length, 'human-review'], ['Monitor only', allAlertsCache.filter((alert) => !alert.triage?.needsHuman).length, 'alerts']].map(([label, value, page]) => `<button class="stat-card" data-stat-page="${page}"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span></button>`).join('');
    const queue = document.getElementById('triageQueue'); queue.className = human.length ? '' : 'empty'; queue.innerHTML = human.length ? human.map((alert) => `<div class="triage-card"><div class="triage-score ${alert.triage.queue}"><strong>${alert.triage.score}</strong><span>${escapeHtml(alert.triage.queue)}</span></div><div class="triage-card-main">${alertRowHtml(alert)}<ul>${alert.triage.reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')}</ul></div></div>`).join('') : 'No alerts currently meet the human-review threshold.';
    wireAlertRowActions(queue); wireAlertRowClicks(queue); wireTagActions(queue, load); wireStatLinks(document.getElementById('triageStats'));
  };
  document.getElementById('refreshTriage').addEventListener('click', load); await load();
}

// ---------------------------------------------------------------------------
// Full Alert detail page - Defender/Sentinel/Vectra-style investigation view
// (breadcrumb, header actions, a details/entities rail, description, an
// investigation graph, and the related logs that fed this alert).
// ---------------------------------------------------------------------------
async function renderAlertDetail(alertId) {
  const [alerts, logs] = await Promise.all([window.api.siem.listAlerts(), window.api.siem.listLogs()]);
  if (window.currentPage !== 'alerts' || alertViewState.mode !== 'detail' || alertViewState.alertId !== alertId) return;
  const a = alerts.find((x) => x.id === alertId);
  if (!a) {
    alertViewState = { mode: 'list', alertId: null };
    return renderSiemAlerts();
  }

  const relatedLogs = logs.filter((l) => (a.relatedLogIds || []).includes(l.id));
  const entities = extractEntities(`${a.title || ''} ${a.description || ''} ${relatedLogs.map((l) => l.message).join(' ')}`);
  window.syscanInvestigationContext = {
    surface: 'detail', kind: 'alert', id: a.id, title: String(a.title || '').slice(0, 240), severity: a.severity, status: a.status, triage: a.triage || null,
    source: String(a.source || '').slice(0, 100), description: String(a.description || '').slice(0, 1000),
    occurrences: a.count || 1, lastSeenAt: a.lastSeenAt || a.updatedAt || a.createdAt,
    linkedLogs: relatedLogs.slice(0, 8).map((l) => ({ time: l.createdAt, source: String(l.source || '').slice(0, 80), severity: l.severity, summary: String(l.message || '').slice(0, 400) })),
    indicators: entities.slice(0, 12),
  };
  window.refreshAiAssistantContext?.();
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
        <div class="list-row-badges">${deception ? badge('HONEY NEST', 'badge-deception') : ''}${severityBadge(a.severity)}${badge(a.triage?.needsHuman ? `HUMAN REVIEW · ${a.triage.score}` : 'MONITOR', a.triage?.needsHuman ? 'badge-warn' : 'badge-neutral')}${statusBadge(a.status)}${a.count > 1 ? `<span class="badge badge-neutral">&times;${a.count}</span>` : ''}</div>
        <div class="detail-tag-controls">${tagChipsHtml('alert', a)}</div>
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
          <div class="panel-header"><div class="panel-title">Description &amp; AI assessment</div><button class="btn sm" id="summarizeAlertBtn">✦ Summarize with AI</button></div>
          <div class="flyout-desc">${escapeHtml(a.description || 'No description.')}</div>
          <div class="triage-explanation"><strong>Why this alert is ${a.triage?.needsHuman ? 'in human review' : 'in monitor'} · ${a.triage?.score ?? '—'}/100</strong><ul>${(a.triage?.reasons || []).map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')}</ul></div>
          <div id="alertAiSummary" class="alert-ai-summary" hidden></div>
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Investigation Graph</div></div>
          ${investigationGraphSvg({ label: a.title, glyph: deception ? '\u{1F332}' : '⚠', color: SEV_COLORS[a.severity] || 'var(--accent)' }, graphBranches)}
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Related Logs (${relatedLogs.length})</div></div>
          ${
            relatedLogs.length
              ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Event</th><th></th></tr></thead><tbody>${relatedLogs.map((log) => `<tr><td>${new Date(log.createdAt).toLocaleString()}</td><td>${escapeHtml(log.source)}</td><td>${severityBadge(log.severity)}</td><td>${escapeHtml(log.message)}</td><td><button class="btn sm" data-investigate-related-log="${log.id}">Investigate</button></td></tr>`).join('')}</tbody></table></div>`
              : '<div class="empty">No related logs linked to this alert.</div>'
          }
        </div>
      </div>
    </div>
  `;

  document.getElementById('dtlManageBtn').addEventListener('click', () => openAlertFlyout(a, () => renderAlertDetail(alertId)));
  document.getElementById('summarizeAlertBtn').addEventListener('click', async (event) => {
    if (!confirm('Send this alert and its linked log evidence to the configured AI provider for a sourced summary?')) return;
    const button = event.currentTarget; const output = document.getElementById('alertAiSummary');
    button.disabled = true; button.textContent = '✦ Summarizing…'; output.hidden = false; output.textContent = 'Generating an evidence-grounded summary…';
    try {
      const history = [{ role: 'user', content: 'Summarize this alert for a SOC analyst. Include: what happened, why it may matter, evidence with timestamps and source names, confidence and information gaps, and 3 safe next investigation steps. Distinguish facts from hypotheses. Do not recommend automatic response.' }];
      const evidence = JSON.stringify({ alert: { title: a.title, severity: a.severity, status: a.status, source: a.source, description: a.description, triage: a.triage, createdAt: a.createdAt, count: a.count }, relatedLogs: relatedLogs.slice(0, 20).map((log) => ({ time: log.createdAt, source: log.source, severity: log.severity, message: log.message })) });
      const summary = await window.api.siem.ai.chat(history, { app: 'siem', page: 'Alert Investigation', investigation: evidence });
      output.textContent = summary;
    } catch (error) { output.textContent = error.message || String(error); }
    finally { button.disabled = false; button.textContent = '✦ Summarize with AI'; }
  });
  document.querySelector('[data-back-alerts]').addEventListener('click', () => {
    alertViewState = { mode: 'list', alertId: null };
    renderSiemAlerts();
  });
  wireAlertRowActions(siemContent, { ack: 'dtl-ack', dismiss: 'dtl-dismiss', opencase: 'dtl-opencase' }, () => renderAlertDetail(alertId));
  wireTagActions(siemContent, () => renderAlertDetail(alertId));
  siemContent.querySelectorAll('[data-investigate-related-log]').forEach((button) => button.addEventListener('click', () => { logInvestigationId = button.dataset.investigateRelatedLog; window.navigateTo('logs'); }));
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
        ${tagChipsHtml('case', c)}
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
  window.syscanInvestigationContext = {
    surface: 'preview', kind: 'case', id: theCase.id, title: String(theCase.title || '').slice(0, 240),
    severity: theCase.severity, status: theCase.status, assignedTo: String(theCase.assignedTo || '').slice(0, 100),
    description: String(theCase.description || '').slice(0, 900), investigationNotes: String(theCase.pathInfo || '').slice(0, 900),
    timelineNotes: (theCase.timeline || []).slice(-8).map((t) => ({ time: t.at, author: String(t.author || '').slice(0, 60), note: String(t.note || '').slice(0, 300) })),
    relatedAlerts: [], linkedLogs: [], indicators: extractEntities(`${theCase.title || ''} ${theCase.description || ''} ${theCase.pathInfo || ''}`).slice(0, 12),
  };
  window.refreshAiAssistantContext?.();
  window.syscanInvestigationContextPending = Promise.all([window.api.siem.listAlerts(), window.api.siem.listLogs()]).then(([alerts, logs]) => {
    const current = window.syscanInvestigationContext;
    if (!current || current.surface !== 'preview' || current.kind !== 'case' || current.id !== theCase.id || !document.getElementById('siemFlyout').classList.contains('open')) return;
    const relatedAlerts = alerts.filter((alert) => (theCase.relatedAlertIds || []).includes(alert.id));
    const relatedLogIds = new Set(relatedAlerts.flatMap((alert) => alert.relatedLogIds || []));
    const linkedLogs = logs.filter((log) => relatedLogIds.has(log.id));
    current.relatedAlerts = relatedAlerts.slice(0, 8).map((alert) => ({ title: String(alert.title || '').slice(0, 160), severity: alert.severity, status: alert.status, source: String(alert.source || '').slice(0, 80) }));
    current.linkedLogs = linkedLogs.slice(0, 8).map((log) => ({ time: log.createdAt, source: String(log.source || '').slice(0, 80), severity: log.severity, summary: String(log.message || '').slice(0, 320) }));
    current.indicators = extractEntities(`${theCase.title || ''} ${theCase.description || ''} ${theCase.pathInfo || ''} ${(theCase.timeline || []).map((t) => t.note).join(' ')} ${linkedLogs.map((log) => log.message).join(' ')}`).slice(0, 12);
    window.refreshAiAssistantContext?.();
  }).catch(() => {});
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
        <div class="toolbar"><select class="field-select" id="casesStateFilter"><option value="">All states</option><option value="new">New</option><option value="active">Active</option><option value="waiting">Waiting</option><option value="resolved">Resolved</option><option value="closed">Closed</option></select><button class="btn" id="refreshCasesBtn">↻ Refresh</button></div>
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
  document.getElementById('casesStateFilter').addEventListener('change', loadSiemCasesList);

  await loadSiemCasesList();
}

async function loadSiemCasesList() {
  const listEl = document.getElementById('casesList');
  const cases = await window.api.siem.listCases();

  const ribbon = document.getElementById('casesStatRibbon');
  const sevBarEl = document.getElementById('casesSevBar');
  if (ribbon) {
    const breakdown = {};
    for (const c of cases) if (!['resolved', 'closed'].includes(c.state || c.status)) breakdown[c.severity] = (breakdown[c.severity] || 0) + 1;
    ribbon.innerHTML = [
      ['New', cases.filter((c) => (c.state || c.status) === 'new').length, 'new'],
      ['Active', cases.filter((c) => (c.state || c.status) === 'active').length, 'active'],
      ['Waiting', cases.filter((c) => (c.state || c.status) === 'waiting').length, 'waiting'],
      ['Resolved', cases.filter((c) => (c.state || c.status) === 'resolved').length, 'resolved'],
      ['Closed', cases.filter((c) => (c.state || c.status) === 'closed').length, 'closed'],
    ]
      .map(([label, value, state]) => `<button class="stat-card" data-case-filter="${state}" title="Filter cases: ${escapeHtml(label)}"><span class="label">${escapeHtml(label)}</span><span class="value">${value}</span><span class="stat-open-hint">Filter cases →</span></button>`)
      .join('');
    ribbon.querySelectorAll('[data-case-filter]').forEach((card) => card.addEventListener('click', () => { document.getElementById('casesStateFilter').value = card.dataset.caseFilter; loadSiemCasesList(); }));
    if (sevBarEl) sevBarEl.innerHTML = severityBarHtml(breakdown);
  }

  if (!cases.length) {
    listEl.className = 'empty';
    listEl.textContent = 'No cases yet.';
    return;
  }
  const stateFilter = document.getElementById('casesStateFilter')?.value || '';
  const visibleCases = stateFilter ? cases.filter((c) => (c.state || c.status) === stateFilter) : cases;
  listEl.className = visibleCases.length ? '' : 'empty';
  listEl.innerHTML = visibleCases.length ? visibleCases.map((c) => caseRowHtml(c)).join('') : `No cases in ${escapeHtml(humanize(stateFilter))} state.`;
  listEl.querySelectorAll('[data-view-case]').forEach((el) =>
    el.addEventListener('click', () => {
      const theCase = visibleCases.find((c) => c.id === el.dataset.viewCase);
      if (theCase) openCaseFlyout(theCase);
    })
  );
  wireTagActions(listEl, loadSiemCasesList);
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
  const statusOptions = ['new', 'active', 'waiting', 'resolved', 'closed']
    .map((s) => `<option value="${s}" ${theCase.status === s ? 'selected' : ''}>${humanize(s)}</option>`)
    .join('');
  const classificationOptions = ['', 'true-positive', 'false-positive', 'benign-positive', 'duplicate'].map((s) => `<option value="${s}" ${(theCase.classification || '') === s ? 'selected' : ''}>${s ? humanize(s) : 'Not classified'}</option>`).join('');
  const severityOptions = SEVERITIES.map((s) => `<option value="${s}" ${theCase.severity === s ? 'selected' : ''}>${humanize(s)}</option>`).join('');

  const relatedAlerts = allAlerts.filter((a) => (theCase.relatedAlertIds || []).includes(a.id));
  const timelineText = (theCase.timeline || []).map((t) => t.note).join(' ');
  const entities = extractEntities(`${theCase.title} ${theCase.description || ''} ${theCase.pathInfo || ''} ${timelineText}`);
  const allLogs = await window.api.siem.listLogs();
  if (window.currentPage !== 'cases' || caseViewState.mode !== 'detail' || caseViewState.caseId !== caseId) return;
  const relatedLogIds = new Set(relatedAlerts.flatMap((linked) => linked.relatedLogIds || []));
  window.syscanInvestigationContext = {
    surface: 'detail', kind: 'case', id: theCase.id, title: String(theCase.title || '').slice(0, 240), severity: theCase.severity, status: theCase.status,
    assignedTo: String(theCase.assignedTo || '').slice(0, 100), description: String(theCase.description || '').slice(0, 900),
    investigationNotes: String(theCase.pathInfo || '').slice(0, 900), createdAt: theCase.createdAt,
    timelineNotes: (theCase.timeline || []).slice(-8).map((t) => ({ time: t.at, author: String(t.author || '').slice(0, 60), note: String(t.note || '').slice(0, 300) })),
    relatedAlerts: relatedAlerts.slice(0, 8).map((linked) => ({ title: String(linked.title || '').slice(0, 160), severity: linked.severity, status: linked.status, source: String(linked.source || '').slice(0, 80) })),
    linkedLogs: allLogs.filter((l) => relatedLogIds.has(l.id)).slice(0, 8).map((l) => ({ time: l.createdAt, source: String(l.source || '').slice(0, 80), severity: l.severity, summary: String(l.message || '').slice(0, 320) })),
    indicators: entities.slice(0, 12),
  };
  window.refreshAiAssistantContext?.();
  const graphBranches = [
    ...relatedAlerts.map((a) => ({ label: a.title, sub: `Alert · ${humanize(a.severity)}`, glyph: '⚠', color: SEV_COLORS[a.severity] || 'var(--siem-accent)' })),
    ...entities.map((e) => ({ label: e.value, sub: humanize(e.type), glyph: ENTITY_GLYPHS[e.type] || '◆', color: 'var(--warn)' })),
  ];

  const linkedLogs = allLogs.filter((l) => relatedLogIds.has(l.id));
  const highRiskEntities = entities.filter((e) => ['ip', 'domain', 'url', 'hash'].includes(e.type)).length;
  siemContent.innerHTML = `
    <div class="case-crumb"><button class="case-back-link" id="backToCasesBtn">&#8592; Cases &amp; Incidents</button><span>/</span><span>${escapeHtml(theCase.title)}</span></div>
    <section class="case-hero">
      <div class="case-hero-main">
        <div class="case-kicker"><span class="case-kicker-dot"></span> INCIDENT WORKSPACE <span class="case-id">${escapeHtml(String(theCase.id).slice(-12))}</span></div>
        <h1>${escapeHtml(theCase.title)}</h1>
        <div class="case-hero-badges">${severityBadge(theCase.severity)}${statusBadge(theCase.status)}${theCase.saved ? badge('SAVED', 'badge-ok') : ''}${theCase.playbook ? badge('PLAYBOOK', 'badge-neutral') : ''}</div>
        <div class="case-hero-sub">Created ${new Date(theCase.createdAt).toLocaleString()} <span>·</span> Updated ${timeAgo(theCase.updatedAt)}</div>
      </div>
      <div class="case-hero-actions">
        <button class="btn" id="editCaseProperties">✎ Edit properties</button>
        <button class="btn" id="exportIncidentReportBtn">Export report</button>
        <button class="btn ${theCase.saved ? 'primary' : ''}" id="togglePinBtn">${theCase.saved ? '&#128204; Saved' : '&#128204; Save case'}</button>
        <button class="btn case-danger" id="deleteCaseBtn">Delete</button>
      </div>
      <nav class="case-tabs" role="tablist" aria-label="Case sections">
        <button class="active" role="tab" aria-selected="true" data-case-tab="casePageOverview">Overview</button><button role="tab" aria-selected="false" data-case-tab="casePageEvidence">Evidence <span>${relatedAlerts.length + linkedLogs.length}</span></button><button role="tab" aria-selected="false" data-case-tab="casePageTimeline">Timeline <span>${(theCase.timeline || []).length}</span></button><button role="tab" aria-selected="false" data-case-tab="casePageResponse">Response</button><button role="tab" aria-selected="false" data-case-tab="casePageIntel">Intel &amp; entities <span>${entities.length}</span></button>
      </nav>
    </section>

    <section class="case-page active" id="casePageOverview" role="tabpanel">
    <div class="case-score-strip" id="caseOverview">
      <div class="case-score-card"><span>SEVERITY</span><strong>${escapeHtml(humanize(theCase.severity))}</strong><small>Current incident priority</small></div>
      <div class="case-score-card"><span>RELATED ALERTS</span><strong>${relatedAlerts.length}</strong><small>Linked detections</small></div>
      <div class="case-score-card"><span>LOG EVIDENCE</span><strong>${linkedLogs.length}</strong><small>Events in this investigation</small></div>
      <div class="case-score-card"><span>INDICATORS</span><strong>${highRiskEntities}</strong><small>Extracted network indicators</small></div>
      <div class="case-score-card"><span>OWNER</span><strong>${escapeHtml(theCase.assignedTo || 'Unassigned')}</strong><small>Case analyst</small></div>
    </div>

    <div class="panel case-edit-panel" hidden>
      <div class="panel-header">
        <div class="panel-title">Edit case properties</div>
        <button class="btn sm" type="button" id="cancelCaseEdit">Cancel</button>
      </div>
      <div class="field-grid cols-2">
        <label class="field-label">Severity<select class="field-select" id="caseSeverity">${severityOptions}</select></label>
        <label class="field-label">Status<select class="field-select" id="caseStatus">${statusOptions}</select></label>
        <label class="field-label">Classification<select class="field-select" id="caseClassification">${classificationOptions}</select></label>
        <label class="field-label">Assigned To<select class="field-select" id="caseAssignedTo">${analystOptions}</select></label>
        <label class="field-label">Assignee<input class="field-input" id="caseAssignee" value="${escapeHtml(theCase.assignee || '')}" placeholder="Person or team" /></label>
      </div>
      <label class="field-label block">Comment<textarea class="field-textarea" id="caseComment" rows="6" placeholder="Description, notes, or analyst comment">${escapeHtml(theCase.comment || theCase.description || '')}</textarea></label>
      <button class="btn primary" id="saveCaseBtn">Save Changes</button>
      <span id="caseSaveStatus" class="status-msg"></span>
    </div>
    </section>

    <section class="case-page" id="casePageEvidence" role="tabpanel" hidden>
    <div class="case-section-heading" id="caseEvidence"><div><span class="case-section-eyebrow">INVESTIGATION</span><h2>Evidence &amp; relationships</h2></div><span>Correlate detections, events and entities</span></div>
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
          <div class="panel-header"><div class="panel-title">Related Alerts (${relatedAlerts.length})</div><span class="case-panel-hint">Click a detection to investigate</span></div>
          <div id="caseRelatedAlerts">${relatedAlerts.length ? relatedAlerts.map((a) => alertRowHtml(a)).join('') : '<div class="empty">No alerts linked to this case yet.</div>'}</div>
        </div>
        <div class="panel">
          <div class="panel-header"><div class="panel-title">Related Logs (${linkedLogs.length})</div><span class="case-panel-hint">Local SIEM evidence</span></div>
          <div class="case-evidence-list">${linkedLogs.length ? linkedLogs.slice(0, 12).map((l) => `<article class="case-evidence-row"><span class="case-evidence-sev ${escapeHtml(l.severity || 'info')}"></span><div><strong>${escapeHtml(l.source || 'Log event')}</strong><p>${escapeHtml(l.message || '')}</p></div><time>${escapeHtml(timeAgo(l.createdAt))}</time></article>`).join('') : '<div class="empty">No linked log events. Link an alert to bring its evidence into this case.</div>'}</div>
        </div>
      </div>
    </div>

    </section>
    <section class="case-page" id="casePageTimeline" role="tabpanel" hidden>
    <div class="case-section-heading" id="caseTimeline"><div><span class="case-section-eyebrow">CASE HISTORY</span><h2>Timeline &amp; analyst notes</h2></div><span>Every update stays with the case</span></div>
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

    </section>
    <section class="case-page" id="casePageResponse" role="tabpanel" hidden>
    <div class="case-section-heading" id="caseResponse"><div><span class="case-section-eyebrow">HUMAN-LED RESPONSE</span><h2>Response playbook</h2></div><span>Recommendations are checklists; analysts execute actions</span></div>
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

    </section>
    <section class="case-page" id="casePageIntel" role="tabpanel" hidden>
    <div class="case-section-heading" id="caseIntel"><div><span class="case-section-eyebrow">ENRICHMENT</span><h2>Intel &amp; entity context</h2></div><span>Run lookups against indicators from this investigation</span></div>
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
    </section>
  `;

  document.getElementById('backToCasesBtn').addEventListener('click', () => {
    caseViewState = { mode: 'list', caseId: null };
    renderSiemCases();
  });
  const activateCaseTab = (pageId) => {
    siemContent.querySelectorAll('.case-page').forEach((page) => { const active = page.id === pageId; page.hidden = !active; page.classList.toggle('active', active); });
    siemContent.querySelectorAll('[data-case-tab]').forEach((tab) => { const active = tab.dataset.caseTab === pageId; tab.classList.toggle('active', active); tab.setAttribute('aria-selected', String(active)); });
    localStorage.setItem(`syscan.caseTab.${caseId}`, pageId);
    siemContent.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };
  siemContent.querySelectorAll('[data-case-tab]').forEach((tab) => tab.addEventListener('click', () => activateCaseTab(tab.dataset.caseTab)));
  activateCaseTab(localStorage.getItem(`syscan.caseTab.${caseId}`) || 'casePageOverview');
  const caseEditor = document.querySelector('.case-edit-panel');
  activeCaseEditor = caseEditor;
  document.getElementById('editCaseProperties').addEventListener('click', () => { activateCaseTab('casePageOverview'); caseEditor.hidden = false; document.getElementById('caseSeverity').focus(); });
  document.getElementById('cancelCaseEdit').addEventListener('click', () => { caseEditor.hidden = true; });
  caseEditor.addEventListener('click', (event) => { if (event.target === caseEditor) caseEditor.hidden = true; });
  wireTagActions(siemContent, () => renderCaseDetail(caseId));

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
      severity: document.getElementById('caseSeverity').value,
      status: document.getElementById('caseStatus').value,
      classification: document.getElementById('caseClassification').value || null,
      assignedTo: document.getElementById('caseAssignedTo').value || null,
      assignee: document.getElementById('caseAssignee').value.trim(),
      comment: document.getElementById('caseComment').value,
      description: document.getElementById('caseComment').value,
    };
    await window.api.siem.updateCase(caseId, patch);
    renderCaseDetail(caseId);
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

  const title = siemContent.querySelector('h1.page-title');
  title?.insertAdjacentHTML('afterbegin', brandLogoHtml('MITRE ATT&CK', 'siem-page-brand-logo'));
  wireBrandLogos(siemContent);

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
      <div class="panel-header"><div class="panel-title">NVD vulnerabilities &amp; FIRST EPSS</div></div>
      <div class="status-msg">Search NVD for CVEs or products and enrich a specific CVE with FIRST’s public exploitation probability score. No API key is required.</div>
      <div class="field-row"><input class="field-input" id="nvdQuery" placeholder="CVE ID or product name" style="flex:1" /><button class="btn primary" id="nvdSearchBtn">Search NVD</button></div>
      <div id="nvdResult"></div>
      <div class="subheading">EPSS score lookup</div>
      <div class="field-row"><input class="field-input" id="epssCve" placeholder="CVE-2026-12345" style="flex:1" /><button class="btn" id="epssLookupBtn">Get EPSS score</button></div>
      <div id="epssResult"></div>
    </div>
  `;

  siemContent.querySelector('.page-sub')?.insertAdjacentHTML('afterend', `<div class="osint-collector-toolbar"><label class="collector-search"><span>⌕</span><input class="field-input" id="osintCollectorSearch" placeholder="Search OSINT tools…" /></label><div class="osint-category-tabs" role="tablist"><button class="active" data-osint-category="all">All sources</button><button data-osint-category="reputation">IOC reputation</button><button data-osint-category="domain">Domain &amp; web</button><button data-osint-category="exposure">Exposure</button><button data-osint-category="vulnerability">Vulnerabilities</button></div></div>`);
  const panels = [...siemContent.querySelectorAll('.panel')];
  const grid = document.createElement('div'); grid.className = 'osint-collector-grid'; grid.id = 'osintCollectorGrid';
  panels.forEach((panel) => {
    const title = panel.querySelector('.panel-title')?.textContent?.trim() || '';
    const lowered = title.toLowerCase();
    const category = /nvd|epss/.test(lowered) ? 'vulnerability' : /virus|abuseipdb/.test(lowered) ? 'reputation' : /hibp|breach/.test(lowered) ? 'exposure' : 'domain';
    panel.dataset.osintCategory = category; panel.dataset.osintSearch = title.toLowerCase(); panel.classList.add('osint-collector-card');
    panel.dataset.osintSearch += ` ${panel.textContent.toLowerCase()}`;
    const panelTitle = panel.querySelector('.panel-title');
    panelTitle?.insertAdjacentHTML('afterbegin', brandLogoHtml(title, 'osint-provider-logo'));
    if (/NVD vulnerabilities.*FIRST EPSS/i.test(title)) panelTitle?.insertAdjacentHTML('afterbegin', brandLogoHtml('FIRST EPSS', 'osint-provider-logo'));
    grid.appendChild(panel);
  });
  siemContent.appendChild(grid);
  wireBrandLogos(grid);
  const toolConnections = await window.api.siem.listConnections();
  const toolPanelId = (tool) => ({ virustotal: 'virustotal', abuseipdb: 'abuseipdb', urlscan: 'urlscan', hibp: 'hibp' })[tool] || '';
  panels.forEach((panel) => {
    const title = panel.querySelector('.panel-title')?.textContent?.trim() || '';
    const slug = /virus.?total/i.test(title) ? 'virustotal' : /abuse.?ipdb/i.test(title) ? 'abuseipdb' : /urlscan/i.test(title) ? 'urlscan' : /have.?i.?been.?pwned/i.test(title) ? 'hibp' : '';
    if (!slug) return;
    panel.id = `osint-tool-${slug}`;
    const manage = document.createElement('button'); manage.type = 'button'; manage.className = 'btn sm integration-manage-btn'; manage.textContent = 'Open settings'; manage.addEventListener('click', () => showOsintToolSettings(panel)); panel.querySelector('.panel-header')?.appendChild(manage);
    const saved = toolConnections.find((connection) => connection.id === `osint-${slug}`);
    if (saved) { const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'btn sm danger'; remove.dataset.removeToolConnection = saved.id; remove.textContent = `Remove ${saved.label || slug} key`; remove.addEventListener('click', async () => { if (!confirm(`Remove the saved ${saved.label || slug} key from this device?`)) return; await window.api.siem.deleteConnection(saved.id); remove.remove(); }); panel.appendChild(remove); }
  });
  const osintDetailHead = document.createElement('div'); osintDetailHead.className = 'integration-detail-head'; osintDetailHead.hidden = true; osintDetailHead.innerHTML = '<button class="btn sm" type="button" data-back-osint>← All OSINT tools</button><span>Tool settings</span>'; grid.before(osintDetailHead);
  function showOsintToolSettings(panel) { osintDetailHead.hidden = false; siemContent.querySelector('.osint-collector-toolbar')?.setAttribute('hidden',''); grid.querySelectorAll('.osint-collector-card').forEach((card) => { card.hidden = card !== panel; }); panel.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  osintDetailHead.querySelector('[data-back-osint]').addEventListener('click', () => { osintDetailHead.hidden = true; siemContent.querySelector('.osint-collector-toolbar')?.removeAttribute('hidden'); grid.querySelectorAll('.osint-collector-card').forEach((card) => { card.hidden = false; }); applyOsintFilter(); });
  window.openOsintToolSettings = (tool) => { const panel = document.getElementById(`osint-tool-${toolPanelId(tool)}`); if (panel) showOsintToolSettings(panel); };
  const applyOsintFilter = (category = siemContent.querySelector('[data-osint-category].active')?.dataset.osintCategory || 'all') => {
    const query = document.getElementById('osintCollectorSearch').value.trim().toLowerCase(); let shown = 0;
    grid.querySelectorAll('.osint-collector-card').forEach((card) => { const visible = (category === 'all' || card.dataset.osintCategory === category) && card.dataset.osintSearch.includes(query); card.hidden = !visible; if (visible) shown++; });
    let empty = document.getElementById('osintCollectorEmpty'); if (!empty) { empty = document.createElement('div'); empty.id = 'osintCollectorEmpty'; empty.className = 'empty'; empty.textContent = 'No OSINT tools match this search.'; grid.after(empty); } empty.hidden = shown > 0;
  };
  siemContent.querySelectorAll('button[data-osint-category]').forEach((tab) => tab.addEventListener('click', () => { siemContent.querySelectorAll('button[data-osint-category]').forEach((item) => item.classList.toggle('active', item === tab)); applyOsintFilter(tab.dataset.osintCategory); }));
  document.getElementById('osintCollectorSearch').addEventListener('input', () => applyOsintFilter());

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

  const nvdButton = document.getElementById('nvdSearchBtn');
  nvdButton.addEventListener('click', async () => {
    const query = document.getElementById('nvdQuery').value.trim(); if (!query) return;
    nvdButton.disabled = true; const result = document.getElementById('nvdResult'); result.innerHTML = '<div class="loading"><span class="spinner"></span>Searching NVD…</div>';
    try { const items = await window.api.siem.osint.nvdSearch(query); result.innerHTML = items.length ? `${renderTable(items.map((item) => ({ CVE: item.cveID, Severity: item.severity, Score: item.score ?? '—', Published: tiFmtDate(item.published), Summary: (item.description || '').slice(0, 180) })), ['CVE','Severity','Score','Published','Summary'])}<div class="ti-article-list">${items.map((item) => `<div class="ti-article"><div class="ti-article-body"><strong>${escapeHtml(item.cveID)}</strong><div class="ti-article-meta">${escapeHtml((item.description || 'No English description supplied by NVD.').slice(0, 240))}</div></div><button class="btn sm" data-open-nvd="${escapeHtml(item.url)}">NVD details</button></div>`).join('')}</div>` : '<div class="empty">No NVD records found for that search.</div>'; result.querySelectorAll('[data-open-nvd]').forEach((button) => button.addEventListener('click', () => window.api.openExternal(button.dataset.openNvd))); }
    catch (error) { result.textContent = error.message || String(error); }
    finally { nvdButton.disabled = false; }
  });
  document.getElementById('epssLookupBtn').addEventListener('click', async (event) => {
    const button = event.currentTarget; const cve = document.getElementById('epssCve').value.trim(); if (!cve) return;
    button.disabled = true; const result = document.getElementById('epssResult'); result.innerHTML = '<div class="loading"><span class="spinner"></span>Loading EPSS score…</div>';
    try { const data = await window.api.siem.osint.epssLookup(cve); result.innerHTML = renderNode(data) + (data.sourceUrl ? `<button class="btn sm" data-epss-source>FIRST EPSS source</button>` : ''); result.querySelector('[data-epss-source]')?.addEventListener('click', () => window.api.openExternal(data.sourceUrl)); }
    catch (error) { result.textContent = error.message || String(error); }
    finally { button.disabled = false; }
  });
}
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
              <div class="panel-title">${brandLogoHtml(s.label, 'integration-provider-logo')}${escapeHtml(s.label)}</div>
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
      <div class="status-msg">Syscan AI is shared across Syscan CLI, SIEM and ATTK. When you send a question from an open alert or case, the current investigation details, related log summaries, case timeline notes, and extracted indicators accompany your message to the configured AI provider. Nothing is sent merely by opening an investigation. Your key is encrypted at rest.</div>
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
        <div class="provider-choice"><select class="field-select" id="smtpProvider"><option value="gmail">Gmail</option><option value="outlook">Outlook / Microsoft 365</option></select><span id="smtpProviderLogo">${brandLogoHtml('Gmail')}</span></div>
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
      <div class="status-msg">Create a token at <a class="link" data-ext="https://vercel.com/account/tokens">Vercel &rarr; Account Settings &rarr; Tokens</a>. After saving, Syscan checks deployments, build events, and runtime logs in the background every minute while open.</div>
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

    <div class="panel" id="imapPanel">
      <div class="panel-header"><div class="panel-title">Email (IMAP) &mdash; inbox watcher</div></div>
      <div class="status-msg">Watches an inbox for new mail (e.g. a Canary Token email trigger) and logs each one. Uses an <strong>app password</strong>, not your normal login password. Polls automatically every 5 minutes once saved, or pull on demand below.</div>
      <div class="field-grid cols-2">
        <div class="provider-choice"><select class="field-select" id="imapProvider"><option value="gmail">Gmail</option><option value="outlook">Outlook / Microsoft 365</option></select><span id="imapProviderLogo">${brandLogoHtml('Gmail')}</span></div>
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

  `;

  const integrationToolbar = document.createElement('div');
  integrationToolbar.className = 'integration-catalog-toolbar';
  integrationToolbar.innerHTML = `<label class="collector-search"><span>⌕</span><input class="field-input" id="integrationSearch" placeholder="Search integrations and settings…" /></label><div class="osint-category-tabs" role="tablist"><button class="active" data-integration-filter="all">All</button><button data-integration-filter="Overview">Overview</button><button data-integration-filter="AI">AI</button><button data-integration-filter="Alert Delivery">Alert Delivery</button><button data-integration-filter="Cloud &amp; SaaS">Cloud &amp; SaaS</button><button data-integration-filter="Deception">Deception</button><button data-integration-filter="Settings">Settings</button></div>`;
  siemContent.querySelector('.page-sub')?.after(integrationToolbar);
  const integrationPanels = [...siemContent.querySelectorAll(':scope > .panel')];
  const catalog = document.createElement('div'); catalog.className = 'integration-catalog-grid';
  const detailHead = document.createElement('div'); detailHead.className = 'integration-detail-head'; detailHead.hidden = true;
  detailHead.innerHTML = '<button class="btn sm" type="button" data-back-integrations>← All integrations</button><span>Connector settings</span>';
  integrationToolbar.after(detailHead);
  const categoryFor = (panel) => panel.id === 'aiConfigPanel' ? 'AI' : /^(notify|discord|imap)/.test(panel.id) ? 'Alert Delivery' : /^(firebase|gcloud|vercel)/.test(panel.id) ? 'Cloud & SaaS' : panel.id === 'canaryPanel' ? 'Deception' : panel.id === 'retentionPanel' ? 'Settings' : 'Overview';
  integrationPanels.forEach((panel) => {
    const category = categoryFor(panel); panel.dataset.integrationCategory = category; panel.dataset.integrationSearch = (panel.textContent || '').toLowerCase(); panel.classList.add('integration-catalog-card');
    const title = panel.querySelector('.panel-title'); if (title) { title.insertAdjacentHTML('afterbegin', brandLogoHtml(title.textContent, 'integration-provider-logo')); const open = document.createElement('button'); open.type = 'button'; open.className = 'btn sm integration-manage-btn'; open.textContent = 'Open settings'; open.addEventListener('click', () => showConnectorSettings(panel)); title.closest('.panel-header')?.appendChild(open); }
    catalog.appendChild(panel);
  });
  siemContent.querySelectorAll('.conn-section-title').forEach((heading) => heading.remove());
  siemContent.appendChild(catalog); wireBrandLogos(catalog);
  function showConnectorSettings(panel) { integrationToolbar.hidden = true; detailHead.hidden = false; integrationPanels.forEach((item) => { item.hidden = item !== panel; item.classList.toggle('is-detail', item === panel); }); panel.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
  detailHead.querySelector('[data-back-integrations]').addEventListener('click', () => { integrationToolbar.hidden = false; detailHead.hidden = true; integrationPanels.forEach((panel) => { panel.hidden = false; panel.classList.remove('is-detail'); }); filterIntegrations(integrationToolbar.querySelector('button.active')?.dataset.integrationFilter || 'all'); });
  const connectionPanels = { aiConfigPanel:['ai-assistant'], notifyPanel:['notify-resend','notify-smtp'], firebasePanel:['firebase-main'], gcloudPanel:['firebase-main'], vercelPanel:['vercel-main'], discordPanel:['notify-discord'], imapPanel:['imap-main'] };
  const configuredConnections = await window.api.siem.listConnections();
  for (const panel of integrationPanels) {
    const ids = connectionPanels[panel.id] || [];
    const saved = configuredConnections.filter((connection) => ids.includes(connection.id));
    if (!saved.length) continue;
    const actions = document.createElement('div'); actions.className = 'integration-credential-actions';
    actions.innerHTML = saved.map((connection) => `<button class="btn sm danger" data-remove-connection="${escapeHtml(connection.id)}">Remove ${escapeHtml(connection.label || connection.type)} connection</button>`).join('');
    panel.appendChild(actions);
    actions.querySelectorAll('[data-remove-connection]').forEach((button) => button.addEventListener('click', async () => { if (!confirm(`Remove saved ${connection.label || connection.type} credentials from this device?`)) return; await window.api.siem.deleteConnection(connection.id); button.remove(); await loadConnectionsStatusTable(); }));
  }
  window.openIntegrationSettings = (panelId) => { const panel = document.getElementById(panelId); if (panel) showConnectorSettings(panel); };
  const filterIntegrations = (category = 'all') => { const query = document.getElementById('integrationSearch').value.trim().toLowerCase(); catalog.querySelectorAll('.integration-catalog-card').forEach((card) => { card.hidden = (category !== 'all' && card.dataset.integrationCategory !== category) || !card.dataset.integrationSearch.includes(query); }); };
  integrationToolbar.querySelectorAll('button[data-integration-filter]').forEach((tab) => tab.addEventListener('click', () => { integrationToolbar.querySelectorAll('button[data-integration-filter]').forEach((button) => button.classList.toggle('active', button === tab)); filterIntegrations(tab.dataset.integrationFilter); }));
  document.getElementById('integrationSearch').addEventListener('input', () => filterIntegrations(integrationToolbar.querySelector('button.active')?.dataset.integrationFilter || 'all'));

  wireConnectionsPage();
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
          <td><button class="btn sm" data-open-connection="${escapeHtml(c.id)}">Manage</button><button class="btn sm danger" data-delete-connection="${escapeHtml(c.id)}">Remove</button></td>
        </tr>`;
    })
    .join('');
  tableEl.innerHTML = `
    <table class="data-table dense">
      <thead><tr><th></th><th>Connection</th><th>Type</th><th>Last Updated</th><th>Actions</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  tableEl.querySelectorAll('[data-open-connection]').forEach((button) => button.addEventListener('click', () => { const connection = connections.find((item) => item.id === button.dataset.openConnection); const panelId = ({ 'ai-assistant':'aiConfigPanel', 'notify-resend':'notifyPanel', 'notify-smtp':'notifyPanel', 'firebase-main':'firebasePanel', 'vercel-main':'vercelPanel', 'notify-discord':'discordPanel', 'imap-main':'imapPanel' })[connection?.id]; if (panelId) window.openIntegrationSettings?.(panelId); else if (connection?.type === 'osint') { window.navigateTo('osint'); setTimeout(() => window.openOsintToolSettings?.(connection.tool), 300); } else if (connection?.type === 'canarytoken') window.navigateTo('deception'); else if (connection?.type === 'github') window.navigateTo('pipelines'); else alert('Open the matching connector card below to edit this connection.'); }));
  tableEl.querySelectorAll('[data-delete-connection]').forEach((button) => button.addEventListener('click', async () => { const id = button.dataset.deleteConnection; if (!confirm('Remove these saved credentials from this device?')) return; await window.api.siem.deleteConnection(id); siemContent.querySelectorAll('[data-remove-connection],[data-remove-tool-connection]').forEach((action) => { if (action.dataset.removeConnection === id || action.dataset.removeToolConnection === id) action.remove(); }); siemContent.querySelector(`[data-delconn="${CSS.escape(id)}"]`)?.closest('.report-row')?.remove(); await loadConnectionsStatusTable(); }));
}

async function loadAiConfig() {
  const providerEl = document.getElementById('aiProvider');
  if (!providerEl) return;
  const cfg = await window.api.siem.ai.getConfig();
  const aiLogo = document.querySelector('#aiConfigPanel .brand-logo-wrap');
  if (aiLogo) {
    const providerName = cfg.provider === 'claude' ? 'Anthropic Claude' : /openai\.com/i.test(cfg.baseUrl) ? 'OpenAI' : /deepseek/i.test(cfg.baseUrl) ? 'DeepSeek' : /googleapis\.com|generativelanguage/i.test(cfg.baseUrl) ? 'Google Cloud' : 'OpenAI-compatible API';
    aiLogo.outerHTML = brandLogoHtml(providerName, 'integration-provider-logo');
    wireBrandLogos(document.getElementById('aiConfigPanel'));
  }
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

  const syncAiProviderLogo = () => {
    const aiLogo = document.querySelector('#aiConfigPanel .brand-logo-wrap');
    if (!aiLogo) return;
    const provider = document.getElementById('aiProvider').value;
    const baseUrl = document.getElementById('aiBaseUrl').value;
    const providerName = provider === 'claude' ? 'Anthropic Claude' : /openai\.com/i.test(baseUrl) ? 'OpenAI' : /deepseek/i.test(baseUrl) ? 'DeepSeek' : /googleapis\.com|generativelanguage/i.test(baseUrl) ? 'Google Cloud' : 'OpenAI-compatible API';
    aiLogo.outerHTML = brandLogoHtml(providerName, 'integration-provider-logo');
    wireBrandLogos(document.getElementById('aiConfigPanel'));
  };
  document.getElementById('aiProvider').addEventListener('change', (e) => {
    document.getElementById('aiBaseUrlRow').style.display = e.target.value === 'openai-compatible' ? '' : 'none';
    syncAiProviderLogo();
  });
  document.getElementById('aiBaseUrl').addEventListener('input', syncAiProviderLogo);
  const syncMailProviderLogo = (select, logoId) => {
    const logo = document.getElementById(logoId);
    logo.innerHTML = brandLogoHtml(select.value === 'gmail' ? 'Gmail' : 'Outlook / Microsoft 365');
    wireBrandLogos(logo);
  };
  document.getElementById('smtpProvider').addEventListener('change', (event) => syncMailProviderLogo(event.target, 'smtpProviderLogo'));
  document.getElementById('imapProvider').addEventListener('change', (event) => syncMailProviderLogo(event.target, 'imapProviderLogo'));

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
      const result = await window.api.siem.vercel.pullDeployments();
      statusEl.textContent = `Synced ${result.count} Vercel records; ${result.added} new. Background sync runs every minute while Syscan is open.`;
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
async function renderSiemEnrichment() {
  siemContent.innerHTML = `<h1 class="page-title">Enrichment Tables</h1><div class="page-sub">Maintain a local analyst-owned reference list and search event text for exact indicator matches. Values stay in the local SIEM store.</div><div class="siem-grid-2"><div class="panel"><div class="panel-header"><div class="panel-title">Add a reference</div></div><div class="field-grid cols-2"><select class="field-select" id="enrichKind"><option value="indicator">Indicator</option><option value="vip">VIP / identity</option><option value="asset">Critical asset</option><option value="network">Approved network</option><option value="custom">Custom</option></select><input class="field-input" id="enrichValue" placeholder="Exact value to match"/><input class="field-input" id="enrichLabel" placeholder="Analyst label"/><input class="field-input" id="enrichNotes" placeholder="Notes (optional)"/></div><button class="btn primary" id="saveEnrichment">Save locally</button><div id="enrichmentStatus" class="status-msg"></div></div><div class="panel"><div class="panel-header"><div class="panel-title">Lookup event evidence</div></div><textarea class="field-input" id="enrichmentLookupText" rows="5" placeholder="Paste an event message or indicator text"></textarea><button class="btn" id="runEnrichmentLookup">Find local matches</button><div id="enrichmentMatches" class="status-msg">Matches are literal and case-insensitive.</div></div></div><div class="panel"><div class="panel-header"><div class="panel-title">Local reference entries</div><button class="btn sm" id="refreshEnrichment">Refresh</button></div><div id="enrichmentList" class="loading"><span class="spinner"></span>Loading local entries…</div></div>`;
  const refresh = async () => {
    const entries = await window.api.siem.enrichment.list();
    const list = document.getElementById('enrichmentList'); if (!list) return;
    list.className = '';
    list.innerHTML = entries.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Type</th><th>Value</th><th>Label</th><th>Notes</th><th></th></tr></thead><tbody>${entries.map((entry) => `<tr><td>${escapeHtml(humanize(entry.kind))}</td><td class="mono">${escapeHtml(entry.value)}</td><td>${escapeHtml(entry.label || '—')}</td><td>${escapeHtml(entry.notes || '—')}</td><td><button class="btn sm" data-delete-enrichment="${entry.id}">Delete</button></td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No local reference entries yet.</div>';
    list.querySelectorAll('[data-delete-enrichment]').forEach((button) => button.addEventListener('click', async () => { await window.api.siem.enrichment.delete(button.dataset.deleteEnrichment); refresh(); }));
  };
  document.getElementById('refreshEnrichment').addEventListener('click', refresh);
  document.getElementById('saveEnrichment').addEventListener('click', async () => {
    const value = document.getElementById('enrichValue').value.trim(); const status = document.getElementById('enrichmentStatus');
    if (!value) { status.textContent = 'Enter a value to save.'; return; }
    await window.api.siem.enrichment.save({ kind: document.getElementById('enrichKind').value, value, label: document.getElementById('enrichLabel').value, notes: document.getElementById('enrichNotes').value });
    document.getElementById('enrichValue').value = ''; status.textContent = 'Reference saved to this device.'; refresh();
  });
  document.getElementById('runEnrichmentLookup').addEventListener('click', async () => {
    const matches = await window.api.siem.enrichment.match(document.getElementById('enrichmentLookupText').value); const output = document.getElementById('enrichmentMatches');
    output.innerHTML = matches.length ? matches.map((entry) => `<div class="report-row"><strong>${escapeHtml(entry.label || entry.value)}</strong><span>${escapeHtml(humanize(entry.kind))} · <code>${escapeHtml(entry.value)}</code></span></div>`).join('') : 'No local reference values matched.';
  });
  await refresh();
}

async function renderSiemPlaybooks() {
  siemContent.innerHTML = `<h1 class="page-title">Analyst Playbooks</h1><div class="page-sub">Build reusable investigation and response checklists. Syscan records the review state; an analyst performs every response action outside the checklist and confirms it.</div><div class="panel"><div class="panel-header"><div class="panel-title">Create a playbook</div></div><div class="field-grid cols-2"><input class="field-input" id="playbookName" placeholder="Playbook name"/><input class="field-input" id="playbookDescription" placeholder="When to use this playbook"/><textarea class="field-input" id="playbookSteps" rows="5" placeholder="One investigation or response review step per line"></textarea></div><button class="btn primary" id="savePlaybook">Save checklist</button><div class="status-msg">No integrations or response actions are executed by a playbook.</div></div><div class="panel"><div class="panel-header"><div class="panel-title">Saved analyst playbooks</div><button class="btn sm" id="refreshPlaybooks">Refresh</button></div><div id="playbooksList" class="loading"><span class="spinner"></span>Loading playbooks…</div></div>`;
  const refresh = async () => {
    const entries = await window.api.siem.playbooks.list(); const list = document.getElementById('playbooksList'); if (!list) return;
    list.className = ''; list.innerHTML = entries.length ? entries.map((book) => `<article class="panel playbook-card"><header><div><strong>${escapeHtml(book.name)}</strong><div class="muted">${escapeHtml(book.description || '')}</div></div><button class="btn sm" data-delete-playbook="${book.id}">Delete</button></header><ol>${book.steps.map((step, index) => `<li><label><input type="checkbox" data-playbook-step="${book.id}" data-step-index="${index}" ${step.done ? 'checked' : ''}/> ${escapeHtml(step.text)}</label></li>`).join('')}</ol><div class="muted">${book.steps.filter((step) => step.done).length} of ${book.steps.length} review steps complete</div></article>`).join('') : '<div class="empty">No playbooks saved yet.</div>';
    list.querySelectorAll('[data-playbook-step]').forEach((input) => input.addEventListener('change', async () => { const id = input.dataset.playbookStep; const book = entries.find((entry) => entry.id === id); const steps = book.steps.map((step, index) => ({ ...step, done: index === Number(input.dataset.stepIndex) ? input.checked : step.done })); await window.api.siem.playbooks.update(id, { steps }); refresh(); }));
    list.querySelectorAll('[data-delete-playbook]').forEach((button) => button.addEventListener('click', async () => { await window.api.siem.playbooks.delete(button.dataset.deletePlaybook); refresh(); }));
  };
  document.getElementById('refreshPlaybooks').addEventListener('click', refresh);
  document.getElementById('savePlaybook').addEventListener('click', async () => {
    const status = document.querySelector('#savePlaybook + .status-msg');
    try { await window.api.siem.playbooks.save({ name: document.getElementById('playbookName').value, description: document.getElementById('playbookDescription').value, steps: document.getElementById('playbookSteps').value.split(/\r?\n/).map((text) => ({ text, done: false })) }); document.getElementById('playbookName').value = ''; document.getElementById('playbookDescription').value = ''; document.getElementById('playbookSteps').value = ''; status.textContent = 'Checklist saved locally.'; refresh(); } catch (error) { status.textContent = error.message; }
  });
  await refresh();
}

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
        <button class="btn sm" data-replayrule="${r.id}">Dry-run</button>
        <button class="btn sm" data-toggle="${r.id}" data-enabled="${r.enabled !== false}">${r.enabled !== false ? 'Disable' : 'Enable'}</button>
        <button class="btn sm" data-delrule="${r.id}" style="color:var(--bad)">Delete</button>
      </div>
      <div class="rule-replay-result" data-replay-result="${r.id}" hidden></div>
    </div>`
    )
    .join('');
  listEl.querySelectorAll('[data-replayrule]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      const resultEl = listEl.querySelector(`[data-replay-result="${btn.dataset.replayrule}"]`);
      resultEl.hidden = false;
      resultEl.textContent = 'Checking the latest 5,000 retained local logs…';
      const result = await window.api.siem.rules.replay(btn.dataset.replayrule);
      resultEl.innerHTML = `<strong>${result.matchCount} matches</strong> across ${result.totalLogs} recent logs. This dry-run created no alerts.${result.samples.length ? `<ul>${result.samples.map((sample) => `<li><span class="mono">${escapeHtml(sample.source)}</span> · ${escapeHtml(sample.message)}</li>`).join('')}</ul>` : ''}`;
    })
  );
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
