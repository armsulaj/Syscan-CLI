// ---------------------------------------------------------------------------
// Syscan CLI pages (diagnostics mode)
// ---------------------------------------------------------------------------
const CATALOG = {
  hardware: {
    title: 'Hardware Diagnostics',
    sub: 'CPU, memory, GPU, storage and physical device information.',
    items: [
      { key: 'os', label: 'Operating System' },
      { key: 'cpu', label: 'CPU' },
      { key: 'ram', label: 'RAM' },
      { key: 'gpu', label: 'GPU' },
      { key: 'storage', label: 'Storage & Disk Health' },
      { key: 'diskhealth', label: 'Drive Health' },
      { key: 'drivers', label: 'Drivers' },
      { key: 'battery', label: 'Battery' },
      { key: 'temperature', label: 'Temperature' },
    ],
  },
  system: {
    title: 'System Diagnostics',
    sub: 'Processes, startup items, services and update status.',
    items: [
      { key: 'processes', label: 'Running Processes' },
      { key: 'topprocesses', label: 'Top Processes' },
      { key: 'startup', label: 'Startup Programs' },
      { key: 'schedtasks', label: 'Scheduled Background Tasks' },
      { key: 'services', label: 'Services' },
      { key: 'programs', label: 'Installed Programs' },
      { key: 'updates', label: 'Windows Updates' },
      { key: 'pendingreboot', label: 'Pending Reboot' },
      { key: 'events', label: 'Event Logs' },
      { key: 'criticalevents', label: 'Quick Event Viewer (Critical/Error)' },
      { key: 'uptime', label: 'Uptime & Hostname' },
    ],
  },
  network: {
    title: 'Network Diagnostics',
    sub: 'Interfaces, listening ports, connections and Wi-Fi profiles.',
    items: [
      { key: 'network', label: 'Network Interfaces' },
      { key: 'ports', label: 'Open Ports' },
      { key: 'connections', label: 'Active Connections' },
      { key: 'wifi', label: 'Saved Wi-Fi Profiles' },
    ],
  },
  security: {
    title: 'Security Diagnostics',
    sub: 'Accounts, firewall, Windows Defender and antivirus products.',
    items: [
      { key: 'users', label: 'User Accounts' },
      { key: 'firewall', label: 'Firewall' },
      { key: 'defender', label: 'Windows Defender' },
      { key: 'antivirus', label: 'Antivirus Products' },
    ],
  },
};

const ALL_LABELS = Object.values(CATALOG)
  .flatMap((c) => c.items)
  .reduce((acc, i) => ((acc[i.key] = i.label), acc), {});

const CLI_NAV = [
  { key: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
  { key: 'local-alerts', label: 'System Alerts', icon: 'alerts' },
  { key: 'local-cases', label: 'Cases', icon: 'cases' },
  { key: 'local-logs', label: 'System Logs', icon: 'logs' },
  { key: 'hardware', label: 'Hardware', icon: 'hardware' },
  { key: 'system', label: 'System', icon: 'system' },
  { key: 'network', label: 'Network', icon: 'network' },
  { key: 'security', label: 'Security', icon: 'security' },
  { key: 'live', label: 'Live Monitor', icon: 'live' },
  { key: 'reports', label: 'Reports', icon: 'reports' },
  { key: 'tools', label: 'Tools', icon: 'tools' },
];

let activeCategoryItem = {}; // categoryKey -> selected diag key
const content = document.getElementById('content');
let cliHealthRefreshTimer = null;
let cliAlertInvestigationId = null;
window.stopCliTransientWork = () => {
  if (cliHealthRefreshTimer) { clearInterval(cliHealthRefreshTimer); cliHealthRefreshTimer = null; }
  if (typeof liveProcTimer !== 'undefined' && liveProcTimer) { clearInterval(liveProcTimer); liveProcTimer = null; }
};

function renderCliPage(page) {
  if (cliHealthRefreshTimer) { clearInterval(cliHealthRefreshTimer); cliHealthRefreshTimer = null; }
  if (page === 'dashboard') renderDashboard();
  else if (page === 'local-alerts') renderCliLocalAlerts(cliAlertInvestigationId);
  else if (page === 'local-cases') renderCliLocalCases();
  else if (page === 'local-logs') renderCliLocalLogs();
  else if (page === 'live') renderLive();
  else if (page === 'reports') renderReports();
  else if (page === 'tools') renderTools();
  else if (CATALOG[page]) renderCategoryPage(page);
}

// ---------------------------------------------------------------------------
// Export toolbar (shared by diagnostic panels)
// ---------------------------------------------------------------------------
function exportToolbarHtml(idSuffix) {
  return `
    <select class="btn" id="exportFormat-${idSuffix}">
      <option value="txt">.txt</option>
      <option value="json">.json</option>
      <option value="html">.html</option>
      <option value="md">.markdown</option>
      <option value="csv">.csv</option>
    </select>
    <button class="btn" id="exportBtn-${idSuffix}">Export</button>
  `;
}

function wireExportButton(idSuffix, title, getData) {
  const btn = document.getElementById(`exportBtn-${idSuffix}`);
  const select = document.getElementById(`exportFormat-${idSuffix}`);
  const statusEl = document.getElementById(`exportStatus-${idSuffix}`);
  if (!btn) return;
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    btn.textContent = 'Saving...';
    try {
      const result = await window.api.exportReport(title, getData(), select.value);
      statusEl.innerHTML = `Saved to reports/${escapeHtml(result.name)} &nbsp; <a class="link" data-open="${escapeHtml(result.name)}">Open</a>`;
      statusEl.querySelector('[data-open]').addEventListener('click', () => window.api.openReport(result.name));
    } catch (e) {
      statusEl.innerHTML = `<span style="color:var(--bad)">Export failed: ${escapeHtml(e.message || String(e))}</span>`;
    } finally {
      btn.disabled = false;
      btn.textContent = 'Export';
    }
  });
}

// ---------------------------------------------------------------------------
// Category pages (Hardware / System / Network / Security)
// ---------------------------------------------------------------------------
function renderCategoryPage(categoryKey) {
  const category = CATALOG[categoryKey];
  const selectedKey = activeCategoryItem[categoryKey] || category.items[0].key;
  activeCategoryItem[categoryKey] = selectedKey;

  content.innerHTML = `
    <h1 class="page-title">${escapeHtml(category.title)}</h1>
    <div class="page-sub">${escapeHtml(category.sub)}</div>
    <div class="chip-row">
      ${category.items
        .map(
          (item) =>
            `<button class="chip ${item.key === selectedKey ? 'active' : ''}" data-diag="${item.key}">${escapeHtml(item.label)}</button>`
        )
        .join('')}
    </div>
    <div id="diagResult"></div>
  `;

  content.querySelectorAll('.chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      activeCategoryItem[categoryKey] = chip.dataset.diag;
      content.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
      chip.classList.add('active');
      runDiagnosticInto('diagResult', chip.dataset.diag);
    });
  });

  runDiagnosticInto('diagResult', selectedKey);
}

async function runDiagnosticInto(containerId, diagKey) {
  if (diagKey === 'startup') return renderStartupManagerInto(containerId);

  const container = document.getElementById(containerId);
  const label = ALL_LABELS[diagKey] || diagKey;
  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">${escapeHtml(label)}</div>
        <div class="toolbar">
          ${exportToolbarHtml(diagKey)}
        </div>
      </div>
      <div id="body-${diagKey}" class="loading"><span class="spinner"></span>Scanning...</div>
      <div id="exportStatus-${diagKey}" class="status-msg"></div>
    </div>
  `;

  const result = await window.api.runDiag(diagKey);
  const bodyEl = document.getElementById(`body-${diagKey}`);
  if (!bodyEl) return; // user navigated away

  if (!result.ok) {
    bodyEl.className = 'error-box';
    bodyEl.innerHTML = `Could not retrieve this data: ${escapeHtml(result.error)}`;
    wireExportButton(diagKey, label, () => ({ error: result.error }));
    return;
  }

  bodyEl.className = '';
  bodyEl.innerHTML = renderNode(result.data);
  wireExportButton(diagKey, label, () => result.data);
}

// ---------------------------------------------------------------------------
// Startup / Autoruns manager - same list as the plain "Startup Programs"
// diagnostic, but with an Enable/Disable toggle per row (backed by the same
// registry flag Task Manager's Startup tab uses).
// ---------------------------------------------------------------------------
async function renderStartupManagerInto(containerId) {
  const container = document.getElementById(containerId);
  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Startup Programs</div>
        <div class="toolbar"><button class="btn" id="refreshStartupBtn">Refresh</button></div>
      </div>
      <div class="status-msg">Toggling here enables/disables the entry the same way Task Manager's Startup tab does &mdash; it takes effect on next sign-in, no restart needed for the change itself to save.</div>
      <div id="startupManagerBody" class="loading"><span class="spinner"></span>Scanning...</div>
    </div>
  `;
  document.getElementById('refreshStartupBtn').addEventListener('click', () => loadStartupManaged());
  await loadStartupManaged();
}

async function loadStartupManaged() {
  const bodyEl = document.getElementById('startupManagerBody');
  if (!bodyEl) return;
  bodyEl.className = 'loading';
  bodyEl.innerHTML = '<span class="spinner"></span>Scanning...';
  let items;
  try {
    items = await window.api.listStartupManaged();
  } catch (e) {
    bodyEl.className = 'error-box';
    bodyEl.textContent = 'Could not retrieve startup items: ' + (e.message || String(e));
    return;
  }
  if (!bodyEl.isConnected) return; // navigated away mid-request
  if (!items.length) {
    bodyEl.className = 'empty';
    bodyEl.textContent = 'No startup items found.';
    return;
  }
  bodyEl.className = '';
  bodyEl.innerHTML = items
    .map(
      (item, i) => `
      <div class="report-row">
        <span class="report-name">${escapeHtml(item.Name)} <span class="badge ${item.Enabled ? 'badge-ok' : 'badge-neutral'}">${item.Enabled ? 'Enabled' : 'Disabled'}</span></span>
        <span class="report-meta" style="flex:2;overflow:hidden;text-overflow:ellipsis" title="${escapeHtml(item.Command || '')}">${escapeHtml(item.Command || '')}</span>
        <span class="report-meta">${escapeHtml(item.Location || '')}</span>
        <button class="btn sm" data-startup-toggle="${i}">${item.Enabled ? 'Disable' : 'Enable'}</button>
      </div>`
    )
    .join('');
  bodyEl.querySelectorAll('[data-startup-toggle]').forEach((btn) =>
    btn.addEventListener('click', async () => {
      const item = items[Number(btn.dataset.startupToggle)];
      btn.disabled = true;
      try {
        await window.api.toggleStartupItem({ name: item.Name, subkey: item.Subkey, enable: !item.Enabled });
        await loadStartupManaged();
      } catch (e) {
        alert(e.message || String(e));
        btn.disabled = false;
      }
    })
  );
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
async function renderDashboard() {
  content.innerHTML = `
    <h1 class="page-title">Dashboard</h1>
    <div class="page-sub">System health overview and full diagnostic scan.</div>
    <div id="scoreGauges" class="gauge-row"><div class="loading"><span class="spinner"></span>Calculating system score...</div></div>
    <div id="quickStats" class="stat-grid"></div>
    <div class="siem-grid-2 cli-watch-grid"><section class="panel"><div class="panel-header"><div class="panel-title">Local system alerts</div><button class="btn sm" data-cli-nav="local-alerts">Open alerts</button></div><div id="cliHealthAlerts" class="loading"><span class="spinner"></span>Checking local health…</div></section><section class="panel"><div class="panel-header"><div class="panel-title">Local incident cases</div><button class="btn sm" data-cli-nav="local-cases">Open cases</button></div><div id="cliHealthCases" class="empty">Loading cases…</div></section></div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Full Diagnostic Scan</div>
        <div class="toolbar">
          <button class="btn primary" id="runFullBtn">Run Full Scan</button>
          ${exportToolbarHtml('full')}
        </div>
      </div>
      <div id="fullScanResult" class="empty">Run a full scan to collect every diagnostic category into one report.</div>
      <div id="exportStatus-full" class="status-msg"></div>
    </div>
  `;

  loadScoreAndStats();
  content.querySelectorAll('[data-cli-nav]').forEach((button) => button.addEventListener('click', () => window.navigateTo(button.dataset.cliNav)));
  refreshCliHealthWidgets();
  cliHealthRefreshTimer = setInterval(refreshCliHealthWidgets, 60000);

  document.getElementById('runFullBtn').addEventListener('click', async (e) => {
    const btn = e.target;
    btn.disabled = true;
    btn.textContent = 'Scanning... (this can take up to a minute)';
    const resultEl = document.getElementById('fullScanResult');
    resultEl.className = 'loading';
    resultEl.innerHTML = '<span class="spinner"></span>Running full diagnostic scan across all categories...';
    const result = await window.api.runFull();
    if (!result.ok) {
      resultEl.className = 'error-box';
      resultEl.textContent = 'Full scan failed: ' + result.error;
    } else {
      resultEl.className = '';
      resultEl.innerHTML = Object.entries(result.data)
        .map(([key, value]) => `<div class="subheading">${escapeHtml(ALL_LABELS[key] || key)}</div>${renderNode(value)}`)
        .join('');
      wireExportButton('full', 'Full Diagnostic Scan', () => result.data);
    }
    btn.disabled = false;
    btn.textContent = 'Run Full Scan';
  });
}

async function refreshCliHealthWidgets() {
  try {
    const [scan, alerts, cases] = await Promise.all([window.api.cli.healthScan(), window.api.cli.alerts.list(), window.api.cli.cases.list()]);
    const alertEl = document.getElementById('cliHealthAlerts'); const caseEl = document.getElementById('cliHealthCases');
    if (alertEl) { const active = alerts.filter((item) => item.status !== 'resolved'); alertEl.className = active.length ? 'cli-health-list' : 'empty'; alertEl.innerHTML = active.length ? active.slice(0, 5).map((item) => `<article class="cli-health-alert ${escapeHtml(item.severity)}"><div><strong>${escapeHtml(item.title)}</strong><p>${escapeHtml(item.recommendation)}</p></div><span class="badge badge-${item.severity === 'critical' || item.severity === 'high' ? 'high' : 'warn'}">${escapeHtml(item.severity)}</span></article>`).join('') : 'No active local health alerts. Device checks run in the background.'; }
    if (caseEl) { caseEl.className = cases.length ? 'cli-health-list' : 'empty'; caseEl.innerHTML = cases.length ? cases.slice(0, 5).map((item) => `<article class="cli-health-alert"><div><strong>${escapeHtml(item.title)}</strong><p>${escapeHtml(item.status)} · ${escapeHtml(item.assignee || 'Unassigned')}</p></div></article>`).join('') : 'No local cases. Create a case from any health alert.'; }
    return scan;
  } catch (error) { const alertEl = document.getElementById('cliHealthAlerts'); if (alertEl) { alertEl.className = 'error-box'; alertEl.textContent = error.message || String(error); } }
}

async function renderCliLocalAlerts(alertId = null) {
  if (alertId) return renderCliAlertInvestigation(alertId);
  content.innerHTML = `<h1 class="page-title">System Alerts</h1><div class="page-sub">Syscan checks this device while the app is open. Alerts include clear reasons and safe suggestions; Syscan does not change settings or remove files.</div><div class="toolbar"><button class="btn primary" id="scanCliHealthNow">Check this device now</button><span id="cliAlertStatus" class="status-msg">Background checks run about once a minute.</span></div><details class="panel cli-rule-summary"><summary>What Syscan checks</summary><div class="cli-rule-grid"><div><strong>Drive space</strong><span>Monitors every drive; alerts below 75% free and raises severity below 40%, 25%, and 10%.</span></div><div><strong>Memory and processor</strong><span>Checks memory and CPU every minute, with sustained-use thresholds and high-use process review.</span></div><div><strong>Drive health and heat</strong><span>Reviews reported disk health, repeated storage errors, and processor temperatures at 85°C or higher.</span></div><div><strong>Firewall and antivirus</strong><span>Checks firewall profiles, Defender real-time protection, scan age, definition age, and tamper protection.</span></div><div><strong>Startup and background tasks</strong><span>Reviews unusual script commands and user-writable file paths. These can be legitimate; verify them.</span></div><div><strong>Device upkeep</strong><span>Checks a very low unplugged battery, pending restart, waiting Windows updates, and repeated system errors.</span></div></div></details><section class="panel"><div class="panel-header"><div class="panel-title">Alert queue</div></div><div class="filter-bar"><input class="field-input" id="cliAlertSearch" placeholder="Search alert, recommendation, or tag…" /><select class="field-select" id="cliAlertSeverity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select><select class="field-select" id="cliAlertState"><option value="">All states</option><option>new</option><option>acknowledged</option><option>resolved</option></select></div><div id="cliAlertList" class="loading">Loading alerts…</div></section>`;
  const paint = async () => {
    const alerts = await window.api.cli.alerts.list(); const state = document.getElementById('cliAlertState').value; const severity = document.getElementById('cliAlertSeverity').value; const query = document.getElementById('cliAlertSearch').value.trim().toLowerCase(); const visible = alerts.filter((item) => (!state || item.status === state) && (!severity || item.severity === severity) && (!query || `${item.title} ${item.recommendation} ${(item.tags || []).join(' ')}`.toLowerCase().includes(query))); const list = document.getElementById('cliAlertList');
    list.className = visible.length ? 'cli-health-list' : 'empty';
    list.innerHTML = visible.length ? visible.map((item) => `<article class="cli-health-alert ${escapeHtml(item.severity)}"><div class="cli-health-main"><div class="list-row-badges"><strong>${escapeHtml(item.title)}</strong><span class="badge badge-${item.severity === 'critical' || item.severity === 'high' ? 'high' : 'warn'}">${escapeHtml(item.severity)}</span><span class="badge badge-neutral">${escapeHtml(item.status)}</span></div><p>${escapeHtml(item.recommendation)}</p><div class="cli-alert-list-meta">Seen ${new Date(item.lastSeenAt || item.createdAt).toLocaleString()}${item.tags?.length ? ` · ${item.tags.map((tag) => `#${escapeHtml(tag)}`).join(' ')}` : ''}</div><div class="toolbar"><button class="btn sm primary" data-cli-investigate="${escapeHtml(item.id)}">Investigate</button>${item.status === 'new' ? `<button class="btn sm" data-cli-alert-state="acknowledged" data-cli-alert-id="${escapeHtml(item.id)}">Acknowledge</button>` : ''}${item.status !== 'resolved' ? `<button class="btn sm" data-cli-alert-state="resolved" data-cli-alert-id="${escapeHtml(item.id)}">Resolve</button>` : ''}<button class="btn sm" data-cli-alert-case="${escapeHtml(item.id)}">Open Case</button></div></div></article>`).join('') : 'No local alerts match this filter.';
    list.querySelectorAll('[data-cli-investigate]').forEach((button) => button.addEventListener('click', () => { cliAlertInvestigationId = button.dataset.cliInvestigate; renderCliAlertInvestigation(cliAlertInvestigationId); }));
    list.querySelectorAll('[data-cli-alert-state]').forEach((button) => button.addEventListener('click', async () => { await window.api.cli.alerts.update(button.dataset.cliAlertId, { status: button.dataset.cliAlertState }); await paint(); }));
    list.querySelectorAll('[data-cli-alert-case]').forEach((button) => button.addEventListener('click', async () => { await window.api.cli.cases.create(button.dataset.cliAlertCase); window.navigateTo('local-cases'); }));
  };
  document.getElementById('cliAlertState').addEventListener('change', paint); document.getElementById('cliAlertSeverity').addEventListener('change', paint); document.getElementById('cliAlertSearch').addEventListener('input', paint);
  document.getElementById('scanCliHealthNow').addEventListener('click', async () => { const status = document.getElementById('cliAlertStatus'); status.textContent = 'Checking this device…'; try { await window.api.cli.healthScan(); status.textContent = 'Local check finished.'; await paint(); } catch (error) { status.textContent = error.message || String(error); } });
  await paint();
}

function cliInvestigationEvidenceHtml(evidence) {
  if (!evidence || typeof evidence !== 'object') return '<div class="empty">No detailed sensor payload was recorded for this alert.</div>';
  const rows = (item) => Object.entries(item || {}).filter(([, value]) => value !== null && value !== undefined && typeof value !== 'object').map(([key, value]) => `<div class="cli-evidence-fact"><span>${escapeHtml(humanize(key))}</span><strong>${escapeHtml(String(value))}</strong></div>`).join('');
  if (Array.isArray(evidence)) return evidence.length ? evidence.map((item) => `<div class="cli-evidence-record">${rows(item)}</div>`).join('') : '<div class="empty">No matching evidence records.</div>';
  const facts = rows(evidence);
  const nested = Object.entries(evidence).filter(([, value]) => Array.isArray(value) && value.length).map(([key, value]) => `<section class="cli-evidence-nested"><h3>${escapeHtml(humanize(key))}</h3>${value.map((item) => `<div class="cli-evidence-record">${rows(item)}</div>`).join('')}</section>`).join('');
  return `${facts ? `<div class="cli-evidence-record">${facts}</div>` : ''}${nested || (!facts ? '<div class="empty">No detailed sensor payload was recorded for this alert.</div>' : '')}`;
}

function cliHealthTrend(alert, logs) {
  const type = String(alert.key || '');
  const points = logs.filter((log) => log.source === 'local-health-watch' && log.raw).map((log) => {
    let value = null;
    if (type.startsWith('disk-space')) {
      const mount = alert.evidence?.drive;
      const volume = (log.raw.volumes || []).find((item) => item.mount === mount) || (log.raw.volumes || [])[0];
      value = volume?.freePct ?? log.raw.diskFreePct;
    } else if (type === 'memory-pressure') value = log.raw.ram;
    else if (type === 'cpu-pressure') value = log.raw.cpu;
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return null;
    return { at: log.at, value: Number(value) };
  }).filter(Boolean).sort((a, b) => a.at - b.at).slice(-60);
  if (points.length < 2) return '<div class="empty">More local samples are needed to draw a trend. Samples are collected while Syscan is open.</div>';
  const min = Math.min(...points.map((point) => point.value)); const max = Math.max(...points.map((point) => point.value)); const spread = Math.max(1, max - min);
  const coords = points.map((point, index) => `${Math.round(12 + (index / (points.length - 1)) * 696)},${Math.round(112 - ((point.value - min) / spread) * 82)}`).join(' ');
  const unit = type.startsWith('disk-space') ? 'free' : 'used';
  return `<div class="cli-trend-summary"><span>Last ${points.length} local samples</span><strong>${points.at(-1).value}% ${unit}</strong></div><div class="cli-health-chart"><svg viewBox="0 0 720 140" role="img" aria-label="${escapeHtml(alert.title)} trend"><line x1="12" y1="112" x2="708" y2="112" /><polyline points="${coords}" /><circle cx="${coords.split(' ').at(-1).split(',')[0]}" cy="${coords.split(' ').at(-1).split(',')[1]}" r="4" /></svg></div><div class="cli-chart-caption">${new Date(points[0].at).toLocaleString()} <span>to</span> ${new Date(points.at(-1).at).toLocaleString()}</div>`;
}

async function renderCliAlertInvestigation(alertId) {
  cliAlertInvestigationId = alertId;
  let details;
  try { details = await window.api.cli.alerts.details(alertId); }
  catch (_) { cliAlertInvestigationId = null; return renderCliLocalAlerts(); }
  const { alert, logs = [], relatedCases = [] } = details;
  const existingCase = relatedCases.find((item) => item.status !== 'resolved') || relatedCases[0];
  const tab = localStorage.getItem(`syscan.cliAlertTab.${alertId}`) || 'overview';
  const timeline = logs.slice().sort((a, b) => a.at - b.at);
  const detailRows = logs.filter((item) => item.source !== 'local-health-watch').slice(-24).reverse();
  content.innerHTML = `<div class="cli-alert-investigation"><div class="cli-case-breadcrumb"><button class="btn sm" id="cliBackAlerts">← System Alerts</button><span>/</span><span>Alert investigation</span></div><section class="panel cli-alert-hero"><div><div class="cli-investigation-kicker">LOCAL DEVICE ALERT <span>·</span> ${escapeHtml(String(alert.id).slice(-12))}</div><h1>${escapeHtml(alert.title)}</h1><div class="toolbar"><span class="badge badge-${alert.severity === 'critical' || alert.severity === 'high' ? 'high' : 'warn'}">${escapeHtml(alert.severity)}</span><span class="badge badge-neutral">${escapeHtml(alert.status)}</span><span class="badge badge-info">${escapeHtml(humanize(alert.key || 'health check'))}</span></div><p class="status-msg">First seen ${new Date(alert.createdAt).toLocaleString()} · Last observed ${new Date(alert.lastSeenAt || alert.createdAt).toLocaleString()}</p></div><div class="cli-alert-hero-actions">${alert.status === 'new' ? '<button class="btn" id="cliAckAlert">✓ Acknowledge</button>' : ''}${alert.status !== 'resolved' ? '<button class="btn" id="cliResolveAlert">Resolve</button>' : ''}${existingCase ? '<button class="btn primary" id="cliOpenCase">Open linked case</button>' : '<button class="btn primary" id="cliCreateCase">Create case</button>'}</div></section><div class="case-tabs cli-investigation-tabs" role="tablist"><button data-cli-alert-tab="overview" role="tab">Overview</button><button data-cli-alert-tab="evidence" role="tab">Evidence <span>${logs.length}</span></button><button data-cli-alert-tab="activity" role="tab">Activity <span>${timeline.length}</span></button></div><section class="cli-alert-page" data-cli-alert-page="overview"><div class="cli-investigation-grid"><div class="detail-main"><section class="panel"><div class="panel-header"><div class="panel-title">Why this alert appeared</div></div><p>${escapeHtml(alert.recommendation || 'Review the local health signal and confirm whether it matches expected device use.')}</p><div class="cli-alert-facts"><div><span>Rule</span><strong>${escapeHtml(humanize(alert.key || 'Local health rule'))}</strong></div><div><span>Source</span><strong>Local device health monitor</strong></div><div><span>Samples reviewed</span><strong>${logs.filter((item) => item.source === 'local-health-watch').length}</strong></div><div><span>Related cases</span><strong>${relatedCases.length}</strong></div></div></section><section class="panel"><div class="panel-header"><div class="panel-title">Recent device health</div><button class="btn sm" data-cli-alert-tab-jump="evidence">View evidence →</button></div>${cliHealthTrend(alert, logs)}</section><section class="panel"><div class="panel-header"><div class="panel-title">Analyst notes and tags</div></div><label class="field-label">Comment<textarea class="field-textarea" id="cliAlertInvestigationComment" rows="4" placeholder="Record what you checked or what should happen next">${escapeHtml(alert.comment || '')}</textarea></label><label class="field-label">Tags, separated by commas<input class="field-input" id="cliAlertInvestigationTags" value="${escapeHtml((alert.tags || []).join(', '))}" placeholder="storage, follow-up" /></label><div class="toolbar"><button class="btn primary" id="cliSaveAlertNotes">Save notes and tags</button><span id="cliAlertSaveStatus" class="status-msg"></span></div></section></div><aside class="detail-rail"><section class="panel"><div class="panel-header"><div class="panel-title">Observed evidence</div></div>${cliInvestigationEvidenceHtml(alert.evidence)}</section><section class="panel"><div class="panel-header"><div class="panel-title">Review guidance</div></div><p>Confirm the measurement and the device context. Syscan’s local rules are indicators, not a diagnosis. Verify before changing a setting or removing anything.</p><div class="cli-approval-note">Human review required for every remediation.</div></section></aside></div></section><section class="cli-alert-page" data-cli-alert-page="evidence" hidden><div class="panel"><div class="panel-header"><div class="panel-title">Health signal trend</div></div>${cliHealthTrend(alert, logs)}</div><div class="panel"><div class="panel-header"><div class="panel-title">Recorded sensor details</div></div>${cliInvestigationEvidenceHtml(alert.evidence)}</div><div class="panel"><div class="panel-header"><div class="panel-title">Related local records</div></div>${detailRows.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Record</th><th>Details</th></tr></thead><tbody>${detailRows.map((item) => `<tr><td>${new Date(item.at).toLocaleString()}</td><td>${escapeHtml(humanize(item.source || 'health event'))}</td><td>${escapeHtml(item.message || '')}<details class="raw-json"><summary>View record data</summary><pre>${escapeHtml(JSON.stringify(item.raw || {}, null, 2))}</pre></details></td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No related log entries have been recorded yet.</div>'}</div></section><section class="cli-alert-page" data-cli-alert-page="activity" hidden><div class="panel"><div class="panel-header"><div class="panel-title">Investigation activity</div><span class="status-msg">Local alert history</span></div>${timeline.length ? `<div class="cli-alert-timeline">${timeline.map((item) => `<article><span class="cli-timeline-dot"></span><div><strong>${escapeHtml(humanize(item.source || 'health monitor'))}</strong><p>${escapeHtml(item.message || '')}</p><time>${new Date(item.at).toLocaleString()}</time></div></article>`).join('')}</div>` : '<div class="empty">No activity recorded yet.</div>'}</div></section></div>`;
  const activate = (selected) => { content.querySelectorAll('[data-cli-alert-page]').forEach((page) => { page.hidden = page.dataset.cliAlertPage !== selected; }); content.querySelectorAll('[data-cli-alert-tab]').forEach((button) => { const active = button.dataset.cliAlertTab === selected; button.classList.toggle('active', active); button.setAttribute('aria-selected', String(active)); }); localStorage.setItem(`syscan.cliAlertTab.${alertId}`, selected); };
  content.querySelectorAll('[data-cli-alert-tab]').forEach((button) => button.addEventListener('click', () => activate(button.dataset.cliAlertTab)));
  content.querySelectorAll('[data-cli-alert-tab-jump]').forEach((button) => button.addEventListener('click', () => activate(button.dataset.cliAlertTabJump)));
  activate(tab);
  document.getElementById('cliBackAlerts').addEventListener('click', () => { cliAlertInvestigationId = null; renderCliLocalAlerts(); });
  document.getElementById('cliSaveAlertNotes').addEventListener('click', async () => { const status = document.getElementById('cliAlertSaveStatus'); try { await window.api.cli.alerts.update(alertId, { comment: document.getElementById('cliAlertInvestigationComment').value, tags: document.getElementById('cliAlertInvestigationTags').value.split(',') }); status.textContent = 'Saved on this device.'; } catch (error) { status.textContent = error.message || String(error); } });
  document.getElementById('cliAckAlert')?.addEventListener('click', async () => { await window.api.cli.alerts.update(alertId, { status: 'acknowledged' }); renderCliAlertInvestigation(alertId); });
  document.getElementById('cliResolveAlert')?.addEventListener('click', async () => { await window.api.cli.alerts.update(alertId, { status: 'resolved' }); renderCliAlertInvestigation(alertId); });
  document.getElementById('cliCreateCase')?.addEventListener('click', async () => { await window.api.cli.cases.create(alertId); window.navigateTo('local-cases'); });
  document.getElementById('cliOpenCase')?.addEventListener('click', () => window.navigateTo('local-cases'));
}

async function renderCliLocalCases() {
  content.innerHTML = `<h1 class="page-title">Local Cases</h1><div class="page-sub">Track system maintenance and investigation work from local health alerts. Status changes and comments are stored on this device.</div><section class="panel"><div class="panel-header"><div class="panel-title">Cases</div><button class="btn sm" id="refreshCliCases">Refresh</button></div><div id="cliCasesList" class="loading">Loading cases…</div></section>`;
  const paint = async () => { const cases = await window.api.cli.cases.list(); const list = document.getElementById('cliCasesList'); list.className = cases.length ? 'cli-case-list' : 'empty'; list.innerHTML = cases.length ? cases.map((item) => `<article class="panel cli-local-case"><div class="panel-header"><div class="panel-title">${escapeHtml(item.title)}</div><span class="badge badge-neutral">${escapeHtml(item.severity)} · ${escapeHtml(item.status)}</span></div><div class="case-score-strip"><label class="field-label">Status<select class="field-select" data-cli-case-status="${escapeHtml(item.id)}"><option ${item.status==='new'?'selected':''}>new</option><option ${item.status==='in-progress'?'selected':''}>in-progress</option><option ${item.status==='resolved'?'selected':''}>resolved</option></select></label><label class="field-label">Assignee<input class="field-input" data-cli-case-assignee="${escapeHtml(item.id)}" value="${escapeHtml(item.assignee || '')}" placeholder="Person or team" /></label></div><label class="field-label block">Comment<textarea class="field-textarea" rows="3" data-cli-case-comment="${escapeHtml(item.id)}">${escapeHtml(item.comment || '')}</textarea></label><div class="toolbar"><button class="btn primary" data-cli-case-save="${escapeHtml(item.id)}">Save case</button><button class="btn" data-cli-case-alert="${escapeHtml(item.alertId)}">Investigate source alert</button></div></article>`).join('') : 'No local cases yet. Open a case from a local alert to start tracking it.'; list.querySelectorAll('[data-cli-case-save]').forEach((button) => button.addEventListener('click', async () => { const id = button.dataset.cliCaseSave; await window.api.cli.cases.update(id, { status: list.querySelector(`[data-cli-case-status="${CSS.escape(id)}"]`).value, assignee: list.querySelector(`[data-cli-case-assignee="${CSS.escape(id)}"]`).value, comment: list.querySelector(`[data-cli-case-comment="${CSS.escape(id)}"]`).value }); await paint(); })); list.querySelectorAll('[data-cli-case-alert]').forEach((button) => button.addEventListener('click', () => { cliAlertInvestigationId = button.dataset.cliCaseAlert; window.navigateTo('local-alerts'); })); };
  document.getElementById('refreshCliCases').addEventListener('click', paint); await paint();
}

async function renderCliLocalLogs() {
  content.innerHTML = `<h1 class="page-title">Local System Logs</h1><div class="page-sub">Local health samples and alert state changes recorded by Syscan CLI on this device.</div><section class="panel"><div class="panel-header"><div class="panel-title">Health log</div><button class="btn sm" id="refreshCliLogs">Refresh</button></div><div id="cliLocalLogList" class="loading">Loading logs…</div></section>`;
  const paint = async () => { const logs = await window.api.cli.logs(); const list = document.getElementById('cliLocalLogList'); list.className = logs.length ? '' : 'empty'; list.innerHTML = logs.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Source</th><th>Message</th><th>Details</th></tr></thead><tbody>${logs.map((item) => `<tr><td>${new Date(item.at || item.createdAt).toLocaleString()}</td><td>${escapeHtml(item.source || 'local-health-watch')}</td><td>${escapeHtml(item.message || '')}</td><td><details class="raw-json"><summary>raw</summary><pre>${escapeHtml(JSON.stringify(item.raw || item, null, 2))}</pre></details></td></tr>`).join('')}</tbody></table></div>` : 'No local health logs yet.'; };
  document.getElementById('refreshCliLogs').addEventListener('click', paint); await paint();
}

async function loadScoreAndStats() {
  const [scoreRes, osRes, ramRes, storageRes, uptimeRes] = await Promise.all([
    window.api.runDiag('score'),
    window.api.runDiag('os'),
    window.api.runDiag('ram'),
    window.api.runDiag('storage'),
    window.api.runDiag('uptime'),
  ]);

  const gaugesEl = document.getElementById('scoreGauges');
  if (gaugesEl) {
    if (scoreRes.ok) {
      const s = scoreRes.data;
      gaugesEl.innerHTML =
        renderGauge('Performance', s.performance) +
        renderGauge('Security', s.security) +
        renderGauge('Health', s.health) +
        renderGauge(`Overall (${s.grade})`, s.overall);
    } else {
      gaugesEl.innerHTML = `<div class="error-box">Could not compute system score: ${escapeHtml(scoreRes.error)}</div>`;
    }
  }

  const statsEl = document.getElementById('quickStats');
  if (!statsEl) return;
  const cards = [];
  if (osRes.ok) cards.push(['Operating System', `${osRes.data.distro} (${osRes.data.build || osRes.data.release})`]);
  if (uptimeRes.ok) cards.push(['Uptime', formatUptime(uptimeRes.data.uptimeSeconds)]);
  if (ramRes.ok) cards.push(['RAM Used', `${ramRes.data.usedGB} GB / ${ramRes.data.totalGB} GB`]);
  if (storageRes.ok && storageRes.data.volumes[0]) {
    const v = storageRes.data.volumes.find((x) => x.mount && x.mount.toUpperCase().startsWith('C')) || storageRes.data.volumes[0];
    cards.push(['Disk Used (C:)', `${v.usePercent}% (${v.freeGB} GB free)`]);
  }
  statsEl.innerHTML = cards
    .map(([label, value]) => `<div class="stat-card"><div class="label">${escapeHtml(label)}</div><div class="value">${escapeHtml(value)}</div></div>`)
    .join('');
}

// ---------------------------------------------------------------------------
// Live Monitor
// ---------------------------------------------------------------------------
function renderLive() {
  content.innerHTML = `
    <h1 class="page-title">Live System Monitor</h1>
    <div class="page-sub">Updates every 1.5 seconds while this page is open.</div>
    <div class="gauge-row" id="liveGauges">
      ${renderGauge('CPU', 0)}${renderGauge('RAM', 0)}${renderGauge('Disk (C:)', 0)}
      <div class="gauge">
        <svg viewBox="0 0 100 100" style="visibility:hidden"><circle r="42" cx="50" cy="50"/></svg>
        <div class="gauge-value" id="liveNetValue">0</div>
        <div class="gauge-label">Network (Mbps)</div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Process Explorer</div>
        <div class="toolbar">
          <select class="btn" id="liveProcSort"><option value="cpu">Top CPU</option><option value="mem">Top Memory</option></select>
        </div>
      </div>
      <div id="liveProcBody" class="loading"><span class="spinner"></span>Scanning...</div>
    </div>
  `;

  window.api.onLiveUpdate((data) => {
    if (window.currentPage !== 'live') return;
    const gaugesEl = document.getElementById('liveGauges');
    if (!gaugesEl) return;
    gaugesEl.children[0].outerHTML = renderGauge('CPU', data.cpu);
    gaugesEl.children[1].outerHTML = renderGauge('RAM', data.ram);
    gaugesEl.children[2].outerHTML = renderGauge('Disk (C:)', data.disk);
    const netEl = document.getElementById('liveNetValue');
    if (netEl) netEl.textContent = data.network;
  });
  window.api.startLive();

  document.getElementById('liveProcSort').addEventListener('change', () => renderLiveProcesses());
  renderLiveProcesses();
  liveProcTimer = setInterval(renderLiveProcesses, 3000);
}

let liveProcTimer = null;
async function renderLiveProcesses() {
  if (window.currentPage !== 'live') {
    clearInterval(liveProcTimer);
    return;
  }
  const bodyEl = document.getElementById('liveProcBody');
  const sortEl = document.getElementById('liveProcSort');
  if (!bodyEl || !sortEl) {
    clearInterval(liveProcTimer);
    return;
  }
  const result = await window.api.runDiag('topprocesses');
  if (!bodyEl.isConnected) return;
  if (!result.ok) {
    bodyEl.className = 'error-box';
    bodyEl.textContent = result.error;
    return;
  }
  const rows = sortEl.value === 'mem' ? result.data.byMem : result.data.byCpu;
  bodyEl.className = '';
  bodyEl.innerHTML = renderTable(rows, sortEl.value === 'mem' ? ['pid', 'name', 'memMB'] : ['pid', 'name', 'cpu', 'memMB']);
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------
async function renderReports() {
  content.innerHTML = `
    <h1 class="page-title">Reports</h1>
    <div class="page-sub">Everything exported from Syscan CLI, saved to the reports folder next to the app.</div>
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Saved Reports</div>
        <div class="toolbar">
          <button class="btn" id="refreshReportsBtn">Refresh</button>
          <button class="btn" id="openFolderBtn">Open Reports Folder</button>
        </div>
      </div>
      <div id="reportsList" class="loading"><span class="spinner"></span>Loading reports...</div>
    </div>
    <div class="panel">
      <div class="panel-header"><div class="panel-title">Score Trend</div></div>
      <div class="status-msg">Built from previously exported reports that included a system score (Dashboard &rarr; Run Full Scan, or exporting the Score diagnostic) &mdash; no separate history is tracked, so export periodically to build a trend.</div>
      <div id="scoreTrendBody" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="panel">
      <div class="panel-header"><div class="panel-title">Compare Two Reports</div></div>
      <div class="field-row">
        <label>First:</label>
        <select class="field-select" id="cmpA"></select>
        <label>Second:</label>
        <select class="field-select" id="cmpB"></select>
        <button class="btn" id="cmpBtn">Compare</button>
      </div>
      <div id="cmpResult"></div>
    </div>
  `;

  document.getElementById('openFolderBtn').addEventListener('click', () => window.api.openReportsFolder());
  document.getElementById('refreshReportsBtn').addEventListener('click', loadReportsList);
  document.getElementById('cmpBtn').addEventListener('click', doCompareReports);

  await Promise.all([loadReportsList(), loadScoreTrend()]);
}

async function loadScoreTrend() {
  const bodyEl = document.getElementById('scoreTrendBody');
  if (!bodyEl) return;
  const points = await window.api.getScoreHistory();
  if (!bodyEl.isConnected) return;
  if (!points.length) {
    bodyEl.className = 'empty';
    bodyEl.textContent = 'No score data in saved reports yet.';
    return;
  }
  bodyEl.className = '';
  bodyEl.innerHTML = renderScoreTrendChart(points) + renderTable(points, ['at', 'overall', 'performance', 'security', 'health', 'grade']);
}

function renderScoreTrendChart(points) {
  const w = 600, h = 140, pad = 10;
  const step = points.length > 1 ? (w - pad * 2) / (points.length - 1) : 0;
  const toXY = (v, i) => [pad + i * step, h - pad - (Math.max(0, Math.min(100, v)) / 100) * (h - pad * 2)];
  const line = (key, color) => {
    const coords = points.map((p, i) => toXY(p[key] || 0, i));
    const d = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="${color}" />`).join('');
    return `<path d="${d}" fill="none" stroke="${color}" stroke-width="2" />${dots}`;
  };
  return `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;max-width:${w}px;height:${h}px;display:block;margin-bottom:12px">
      ${line('overall', 'var(--accent)')}
      ${line('performance', '#4ade80')}
      ${line('security', '#fbbf24')}
      ${line('health', '#818cf8')}
    </svg>
    <div class="status-msg"><span style="color:var(--accent)">&#9632;</span> Overall &nbsp; <span style="color:#4ade80">&#9632;</span> Performance &nbsp; <span style="color:#fbbf24">&#9632;</span> Security &nbsp; <span style="color:#818cf8">&#9632;</span> Health</div>
  `;
}

async function loadReportsList() {
  const listEl = document.getElementById('reportsList');
  if (!listEl) return;
  listEl.className = 'loading';
  listEl.innerHTML = '<span class="spinner"></span>Loading reports...';
  const reports = await window.api.listReports();

  if (reports.length === 0) {
    listEl.className = 'empty';
    listEl.textContent = 'No reports saved yet. Export a diagnostic from any category page.';
  } else {
    listEl.className = '';
    listEl.innerHTML = reports
      .map(
        (r) => `
        <div class="report-row">
          <span class="ext-tag">${escapeHtml(r.ext)}</span>
          <span class="report-name">${escapeHtml(r.name)}</span>
          <span class="report-meta">${r.sizeKB} KB</span>
          <span class="report-meta">${new Date(r.mtime).toLocaleString()}</span>
          <button class="btn" data-open="${escapeHtml(r.name)}">Open</button>
          <button class="btn" data-del="${escapeHtml(r.name)}">Delete</button>
        </div>`
      )
      .join('');
    listEl.querySelectorAll('[data-open]').forEach((btn) =>
      btn.addEventListener('click', () => window.api.openReport(btn.dataset.open))
    );
    listEl.querySelectorAll('[data-del]').forEach((btn) =>
      btn.addEventListener('click', async () => {
        if (!confirm(`Delete ${btn.dataset.del}?`)) return;
        await window.api.deleteReport(btn.dataset.del);
        loadReportsList();
      })
    );
  }

  const [selA, selB] = [document.getElementById('cmpA'), document.getElementById('cmpB')];
  if (selA && selB) {
    const options = reports.map((r) => `<option value="${escapeHtml(r.name)}">${escapeHtml(r.name)}</option>`).join('');
    selA.innerHTML = options;
    selB.innerHTML = options;
  }
}

async function doCompareReports() {
  const a = document.getElementById('cmpA').value;
  const b = document.getElementById('cmpB').value;
  const resultEl = document.getElementById('cmpResult');
  if (!a || !b) {
    resultEl.innerHTML = '<div class="empty">Need two saved reports to compare.</div>';
    return;
  }
  resultEl.innerHTML = '<div class="loading"><span class="spinner"></span>Comparing...</div>';
  try {
    const parts = await window.api.compareReports(a, b);
    resultEl.innerHTML = parts
      .map((p) => {
        const cls = p.added ? 'diff-added' : p.removed ? 'diff-removed' : '';
        return `<div class="diff-line ${cls}">${escapeHtml(p.value)}</div>`;
      })
      .join('');
  } catch (e) {
    resultEl.innerHTML = `<div class="error-box">Compare failed: ${escapeHtml(e.message || String(e))}</div>`;
  }
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------
function renderTools() {
  content.innerHTML = `
    <h1 class="page-title">Tools & Utilities</h1>
    <div class="page-sub">Updates, administrator privileges and app information.</div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Check for Updates</div>
        <div class="toolbar"><button class="btn" id="checkUpdateBtn">Check Now</button></div>
      </div>
      <div id="updateResult" class="empty">Click "Check Now" to compare against the latest release on GitHub.</div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">Administrator Privileges</div>
        <div class="toolbar">
          <button class="btn primary" id="relaunchAdminBtn" ${window.appState.isAdmin ? 'disabled' : ''}>
            ${window.appState.isAdmin ? 'Already Running as Administrator' : 'Relaunch as Administrator'}
          </button>
        </div>
      </div>
      <div class="empty">Some checks (Windows Defender, battery report, firewall, System Restore points) are more complete with administrator privileges.</div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">System Restore Points</div>
        <div class="toolbar"><button class="btn" id="refreshRestoreBtn">Refresh</button></div>
      </div>
      <div class="field-row">
        <input class="field-input" id="restoreDesc" placeholder="Description (optional)" style="flex:1" />
        <button class="btn primary" id="createRestoreBtn">Create Restore Point</button>
      </div>
      <div id="restoreCreateStatus" class="status-msg"></div>
      <div id="restorePointsBody" class="loading"><span class="spinner"></span>Loading...</div>
    </div>

    <div class="panel about-card">
      <div class="panel-header"><div class="panel-title">About Syscan CLI</div></div>
      <p><span class="about-label">Version</span> ${escapeHtml(window.appState.version)}</p>
      <p><span class="about-label">Author</span> armsulaj</p>
      <p><span class="about-label">Repository</span> <a class="link" id="repoLink">github.com/armsulaj/Syscan-CLI</a></p>
      <p><span class="about-label">Reports Folder</span> ${escapeHtml(window.appState.reportsDir)}</p>
    </div>
  `;

  document.getElementById('checkUpdateBtn').addEventListener('click', async (e) => {
    const btn = e.target;
    btn.disabled = true;
    btn.textContent = 'Checking...';
    const resultEl = document.getElementById('updateResult');
    const res = await window.api.checkUpdate();
    if (!res.ok) {
      resultEl.className = 'error-box';
      resultEl.textContent = res.error;
    } else {
      resultEl.className = '';
      resultEl.innerHTML = res.updateAvailable
        ? `A new version is available: <strong>${escapeHtml(res.latest)}</strong> (current: ${escapeHtml(res.current)}). <a class="link" id="openRepoFromUpdate">View on GitHub</a>`
        : `You are running the latest version (${escapeHtml(res.current)}).`;
      const link = document.getElementById('openRepoFromUpdate');
      if (link) link.addEventListener('click', () => window.api.openExternal('https://github.com/armsulaj/Syscan-CLI'));
    }
    btn.disabled = false;
    btn.textContent = 'Check Now';
  });

  const relaunchBtn = document.getElementById('relaunchAdminBtn');
  if (!window.appState.isAdmin) {
    relaunchBtn.addEventListener('click', () => window.api.relaunchAdmin());
  }

  document.getElementById('repoLink').addEventListener('click', () => window.api.openExternal('https://github.com/armsulaj/Syscan-CLI'));

  document.getElementById('refreshRestoreBtn').addEventListener('click', () => loadRestorePoints());
  document.getElementById('createRestoreBtn').addEventListener('click', async (e) => {
    const desc = document.getElementById('restoreDesc').value.trim();
    const statusEl = document.getElementById('restoreCreateStatus');
    e.target.disabled = true;
    statusEl.textContent = 'Creating restore point... this can take a minute.';
    try {
      await window.api.createRestorePoint(desc);
      statusEl.textContent = 'Restore point created.';
      document.getElementById('restoreDesc').value = '';
      loadRestorePoints();
    } catch (err) {
      statusEl.innerHTML = `<span style="color:var(--bad)">${escapeHtml(err.message || String(err))}</span>`;
    } finally {
      e.target.disabled = false;
    }
  });
  loadRestorePoints();
}

async function loadRestorePoints() {
  const bodyEl = document.getElementById('restorePointsBody');
  if (!bodyEl) return;
  bodyEl.className = 'loading';
  bodyEl.innerHTML = '<span class="spinner"></span>Loading...';
  try {
    const points = await window.api.listRestorePoints();
    if (!bodyEl.isConnected) return;
    bodyEl.className = '';
    bodyEl.innerHTML = points.length
      ? renderTable(points, ['SequenceNumber', 'Description', 'RestorePointType', 'CreationTime'])
      : '<div class="empty">No restore points found. System Protection may be turned off for this drive.</div>';
  } catch (e) {
    if (!bodyEl.isConnected) return;
    bodyEl.className = 'error-box';
    bodyEl.textContent = 'Could not list restore points: ' + (e.message || String(e));
  }
}
