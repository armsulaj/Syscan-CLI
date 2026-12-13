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
      { key: 'diskhealth', label: 'Disk S.M.A.R.T. Health' },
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
      { key: 'schedtasks', label: 'Scheduled Tasks' },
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

function renderCliPage(page) {
  if (page === 'dashboard') renderDashboard();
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
