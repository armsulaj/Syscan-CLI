// ---------------------------------------------------------------------------
// Bootstrap: mode switching (Syscan CLI <-> Syscan SIEM), nav, navigation
// ---------------------------------------------------------------------------
window.appState = { version: '', isAdmin: false, reportsDir: '' };
window.currentPage = null;
let currentMode = 'cli';
Object.defineProperty(window, 'currentMode', { get: () => currentMode });

function navItemsForMode(mode) {
  if (mode === 'siem') return SIEM_NAV;
  if (mode === 'attk') return ATTK_NAV;
  return CLI_NAV;
}

function renderNav() {
  const navEl = document.getElementById('nav');
  const items = navItemsForMode(currentMode);
  let lastGroup = null;
  navEl.innerHTML = items
    .map((item) => {
      const groupHtml = item.group && item.group !== lastGroup ? `<div class="nav-group-header">${escapeHtml(item.group)}</div>` : '';
      lastGroup = item.group || lastGroup;
      return `${groupHtml}<button class="nav-item" data-page="${item.key}" title="${escapeHtml(item.label)}">${icon(item.icon)}<span>${escapeHtml(item.label)}</span></button>`;
    })
    .join('');
  navEl.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => navigateTo(btn.dataset.page));
  });
}

function setActiveNav(page) {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.page === page);
  });
}

function navigateTo(page) {
  if (window.currentPage === 'live' && page !== 'live') window.api.stopLive();
  window.currentPage = page;
  setActiveNav(page);
  if (currentMode === 'siem') renderSiemPage(page);
  else if (currentMode === 'attk') renderAttkPage(page);
  else renderCliPage(page);
  window.refreshAiAssistantContext?.();
}
window.navigateTo = navigateTo;

function applyBrand() {
  const titleEl = document.getElementById('brandTitle');
  const logoEl = document.getElementById('brandLogo');
  const bodyEl = document.body;
  bodyEl.classList.remove('mode-siem', 'mode-attk');
  if (currentMode === 'siem') {
    titleEl.innerHTML = 'SYSCAN<span>SIEM</span>';
    logoEl.src = '../assets/SyscanSIEM_logo.png';
    bodyEl.classList.add('mode-siem');
  } else if (currentMode === 'attk') {
    titleEl.innerHTML = 'SYSCAN<span>ATTK</span>';
    logoEl.src = '../assets/SyscanATTK_logo.png';
    bodyEl.classList.add('mode-attk');
  } else {
    titleEl.innerHTML = 'SYSCAN<span>CLI</span>';
    logoEl.src = '../assets/SyscanCLI_logo.png';
  }
}

function switchMode(mode) {
  if (mode === currentMode) return;
  if (window.currentPage === 'live') window.api.stopLive();
  currentMode = mode;
  document.querySelectorAll('.mode-btn').forEach((btn) => btn.classList.toggle('active', btn.dataset.mode === mode));
  applyBrand();
  renderNav();
  navigateTo(navItemsForMode(mode)[0].key);
}

document.querySelectorAll('.mode-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchMode(btn.dataset.mode));
});

// ---------------------------------------------------------------------------
// Collapsible sidebar (icon-only mode, preference remembered across launches)
// ---------------------------------------------------------------------------
function setSidebarCollapsed(collapsed) {
  const sidebar = document.getElementById('sidebar');
  sidebar.classList.toggle('collapsed', collapsed);
  document.getElementById('sidebarToggleBtn').title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
  localStorage.setItem('syscan.sidebarCollapsed', collapsed ? '1' : '0');
}
document.getElementById('sidebarToggleBtn').addEventListener('click', () => {
  setSidebarCollapsed(!document.getElementById('sidebar').classList.contains('collapsed'));
});
setSidebarCollapsed(localStorage.getItem('syscan.sidebarCollapsed') === '1');

// ---------------------------------------------------------------------------
// Collapsible in-app article reader (replaces a separate pop-up window) —
// a right-side drawer with a real Electron <webview>, so "Read Article"
// never leaves the app or steals focus into another window.
// ---------------------------------------------------------------------------
function openArticleDrawer(url, title) {
  if (!/^https?:\/\//i.test(String(url))) return;
  const drawer = document.getElementById('articleDrawer');
  const webview = document.getElementById('articleWebview');
  document.getElementById('articleDrawerTitle').textContent = title || url;
  document.getElementById('articleDrawerExternalBtn').onclick = () => window.api.openExternal(url);
  if (webview.src !== url) webview.src = url;
  drawer.classList.add('open');
}
function closeArticleDrawer() {
  document.getElementById('articleDrawer').classList.remove('open');
}
window.openArticleDrawer = openArticleDrawer;
document.getElementById('articleDrawerCloseBtn').addEventListener('click', closeArticleDrawer);

// ---------------------------------------------------------------------------
// Generic slide-in detail flyout (Defender/Sentinel-style quick triage pane),
// shared by the Alerts and Cases list pages — clicking a row opens this
// instead of navigating away, so the queue stays in place behind it.
// ---------------------------------------------------------------------------
function openFlyout(title, bodyHtml) {
  document.getElementById('flyoutTitle').textContent = title;
  document.getElementById('flyoutBody').innerHTML = bodyHtml;
  document.getElementById('siemFlyout').classList.add('open');
}
function closeFlyout() {
  document.getElementById('siemFlyout').classList.remove('open');
}
window.openFlyout = openFlyout;
window.closeFlyout = closeFlyout;
document.getElementById('flyoutCloseBtn').addEventListener('click', closeFlyout);

// ---------------------------------------------------------------------------
// SIEM global search — one search across Logs + Alerts + Cases
// ---------------------------------------------------------------------------
function wireSiemGlobalSearch() {
  const input = document.getElementById('siemSearchInput');
  const resultsEl = document.getElementById('siemSearchResults');
  let debounceTimer = null;

  function closeResults() {
    resultsEl.classList.remove('open');
    resultsEl.innerHTML = '';
  }

  function resultGroup(title, items, render) {
    if (!items.length) return '';
    return `<div class="siem-search-group-title">${escapeHtml(title)}</div>${items.map(render).join('')}`;
  }

  async function runSearch(query) {
    if (!query.trim()) return closeResults();
    const { logs, alerts, cases } = await window.api.siem.search.global(query);
    if (!logs.length && !alerts.length && !cases.length) {
      resultsEl.innerHTML = '<div class="siem-search-empty">No matches.</div>';
      resultsEl.classList.add('open');
      return;
    }
    resultsEl.innerHTML =
      resultGroup('Logs', logs, (l) => `<div class="siem-search-result" data-go="logs"><div>${escapeHtml(l.message)}</div><div class="sr-sub">${escapeHtml(l.source)}</div></div>`) +
      resultGroup('Alerts', alerts, (a) => `<div class="siem-search-result" data-go="alerts"><div>${escapeHtml(a.title)}</div><div class="sr-sub">${escapeHtml(a.source || '')}</div></div>`) +
      resultGroup('Cases', cases, (c) => `<div class="siem-search-result" data-go="cases" data-case="${c.id}"><div>${escapeHtml(c.title)}</div><div class="sr-sub">${humanize(c.status)}</div></div>`);
    resultsEl.classList.add('open');
    resultsEl.querySelectorAll('[data-go]').forEach((row) =>
      row.addEventListener('click', () => {
        closeResults();
        input.value = '';
        if (row.dataset.go === 'cases' && row.dataset.case) {
          caseViewState = { mode: 'detail', caseId: row.dataset.case };
        }
        navigateTo(row.dataset.go);
      })
    );
  }

  input.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    const query = input.value;
    debounceTimer = setTimeout(() => runSearch(query), 220);
  });
  input.addEventListener('focus', () => {
    if (input.value.trim()) runSearch(input.value);
  });
  document.addEventListener('keydown', (event) => {
    if (currentMode !== 'siem') return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      input.focus();
      input.select();
    } else if (event.key === 'Escape') {
      closeResults();
      if (document.activeElement === input) input.blur();
    }
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.siem-search-bar')) closeResults();
  });
}

async function boot() {
  window.appState = await window.api.init();
  document.getElementById('versionLabel').textContent = `v${window.appState.version}`;
  const adminBadge = document.getElementById('adminBadge');
  adminBadge.textContent = window.appState.isAdmin ? 'Administrator' : 'Standard User';
  adminBadge.className = `badge ${window.appState.isAdmin ? 'badge-ok' : 'badge-warn'}`;

  applyBrand();
  renderNav();
  navigateTo('dashboard');
  initAiAssistant();
  wireSiemGlobalSearch();
}

boot();
