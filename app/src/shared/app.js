// ---------------------------------------------------------------------------
// Bootstrap: mode switching (Syscan CLI <-> Syscan SIEM), nav, navigation
// ---------------------------------------------------------------------------
window.appState = { version: '', isAdmin: false, reportsDir: '' };
window.currentPage = null;
const supportedModes = ['cli', 'siem', 'attk'];
let currentMode = supportedModes.includes(localStorage.getItem('syscan.lastMode')) ? localStorage.getItem('syscan.lastMode') : 'cli';
Object.defineProperty(window, 'currentMode', { get: () => currentMode });

function defaultPageForMode(mode) { return mode === 'siem' ? 'overview' : mode === 'attk' ? 'attk-ai' : 'dashboard'; }
function pageForMode(mode) {
  const saved = localStorage.getItem(`syscan.lastPage.${mode}`);
  return navItemsForMode(mode).some((item) => item.key === saved) ? saved : defaultPageForMode(mode);
}
function updateWorkspaceContext(page = window.currentPage) {
  const appName = currentMode === 'siem' ? 'Syscan SIEM' : currentMode === 'attk' ? 'Syscan ATTK' : 'Syscan CLI';
  const appNameEl = document.getElementById('workspaceAppName');
  const pageNameEl = document.getElementById('workspacePageName');
  const mark = document.getElementById('workspaceMark');
  if (appNameEl) appNameEl.textContent = appName;
  if (pageNameEl) pageNameEl.textContent = navItemsForMode(currentMode).find((item) => item.key === page)?.label || 'Workspace';
  if (mark) mark.textContent = currentMode === 'siem' ? '◎' : currentMode === 'attk' ? '⌁' : '✦';
}

function setAppearance(appearance) {
  const light = appearance === 'light';
  document.body.classList.toggle('theme-light', light);
  const button = document.getElementById('appearanceToggleBtn');
  const label = document.getElementById('appearanceToggleLabel');
  if (button) {
    button.setAttribute('aria-label', `Appearance: ${light ? 'Light' : 'Dark high contrast'}`);
    button.setAttribute('aria-pressed', light ? 'true' : 'false');
    button.title = `Switch to ${light ? 'Dark · High Contrast' : 'Light'} mode`;
  }
  if (label) label.textContent = light ? 'Nebula Light' : 'Dark · High Contrast';
  const iconEl = button?.querySelector('.appearance-toggle-icon');
  if (iconEl) iconEl.textContent = light ? '✧' : '☾';
  localStorage.setItem('syscan.appearance', light ? 'light' : 'dark');
}
setAppearance(localStorage.getItem('syscan.appearance') || 'dark');
document.getElementById('appearanceToggleBtn')?.addEventListener('click', () => setAppearance(document.body.classList.contains('theme-light') ? 'dark' : 'light'));

function navItemsForMode(mode) {
  if (mode === 'siem') return SIEM_NAV;
  if (mode === 'attk') return ATTK_NAV;
  return CLI_NAV;
}

function renderNav() {
  const navEl = document.getElementById('nav');
  const items = navItemsForMode(currentMode);
  if (currentMode === 'siem') {
    const categories = [...new Set(items.map((item) => item.group || 'Workspace'))];
    const savedOpen = localStorage.getItem('syscan.siem.navOpen') || 'Dashboard';
    const activePage = window.currentPage || defaultPageForMode(currentMode);
    const activeGroup = items.find((item) => item.key === activePage)?.group;
    const openGroup = categories.includes(activeGroup) ? activeGroup : savedOpen;
    const pagesByGroup = new Map(categories.map((group) => [group, items.filter((item) => (item.group || 'Workspace') === group)]));
    navEl.innerHTML = categories.map((group, index) => {
      const expanded = group === openGroup;
      const id = `siem-nav-category-${index}`;
      const pages = pagesByGroup.get(group).map((item) =>
        `<button class="nav-item" data-page="${item.key}" title="${escapeHtml(item.label)}">${icon(item.icon)}<span>${escapeHtml(item.label)}</span>${item.planned ? '<small class="nav-planned">Planned</small>' : ''}</button>`
      ).join('');
      return `<section class="nav-category${expanded ? ' expanded' : ''}"><button class="nav-category-toggle" type="button" aria-expanded="${expanded}" aria-controls="${id}"><span>${escapeHtml(group)}</span><span class="nav-category-chevron" aria-hidden="true">›</span></button><div class="nav-category-pages" id="${id}"${expanded ? '' : ' hidden'}>${pages}</div></section>`;
    }).join('');
    navEl.querySelectorAll('.nav-category-toggle').forEach((button) => button.addEventListener('click', () => {
      const category = button.closest('.nav-category');
      const expanded = !category.classList.contains('expanded');
      category.classList.toggle('expanded', expanded);
      button.setAttribute('aria-expanded', String(expanded));
      category.querySelector('.nav-category-pages').hidden = !expanded;
      if (expanded) localStorage.setItem('syscan.siem.navOpen', button.querySelector('span').textContent);
    }));
  } else {
  let lastGroup = null;
  navEl.innerHTML = items
    .map((item) => {
      const groupHtml = item.group && item.group !== lastGroup ? `<div class="nav-group-header">${escapeHtml(item.group)}</div>` : '';
      lastGroup = item.group || lastGroup;
      return `${groupHtml}<button class="nav-item" data-page="${item.key}" title="${escapeHtml(item.label)}">${icon(item.icon)}<span>${escapeHtml(item.label)}</span>${item.planned ? '<small class="nav-planned">Planned</small>' : ''}</button>`;
    })
    .join('');
  }
  navEl.querySelectorAll('.nav-item').forEach((btn) => {
    btn.setAttribute('aria-current', btn.dataset.page === window.currentPage ? 'page' : 'false');
    btn.addEventListener('click', () => navigateTo(btn.dataset.page));
  });
  document.querySelectorAll('.mode-btn').forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.mode === currentMode)));
  updateWorkspaceContext();
}

function setActiveNav(page) {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    const active = btn.dataset.page === page;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-current', active ? 'page' : 'false');
  });
}

function navigateTo(page) {
  if (window.currentPage === 'live' && page !== 'live') window.api.stopLive();
  window.currentPage = page;
  if (currentMode === 'siem') {
    const group = SIEM_NAV.find((item) => item.key === page)?.group;
    if (group) {
      localStorage.setItem('syscan.siem.navOpen', group);
      const section = [...document.querySelectorAll('.nav-category')].find((node) => node.querySelector('.nav-category-toggle span')?.textContent === group);
      if (section) {
        section.classList.add('expanded');
        section.querySelector('.nav-category-toggle')?.setAttribute('aria-expanded', 'true');
        section.querySelector('.nav-category-pages').hidden = false;
      }
    }
  }
  localStorage.setItem(`syscan.lastPage.${currentMode}`, page);
  setActiveNav(page);
  if (currentMode === 'siem') renderSiemPage(page);
  else if (currentMode === 'attk') renderAttkPage(page);
  else renderCliPage(page);
  updateWorkspaceContext(page);
  window.refreshAiAssistantContext?.();
}
window.navigateTo = navigateTo;

function applyBrand() {
  const titleEl = document.getElementById('brandTitle');
  const logoEl = document.getElementById('brandLogo');
  const bodyEl = document.body;
  bodyEl.classList.remove('mode-cli', 'mode-siem', 'mode-attk');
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
    bodyEl.classList.add('mode-cli');
  }
  updateWorkspaceContext();
}

function switchMode(mode) {
  if (!supportedModes.includes(mode) || mode === currentMode) return;
  localStorage.setItem(`syscan.lastPage.${currentMode}`, window.currentPage || defaultPageForMode(currentMode));
  if (window.currentPage === 'live') window.api.stopLive();
  window.stopCliTransientWork?.();
  closeFlyout();
  closeArticleDrawer();
  document.getElementById('siemSearchResults')?.classList.remove('open');
  const searchInput = document.getElementById('siemSearchInput');
  if (searchInput) searchInput.value = '';
  localStorage.setItem('syscan.lastMode', mode);
  currentMode = mode;
  document.querySelectorAll('.mode-btn').forEach((btn) => { btn.classList.toggle('active', btn.dataset.mode === mode); btn.setAttribute('aria-pressed', String(btn.dataset.mode === mode)); });
  applyBrand();
  renderNav();
  navigateTo(pageForMode(mode));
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
  if (window.syscanInvestigationContext?.surface === 'preview') {
    window.syscanInvestigationContext = null;
    window.syscanInvestigationContextPending = null;
    window.refreshAiAssistantContext?.();
  }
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
      resultGroup('Logs', logs, (l) => `<div class="siem-search-result" data-go="logs" data-record="${escapeHtml(l.id)}"><div>${escapeHtml(l.message)}</div><div class="sr-sub">${escapeHtml(l.source)}</div></div>`) +
      resultGroup('Alerts', alerts, (a) => `<div class="siem-search-result" data-go="alerts" data-record="${escapeHtml(a.id)}"><div>${escapeHtml(a.title)}</div><div class="sr-sub">${escapeHtml(a.source || '')}</div></div>`) +
      resultGroup('Cases', cases, (c) => `<div class="siem-search-result" data-go="cases" data-case="${c.id}"><div>${escapeHtml(c.title)}</div><div class="sr-sub">${humanize(c.status)}</div></div>`);
    resultsEl.classList.add('open');
    resultsEl.querySelectorAll('[data-go]').forEach((row) =>
      row.addEventListener('click', () => {
        closeResults();
        input.value = '';
        const page = row.dataset.go;
        navigateTo(page);
        if (page === 'cases' && row.dataset.case) { caseViewState = { mode: 'detail', caseId: row.dataset.case }; renderSiemCases(); }
        if (page === 'alerts' && row.dataset.record) { alertViewState = { mode: 'detail', alertId: row.dataset.record }; renderSiemAlerts(); }
        if (page === 'logs' && row.dataset.record) { logInvestigationId = row.dataset.record; renderLogInvestigation(logInvestigationId); }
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
  document.querySelectorAll('.mode-btn').forEach((button) => { button.classList.toggle('active', button.dataset.mode === currentMode); button.setAttribute('aria-pressed', String(button.dataset.mode === currentMode)); });
  navigateTo(pageForMode(currentMode));
  initAiAssistant();
  wireSiemGlobalSearch();
  const timeRange = document.getElementById('siemTimeRange');
  const savedRange = localStorage.getItem('siem.timeRangeHours') || '24';
  timeRange.value = savedRange;
  window.siemTimeRangeHours = Number(savedRange);
  timeRange.addEventListener('change', () => {
    window.siemTimeRangeHours = Number(timeRange.value) || 24;
    localStorage.setItem('siem.timeRangeHours', String(window.siemTimeRangeHours));
    if (currentMode === 'siem' && window.currentPage === 'overview') navigateTo('overview');
  });
  const density = document.getElementById('siemDensity');
  const applyDensity = (value) => {
    document.body.classList.toggle('density-comfortable', value === 'comfortable');
    density.value = value;
  };
  applyDensity(localStorage.getItem('siem.rowDensity') || 'compact');
  density.addEventListener('change', () => { applyDensity(density.value); localStorage.setItem('siem.rowDensity', density.value); });
}

boot();
