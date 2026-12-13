// ---------------------------------------------------------------------------
// Generic rendering helpers shared by Syscan CLI and Syscan SIEM pages
// ---------------------------------------------------------------------------
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function humanize(key) {
  return key
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/_/g, ' ')
    .replace(/^./, (c) => c.toUpperCase())
    .trim();
}

function formatCellRaw(v) {
  if (v === null || v === undefined || v === '') return '';
  if (Array.isArray(v)) return v.join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function badge(text, cls) {
  return `<span class="badge ${cls}">${escapeHtml(text)}</span>`;
}

function severityBadge(severity) {
  const s = String(severity || 'info').toLowerCase();
  const map = {
    critical: 'badge-critical',
    high: 'badge-high',
    medium: 'badge-warn',
    low: 'badge-ok',
    info: 'badge-neutral',
  };
  return badge(s.toUpperCase(), map[s] || 'badge-neutral');
}

function statusBadge(status) {
  const s = String(status || '').toLowerCase();
  const map = {
    open: 'badge-warn',
    new: 'badge-warn',
    'in-progress': 'badge-info',
    acknowledged: 'badge-info',
    closed: 'badge-ok',
    dismissed: 'badge-neutral',
  };
  return badge(humanize(s), map[s] || 'badge-neutral');
}

function formatCellDisplay(v) {
  if (typeof v === 'boolean') return badge(v ? 'Yes' : 'No', v ? 'badge-ok' : 'badge-warn');
  if (typeof v === 'string') {
    const low = v.toLowerCase();
    const okWords = ['healthy', 'ok', 'enabled', 'running', 'listen', 'established'];
    const warnWords = ['unhealthy', 'warning', 'disabled', 'stopped', 'blocked', 'failed'];
    if (okWords.includes(low)) return badge(v, 'badge-ok');
    if (warnWords.includes(low)) return badge(v, 'badge-warn');
  }
  return escapeHtml(formatCellRaw(v));
}

function renderTable(arr, headers) {
  const cols = headers || Object.keys(arr[0]);
  let html = '<div class="table-wrap"><table class="data-table"><thead><tr>';
  html += cols.map((h) => `<th>${escapeHtml(humanize(h))}</th>`).join('');
  html += '</tr></thead><tbody>';
  for (const row of arr) {
    html += '<tr>' + cols.map((h) => `<td>${formatCellDisplay(row[h])}</td>`).join('') + '</tr>';
  }
  return html + '</tbody></table></div>';
}

function renderKV(entries) {
  let html = '<table class="kv-table"><tbody>';
  for (const [k, v] of entries) {
    html += `<tr><th>${escapeHtml(humanize(k))}</th><td>${formatCellDisplay(v)}</td></tr>`;
  }
  return html + '</tbody></table>';
}

function renderNode(data) {
  if (data === null || data === undefined) return '<div class="empty">No data.</div>';
  if (Array.isArray(data)) {
    if (data.length === 0) return '<div class="empty">No data found.</div>';
    if (typeof data[0] === 'object' && data[0] !== null) return renderTable(data);
    return `<ul class="simple-list">${data.map((x) => `<li>${escapeHtml(String(x))}</li>`).join('')}</ul>`;
  }
  if (typeof data === 'object') {
    const scalarEntries = [];
    const nestedEntries = [];
    for (const [k, v] of Object.entries(data)) {
      if (Array.isArray(v) || (v && typeof v === 'object')) nestedEntries.push([k, v]);
      else scalarEntries.push([k, v]);
    }
    let html = '';
    if (scalarEntries.length) html += renderKV(scalarEntries);
    for (const [k, v] of nestedEntries) {
      html += `<div class="subheading">${escapeHtml(humanize(k))}</div>${renderNode(v)}`;
    }
    return html || '<div class="empty">No data.</div>';
  }
  return `<div>${escapeHtml(String(data))}</div>`;
}

function gaugeColorClass(value) {
  if (value >= 75) return 'ok';
  if (value >= 50) return 'warn';
  return 'bad';
}

function renderGauge(label, value) {
  const r = 42;
  const circumference = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, value || 0));
  const offset = circumference - (pct / 100) * circumference;
  return `
    <div class="gauge">
      <svg viewBox="0 0 100 100">
        <circle class="gauge-bg" cx="50" cy="50" r="${r}"></circle>
        <circle class="gauge-fg ${gaugeColorClass(pct)}" cx="50" cy="50" r="${r}"
          stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"></circle>
      </svg>
      <div class="gauge-value">${Math.round(pct)}</div>
      <div class="gauge-label">${escapeHtml(label)}</div>
    </div>
  `;
}

function formatUptime(seconds) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return `${d}d ${h}h ${m}m`;
}

function timeAgo(ts) {
  const diff = Date.now() - ts;
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

// Minimal markdown renderer for Threat Intel reports we generate ourselves —
// not a general CommonMark parser, just the subset we actually produce
// (headers, bold/italic, links, bullet lists, paragraphs).
function mdToHtml(md) {
  const lines = String(md).split('\n');
  let html = '';
  let inList = false;
  const closeList = () => {
    if (inList) {
      html += '</ul>';
      inList = false;
    }
  };
  const inline = (s) =>
    escapeHtml(s)
      .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
      .replace(/\*(.+?)\*/g, '<em>$1</em>')
      .replace(/`(.+?)`/g, '<code>$1</code>')
      .replace(/\[(.+?)\]\((.+?)\)/g, '<a class="link" data-ext="$2">$1</a>');
  for (const raw of lines) {
    const line = raw.trimEnd();
    if (!line.trim()) {
      closeList();
      continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      closeList();
      const level = h[1].length + 2;
      html += `<h${level} style="margin:14px 0 6px">${inline(h[2])}</h${level}>`;
      continue;
    }
    const li = line.match(/^[-*]\s+(.*)$/);
    if (li) {
      if (!inList) {
        html += '<ul class="simple-list" style="columns:1">';
        inList = true;
      }
      html += `<li>${inline(li[1])}</li>`;
      continue;
    }
    closeList();
    html += `<p style="margin:8px 0">${inline(line)}</p>`;
  }
  closeList();
  return html;
}

// Wraps rendered HTML (e.g. mdToHtml output) in a standalone, print-friendly
// document with Syscan branding, for PDF export via window.api.exportReport.
function printableDocHtml(title, bodyHtml, brandLabel) {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8" />
<title>${escapeHtml(title)}</title>
<style>
  @page { size: A4; margin: 0; }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', Arial, sans-serif; color: #1a1a22; background: #fff; margin: 0; font-size: 13px; }
  .doc { padding: 34px 42px; }
  .topbar { display: flex; align-items: center; justify-content: space-between; border-bottom: 2px solid #00c2d1; padding-bottom: 8px; margin-bottom: 18px; }
  .topbar span.brand { font-weight: 800; color: #0a2540; letter-spacing: 0.5px; font-size: 13px; }
  .topbar span.doc-label { color: #8a8f98; font-size: 11px; }
  h1 { font-size: 22px; margin: 4px 0 4px; color: #0a2540; }
  h2 { font-size: 16px; color: #00838f; border-bottom: 2px solid #5b7cfa; padding-bottom: 4px; margin: 20px 0 8px; }
  h3 { font-size: 14px; color: #0a2540; margin: 16px 0 6px; }
  h4 { font-size: 12.5px; color: #0a2540; margin: 14px 0 6px; }
  a { color: #00838f; }
  ul.simple-list { margin: 4px 0; padding-left: 20px; }
  p { line-height: 1.5; }
</style>
</head>
<body>
  <div class="doc">
    <div class="topbar"><span class="brand">SYSCAN SIEM</span><span class="doc-label">${escapeHtml(brandLabel || '')}</span></div>
    <h1>${escapeHtml(title)}</h1>
    ${bodyHtml}
  </div>
</body>
</html>`;
}

function icon(name) {
  const icons = {
    dashboard: '<path d="M4 13h6V4H4v9Zm0 7h6v-5H4v5Zm10 0h6V11h-6v9Zm0-16v5h6V4h-6Z"/>',
    hardware: '<path d="M9 2v2H7a2 2 0 0 0-2 2v2H3v2h2v4H3v2h2v2a2 2 0 0 0 2 2h2v2h2v-2h2v2h2v-2h2a2 2 0 0 0 2-2v-2h2v-2h-2v-4h2V8h-2V6a2 2 0 0 0-2-2h-2V2h-2v2h-2V2H9Zm0 4h10v10H9V6Z"/>',
    system: '<path d="M4 4h16v10H4V4Zm0 12h16v2H4v-2Zm3 4h10v2H7v-2ZM8 6v6h2V6H8Zm3 0v6h2V6h-2Zm3 0v6h2V6h-2Z"/>',
    network: '<path d="M12 2a3 3 0 1 1 0 6 3 3 0 0 1 0-6Zm-7 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6Zm14 0a3 3 0 1 1 0 6 3 3 0 0 1 0-6ZM12 8v4m0 0-5 3m5-3 5 3"/>',
    security: '<path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z"/>',
    live: '<path d="M3 12h4l2-7 4 14 2-7h6"/>',
    reports: '<path d="M6 2h9l5 5v15H6V2Zm9 0v5h5M9 13h6M9 17h6M9 9h2"/>',
    tools: '<path d="M14.7 6.3a4 4 0 0 1-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 1 5.4-5.4L21 6l-3-3-3.3 3.3Z"/>',
    overview: '<path d="M3 3v18h18M7 15l4-6 3 4 5-8"/>',
    logs: '<path d="M4 4h16v4H4V4Zm0 6h16v4H4v-4Zm0 6h10v4H4v-4Z"/>',
    alerts: '<path d="M12 2 1 21h22L12 2Zm0 6v6m0 4h.01"/>',
    cases: '<path d="M10 3h4a1 1 0 0 1 1 1v2h4a2 2 0 0 1 2 2v3H3V8a2 2 0 0 1 2-2h4V4a1 1 0 0 1 1-1ZM3 12h18v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7Z"/>',
    analysts: '<path d="M12 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10Zm-8 9a8 8 0 0 1 16 0"/>',
    connections: '<path d="M8 12h8m-8 0a4 4 0 1 1 0-8h2m6 8a4 4 0 1 1 0 8h-2M8 12a4 4 0 1 0 0 8h2m6-8a4 4 0 1 0 0-8h-2"/>',
    mitre: '<path d="M12 2 2 7l10 5 10-5-10-5Zm0 10L2 7v10l10 5 10-5V7l-10 5Z"/>',
    osint: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
    threatintel: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20Z"/>',
    deception: '<path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z"/><circle cx="12" cy="11" r="2.5"/>',
    rules: '<path d="M9 11l3 3L22 4M3 12v6a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4"/>',
  };
  return `<svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${icons[name] || ''}</svg>`;
}
