const { app, BrowserWindow, ipcMain, shell, Menu, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { exec, execFile } = require('child_process');
const https = require('https');
const si = require('systeminformation');
const { diffLines } = require('diff');
const { registerSiemIpc } = require('./lib/siem/siem-ipc');

const APP_VERSION = require('./package.json').version;
const APP_NAME = 'Syscan - SIAT, SIEM and AI Pentesting Tool';
app.setName(APP_NAME);
const REPO_RAW_VERSION_URL = 'https://raw.githubusercontent.com/armsulaj/Syscan-CLI/main/VERSION';

const REPORTS_DIR = app.isPackaged
  ? path.join(path.dirname(app.getPath('exe')), 'reports')
  : path.join(__dirname, '..', 'reports');
const REPORT_APP_TYPES = ['cli', 'siem', 'attk'];

function reportsSubdir(appType) {
  const type = REPORT_APP_TYPES.includes(appType) ? appType : 'cli';
  return path.join(REPORTS_DIR, type);
}

// One-time migration: older versions saved every report flat in REPORTS_DIR,
// which mixed CLI and SIEM output together. Move any such leftover files into
// reports/cli/ so they stay visible instead of silently disappearing.
async function migrateLegacyReports() {
  let entries;
  try {
    entries = await fs.promises.readdir(REPORTS_DIR, { withFileTypes: true });
  } catch (e) {
    return;
  }
  const cliDir = reportsSubdir('cli');
  for (const entry of entries) {
    if (entry.isDirectory()) continue;
    await fs.promises.mkdir(cliDir, { recursive: true });
    await fs.promises
      .rename(path.join(REPORTS_DIR, entry.name), path.join(cliDir, entry.name))
      .catch(() => {});
  }
}

let mainWindow = null;
let liveInterval = null;

// ---------------------------------------------------------------------------
// PowerShell helper
// ---------------------------------------------------------------------------
function runPS(command, timeoutMs = 20000) {
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command],
      { maxBuffer: 20 * 1024 * 1024, windowsHide: true, timeout: timeoutMs },
      (err, stdout, stderr) => {
        if (err) {
          resolve({ ok: false, error: (stderr || err.message || 'PowerShell command failed').trim() });
        } else {
          resolve({ ok: true, text: stdout.trim() });
        }
      }
    );
  });
}

async function runPSJson(command, timeoutMs = 20000) {
  const result = await runPS(command, timeoutMs);
  if (!result.ok) return result;
  if (!result.text) return { ok: true, data: null };
  try {
    return { ok: true, data: JSON.parse(result.text) };
  } catch (e) {
    return { ok: false, error: 'Could not parse PowerShell output.' };
  }
}

function unwrap(psResult, fallback) {
  if (!psResult.ok) throw new Error(psResult.error);
  return psResult.data == null ? fallback : psResult.data;
}

// ---------------------------------------------------------------------------
// Diagnostic handlers
// ---------------------------------------------------------------------------
const diagHandlers = {
  os: async () => {
    const [osInfo, time, domainRes] = await Promise.all([
      si.osInfo(),
      si.time(),
      runPS("(Get-CimInstance Win32_ComputerSystem).Domain"),
    ]);
    return {
      distro: osInfo.distro,
      release: osInfo.release,
      build: osInfo.build,
      arch: osInfo.arch,
      hostname: osInfo.hostname,
      kernel: osInfo.kernel,
      domain: domainRes.ok ? domainRes.text : 'Unknown',
      uptimeSeconds: time.uptime,
    };
  },

  cpu: async () => {
    const cpu = await si.cpu();
    return {
      manufacturer: cpu.manufacturer,
      brand: cpu.brand,
      speedGHz: cpu.speed,
      physicalCores: cpu.physicalCores,
      logicalCores: cpu.cores,
      cacheL2KB: cpu.cache ? Math.round((cpu.cache.l2 || 0) / 1024) : null,
      cacheL3KB: cpu.cache ? Math.round((cpu.cache.l3 || 0) / 1024) : null,
    };
  },

  ram: async () => {
    const [mem, layout] = await Promise.all([si.mem(), si.memLayout()]);
    return {
      totalGB: round2(mem.total / 1e9),
      usedGB: round2((mem.total - mem.available) / 1e9),
      freeGB: round2(mem.available / 1e9),
      modules: layout.map((m) => ({
        bank: m.bank || 'N/A',
        sizeGB: round2((m.size || 0) / 1e9),
        speedMHz: m.clockSpeed || null,
        manufacturer: m.manufacturer || 'Unknown',
        type: m.type || 'Unknown',
      })),
    };
  },

  gpu: async () => {
    const g = await si.graphics();
    return g.controllers.map((c) => ({
      model: c.model,
      vendor: c.vendor,
      vramGB: c.vram ? round2(c.vram / 1024) : null,
      driverVersion: c.driverVersion || 'Unknown',
    }));
  },

  storage: async () => {
    const [layout, sizes] = await Promise.all([si.diskLayout(), si.fsSize()]);
    return {
      disks: layout.map((d) => ({
        name: d.name || d.device,
        type: d.type,
        interfaceType: d.interfaceType,
        sizeGB: round2((d.size || 0) / 1e9),
        health: d.smartStatus || 'Unknown',
      })),
      volumes: sizes.map((v) => ({
        mount: v.mount,
        sizeGB: round2((v.size || 0) / 1e9),
        usedGB: round2((v.used || 0) / 1e9),
        freeGB: round2(((v.size || 0) - (v.used || 0)) / 1e9),
        usePercent: Math.round(v.use || 0),
      })),
    };
  },

  diskhealth: async () => {
    const res = await runPSJson(
      "Get-PhysicalDisk | ForEach-Object { $disk=$_; $rel=$disk | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; [PSCustomObject]@{ Name=$disk.FriendlyName; MediaType=$disk.MediaType; HealthStatus=$disk.HealthStatus; OperationalStatus=$disk.OperationalStatus; SizeGB=[Math]::Round($disk.Size/1GB,1); TemperatureC=$rel.Temperature; Wear=$rel.Wear; PowerOnHours=$rel.PowerOnHours; ReadErrorsTotal=$rel.ReadErrorsTotal; WriteErrorsTotal=$rel.WriteErrorsTotal } } | ConvertTo-Json -Compress",
      25000
    );
    const data = unwrap(res, []);
    return Array.isArray(data) ? data : [data];
  },

  drivers: async () => {
    const res = await runPSJson(
      "Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName } | Select-Object DeviceName,DriverVersion,Manufacturer,DriverDate | Sort-Object DeviceName | ConvertTo-Json -Compress",
      30000
    );
    return unwrap(res, []);
  },

  battery: async () => {
    const b = await si.battery();
    return {
      hasBattery: b.hasBattery,
      percent: b.percent,
      isCharging: b.isCharging,
      acConnected: b.acConnected,
      cycleCount: b.cycleCount,
      timeRemainingMin: b.timeRemaining,
      manufacturer: b.manufacturer,
      model: b.model,
    };
  },

  batteryReportFile: async () => {
    const out = path.join(reportsSubdir('cli'), 'battery-report.html');
    await fs.promises.mkdir(reportsSubdir('cli'), { recursive: true });
    const res = await runPS(`powercfg /batteryreport /output "${out}"`, 20000);
    if (!res.ok) throw new Error(res.error);
    return out;
  },

  temperature: async () => {
    const t = await si.cpuTemperature();
    return { main: t.main, max: t.max, cores: t.cores };
  },

  processes: async () => {
    const p = await si.processes();
    return p.list
      .map((proc) => ({ pid: proc.pid, name: proc.name, cpu: round2(proc.cpu), memMB: round2(proc.memRss / 1024) }))
      .sort((a, b) => a.name.localeCompare(b.name));
  },

  topprocesses: async () => {
    const p = await si.processes();
    const byCpu = [...p.list].sort((a, b) => b.cpu - a.cpu).slice(0, 10)
      .map((x) => ({ pid: x.pid, name: x.name, cpu: round2(x.cpu), memMB: round2(x.memRss / 1024) }));
    const byMem = [...p.list].sort((a, b) => b.memRss - a.memRss).slice(0, 10)
      .map((x) => ({ pid: x.pid, name: x.name, memMB: round2(x.memRss / 1024) }));
    return { byCpu, byMem };
  },

  startup: async () => {
    const res = await runPSJson(
      "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | ConvertTo-Json -Compress",
      20000
    );
    return unwrap(res, []);
  },

  schedtasks: async () => {
    const res = await runPSJson(
      "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft*' } | Select-Object TaskName,TaskPath,State,@{Name='Actions';Expression={($_.Actions | ForEach-Object { \"$($_.Execute) $($_.Arguments)\" }) -join '; '}} | Sort-Object TaskPath | ConvertTo-Json -Compress",
      20000
    );
    return unwrap(res, []);
  },

  services: async () => {
    const res = await runPSJson(
      "Get-Service | Sort-Object Status,Name | Select-Object Status,Name,DisplayName | ConvertTo-Json -Compress",
      20000
    );
    return unwrap(res, []);
  },

  programs: async () => {
    const res = await runPSJson(
      "$paths='HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher | Sort-Object DisplayName -Unique | ConvertTo-Json -Compress",
      25000
    );
    return unwrap(res, []);
  },

  updates: async () => {
    const res = await runPSJson(
      "$result=[ordered]@{history=@(); pending=@()}; try { $s=New-Object -ComObject Microsoft.Update.Session; $h=$s.CreateUpdateSearcher(); $c=$h.GetTotalHistoryCount(); $hist=$h.QueryHistory(0,[Math]::Min($c,15)); foreach($i in $hist){ $result.history += [PSCustomObject]@{Title=$i.Title; Date=$i.Date.ToString('yyyy-MM-dd HH:mm'); Result=$i.ResultCode} } } catch {}; try { $s2=New-Object -ComObject Microsoft.Update.Session; $h2=$s2.CreateUpdateSearcher(); $r=$h2.Search('IsInstalled=0 and IsHidden=0'); foreach($u in $r.Updates){ $result.pending += $u.Title } } catch {}; $result | ConvertTo-Json -Depth 5 -Compress",
      60000
    );
    return unwrap(res, { history: [], pending: [] });
  },

  pendingreboot: async () => {
    const res = await runPSJson(
      "$pending=$false; $reasons=@(); if(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'){$pending=$true; $reasons+='Component Based Servicing'}; if(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'){$pending=$true; $reasons+='Windows Update'}; if(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue){$pending=$true; $reasons+='Pending File Rename Operations'}; [PSCustomObject]@{PendingReboot=$pending; Reasons=$reasons} | ConvertTo-Json -Compress",
      15000
    );
    return unwrap(res, { PendingReboot: false, Reasons: [] });
  },

  events: async () => {
    const res = await runPSJson(
      "Get-WinEvent -LogName System -MaxEvents 20 -ErrorAction SilentlyContinue | Select-Object @{Name='Time';Expression={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}},LevelDisplayName,Id,@{Name='Source';Expression={$_.ProviderName}},@{Name='Message';Expression={$_.Message}} | ConvertTo-Json -Compress",
      20000
    );
    return unwrap(res, []);
  },

  criticalevents: async () => {
    const res = await runPSJson(
      "Get-WinEvent -FilterHashtable @{LogName=@('System','Application'); Level=@(1,2)} -MaxEvents 30 -ErrorAction SilentlyContinue | Select-Object @{Name='Time';Expression={$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')}},LogName,LevelDisplayName,Id,@{Name='Source';Expression={$_.ProviderName}},@{Name='Message';Expression={$_.Message}} | ConvertTo-Json -Compress",
      20000
    );
    const data = unwrap(res, []);
    return Array.isArray(data) ? data : data ? [data] : [];
  },

  network: async () => {
    const ifaces = await si.networkInterfaces();
    return ifaces
      .filter((i) => !i.internal)
      .map((i) => ({
        iface: i.iface,
        type: i.type,
        mac: i.mac,
        ip4: i.ip4,
        ip6: i.ip6,
        dhcp: i.dhcp,
        operstate: i.operstate,
        speedMbps: i.speed,
      }));
  },

  ports: async () => {
    const conns = await si.networkConnections();
    return conns
      .filter((c) => c.state === 'LISTEN')
      .map((c) => ({ protocol: c.protocol, local: `${c.localAddress}:${c.localPort}`, pid: c.pid, process: c.process || '' }));
  },

  connections: async () => {
    const conns = await si.networkConnections();
    return conns.map((c) => ({
      protocol: c.protocol,
      local: `${c.localAddress}:${c.localPort}`,
      peer: `${c.peerAddress}:${c.peerPort}`,
      state: c.state,
      pid: c.pid,
      process: c.process || '',
    }));
  },

  wifi: async () => {
    const res = await runPSJson(
      "(netsh wlan show profiles) | Select-String 'All User Profile' | ForEach-Object { ($_ -split ':')[1].Trim() } | ConvertTo-Json -Compress",
      15000
    );
    const data = unwrap(res, []);
    return Array.isArray(data) ? data : data ? [data] : [];
  },

  users: async () => {
    const res = await runPSJson(
      "$users=Get-LocalUser | Select-Object Name,Enabled,LastLogon; $admins=@(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name); [PSCustomObject]@{Users=$users; Administrators=$admins} | ConvertTo-Json -Depth 5 -Compress",
      15000
    );
    return unwrap(res, { Users: [], Administrators: [] });
  },

  firewall: async () => {
    const res = await runPSJson(
      "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress",
      15000
    );
    const data = unwrap(res, []);
    return Array.isArray(data) ? data : [data];
  },

  defender: async () => {
    const res = await runPSJson(
      "if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,QuickScanAge,FullScanAge,AntivirusSignatureAge,AntispywareSignatureAge,IsTamperProtected | ConvertTo-Json -Compress } else { '{}' }",
      15000
    );
    return unwrap(res, {});
  },

  antivirus: async () => {
    const res = await runPSJson(
      "try { $av=Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,@{Name='ProductStateHex';Expression={('0x{0:X6}' -f $_.productState)}}; @($av) | ConvertTo-Json -Compress } catch { '[]' }",
      15000
    );
    return unwrap(res, []);
  },

  uptime: async () => {
    const [time, osInfo, domainRes] = await Promise.all([
      si.time(),
      si.osInfo(),
      runPS("(Get-CimInstance Win32_ComputerSystem).Domain"),
    ]);
    return {
      hostname: osInfo.hostname,
      domain: domainRes.ok ? domainRes.text : 'Unknown',
      uptimeSeconds: time.uptime,
    };
  },

  score: async () => getScore(),
};

async function getScore() {
  const [mem, fsSizes, defender, firewall] = await Promise.all([
    si.mem(),
    si.fsSize(),
    diagHandlers.defender(),
    diagHandlers.firewall(),
  ]);
  const cDrive = fsSizes.find((d) => (d.mount || '').toUpperCase().startsWith('C')) || fsSizes[0];
  const ramFreePct = Math.round((mem.available / mem.total) * 100);
  const diskFreePct = cDrive ? Math.round(100 - cDrive.use) : 50;
  const defenderBonus = defender.RealTimeProtectionEnabled ? 30 : 0;
  const fwEnabledCount = Array.isArray(firewall) ? firewall.filter((p) => p.Enabled).length : 0;

  const performance = Math.min(100, 50 + ramFreePct);
  const security = Math.min(100, 40 + defenderBonus + fwEnabledCount * 5);
  const health = Math.min(100, 50 + diskFreePct);
  const overall = Math.round((performance + security + health) / 3);
  let grade = 'D';
  if (overall >= 85) grade = 'A+';
  else if (overall >= 75) grade = 'B+';
  else if (overall >= 60) grade = 'C';

  return { performance, security, health, overall, grade };
}

const FULL_SCAN_KEYS = [
  'os', 'uptime', 'cpu', 'ram', 'gpu', 'storage', 'diskhealth', 'drivers',
  'processes', 'topprocesses', 'network', 'ports', 'connections', 'wifi',
  'startup', 'schedtasks', 'services', 'programs',
  'users', 'firewall', 'defender', 'antivirus', 'pendingreboot', 'score',
];

function round2(n) {
  return Math.round((n || 0) * 100) / 100;
}

// ---------------------------------------------------------------------------
// Export helpers
// ---------------------------------------------------------------------------
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function formatCell(v) {
  if (v === null || v === undefined) return '';
  if (Array.isArray(v)) return v.join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function dataToHtml(data) {
  if (Array.isArray(data) && data.length && typeof data[0] === 'object' && data[0] !== null) {
    const headers = Object.keys(data[0]);
    let html = '<table><thead><tr>' + headers.map((h) => `<th>${escapeHtml(h)}</th>`).join('') + '</tr></thead><tbody>';
    for (const row of data) {
      html += '<tr>' + headers.map((h) => `<td>${escapeHtml(formatCell(row[h]))}</td>`).join('') + '</tr>';
    }
    return html + '</tbody></table>';
  }
  if (data && typeof data === 'object') {
    let html = '<table><tbody>';
    for (const [k, v] of Object.entries(data)) {
      html += `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(formatCell(v))}</td></tr>`;
    }
    return html + '</tbody></table>';
  }
  return `<pre>${escapeHtml(String(data))}</pre>`;
}

function csvEscape(v) {
  const s = formatCell(v);
  if (/[",\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function toCsv(data) {
  if (Array.isArray(data) && data.length && typeof data[0] === 'object') {
    const headers = Object.keys(data[0]);
    const lines = [headers.join(',')];
    for (const row of data) lines.push(headers.map((h) => csvEscape(row[h])).join(','));
    return lines.join('\n');
  }
  if (data && typeof data === 'object') {
    const lines = ['Key,Value'];
    for (const [k, v] of Object.entries(data)) lines.push(`${csvEscape(k)},${csvEscape(v)}`);
    return lines.join('\n');
  }
  return String(data);
}

const REPORT_CSS = `body{font-family:Consolas,monospace;background:#0b0b0f;color:#eee;padding:24px}
h1{color:#6ee7ff}
table{border-collapse:collapse;width:100%;margin-top:16px}
th,td{border:1px solid #2a2a35;padding:6px 10px;text-align:left;font-size:13px}
th{background:#15151d;color:#6ee7ff}
tr:nth-child(even){background:#12121a}`;

async function renderHtmlToPdf(html) {
  // Large templates (embedded logo images, long case notes) can exceed the
  // practical length limit for a data: URL passed to loadURL, so write to a
  // temp file instead - no size limit, and no double-encoding overhead.
  const tmpPath = path.join(os.tmpdir(), `syscan-report-${Date.now()}-${Math.random().toString(36).slice(2)}.html`);
  await fs.promises.writeFile(tmpPath, html, 'utf8');
  const pdfWin = new BrowserWindow({ show: false, webPreferences: { offscreen: true } });
  try {
    await pdfWin.loadFile(tmpPath);
    return await pdfWin.webContents.printToPDF({ printBackground: true, pageSize: 'A4', margins: { marginType: 'none' } });
  } finally {
    pdfWin.destroy();
    fs.promises.unlink(tmpPath).catch(() => {});
  }
}

async function exportReport(title, data, format, appType = 'cli') {
  const dir = reportsSubdir(appType);
  await fs.promises.mkdir(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const safeTitle = title.replace(/[\\/:]/g, '-').replace(/\s+/g, '-');
  const base = path.join(dir, `report-${safeTitle}-${stamp}`);
  let outPath;

  if (format === 'pdf') {
    outPath = base + '.pdf';
    // A pre-built, standalone HTML document (e.g. a report template) is
    // rendered as-is; anything else falls back to the same generic
    // table/JSON rendering the 'html' format uses.
    const html =
      typeof data === 'string' && /^\s*<!DOCTYPE html/i.test(data)
        ? data
        : `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Syscan Report - ${escapeHtml(title)}</title><style>${REPORT_CSS}</style></head><body><h1>Syscan Report - ${escapeHtml(title)}</h1><p>Generated: ${new Date().toLocaleString()}</p>${dataToHtml(data)}</body></html>`;
    const pdfBuffer = await renderHtmlToPdf(html);
    await fs.promises.writeFile(outPath, pdfBuffer);
  } else if (format === 'json') {
    outPath = base + '.json';
    await fs.promises.writeFile(outPath, JSON.stringify({ title, generated: new Date().toISOString(), data }, null, 2), 'utf8');
  } else if (format === 'html') {
    outPath = base + '.html';
    const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Syscan Report - ${escapeHtml(title)}</title><style>${REPORT_CSS}</style></head><body><h1>Syscan Report - ${escapeHtml(title)}</h1><p>Generated: ${new Date().toLocaleString()}</p>${dataToHtml(data)}</body></html>`;
    await fs.promises.writeFile(outPath, html, 'utf8');
  } else if (format === 'csv') {
    outPath = base + '.csv';
    await fs.promises.writeFile(outPath, toCsv(data), 'utf8');
  } else if (format === 'md') {
    outPath = base + '.md';
    // A pre-built markdown string (e.g. a Threat Intel report) is written as-is;
    // anything else gets wrapped as a JSON code block so it's still readable.
    const md =
      typeof data === 'string'
        ? data
        : `# Syscan Report - ${title}\n\nGenerated: ${new Date().toLocaleString()}\n\n\`\`\`json\n${JSON.stringify(data, null, 2)}\n\`\`\`\n`;
    await fs.promises.writeFile(outPath, md, 'utf8');
  } else {
    outPath = base + '.txt';
    await fs.promises.writeFile(outPath, JSON.stringify(data, null, 2), 'utf8');
  }
  return outPath;
}

// ---------------------------------------------------------------------------
// Admin / update helpers
// ---------------------------------------------------------------------------
function checkIsAdmin() {
  return new Promise((resolve) => {
    exec('net session', (err) => resolve(!err));
  });
}

function fetchLatestVersion() {
  return new Promise((resolve, reject) => {
    const req = https.get(REPO_RAW_VERSION_URL, { timeout: 8000 }, (res) => {
      if (res.statusCode !== 200) {
        reject(new Error(`HTTP ${res.statusCode}`));
        res.resume();
        return;
      }
      let body = '';
      res.on('data', (chunk) => (body += chunk));
      res.on('end', () => resolve(body.trim()));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
  });
}

// ---------------------------------------------------------------------------
// Live monitor
// ---------------------------------------------------------------------------
async function getLiveSnapshot() {
  const [load, mem, fsSizes, netStats] = await Promise.all([
    si.currentLoad(),
    si.mem(),
    si.fsSize(),
    si.networkStats('*'),
  ]);
  const cDrive = fsSizes.find((d) => (d.mount || '').toUpperCase().startsWith('C')) || fsSizes[0];
  const diskUsed = cDrive ? Math.round(cDrive.use) : 0;
  const diskFreePct = cDrive ? Math.max(0, Math.min(100, Math.round(100 - cDrive.use))) : null;
  const ramUsed = Math.round(((mem.total - mem.available) / mem.total) * 100);
  const netMbps = netStats.reduce((sum, n) => sum + (n.rx_sec || 0) + (n.tx_sec || 0), 0) * 8 / (1024 * 1024);
  return {
    cpu: Math.round(load.currentLoad),
    ram: ramUsed,
    disk: diskUsed,
    diskFreePct,
    diskFreeGB: cDrive ? round2(Math.max(0, (cDrive.size - cDrive.used) / 1e9)) : null,
    diskTotalGB: cDrive ? round2(cDrive.size / 1e9) : null,
    volumes: fsSizes.map((volume) => ({ mount: volume.mount || 'Unknown drive', freePct: Math.max(0, Math.min(100, Math.round(100 - volume.use))), freeGB: round2(Math.max(0, (volume.size - volume.used) / 1e9)), totalGB: round2(volume.size / 1e9), usedPct: Math.round(volume.use || 0) })),
    network: round2(netMbps),
  };
}

function startLiveMonitor(webContents) {
  stopLiveMonitor();
  liveInterval = setInterval(async () => {
    try {
      const snapshot = await getLiveSnapshot();
      if (!webContents.isDestroyed()) webContents.send('live:update', snapshot);
    } catch (e) {
      /* ignore transient polling errors */
    }
  }, 1500);
}

function stopLiveMonitor() {
  if (liveInterval) {
    clearInterval(liveInterval);
    liveInterval = null;
  }
}

// ---------------------------------------------------------------------------
// IPC wiring
// ---------------------------------------------------------------------------
ipcMain.handle('app:init', async () => {
  const isAdmin = await checkIsAdmin();
  return { version: APP_VERSION, isAdmin, reportsDir: REPORTS_DIR };
});

ipcMain.handle('app:relaunchAdmin', async () => {
  const exe = process.execPath;
  const extraArgs = app.isPackaged ? [] : [__dirname];
  const argList = extraArgs.map((a) => `'${a.replace(/'/g, "''")}'`).join(',');
  const psCmd = argList
    ? `Start-Process -FilePath '${exe}' -ArgumentList ${argList} -Verb RunAs`
    : `Start-Process -FilePath '${exe}' -Verb RunAs`;
  await runPS(psCmd, 10000);
  app.quit();
});

ipcMain.handle('app:checkUpdate', async () => {
  try {
    const latest = await fetchLatestVersion();
    return { ok: true, current: APP_VERSION, latest, updateAvailable: latest !== APP_VERSION };
  } catch (e) {
    return { ok: false, error: 'Could not check for updates (no internet connection?).' };
  }
});

ipcMain.handle('app:openReportsFolder', async () => {
  await fs.promises.mkdir(REPORTS_DIR, { recursive: true });
  shell.openPath(REPORTS_DIR);
});

ipcMain.handle('app:openPath', async (_e, name) => {
  // name is either a bare filename (legacy CLI callers, assumed to live in
  // reports/cli/) or a "<appType>/filename" path as returned by report:export.
  const segments = String(name).replace(/\\/g, '/').split('/').filter(Boolean);
  const fname = segments[segments.length - 1];
  const appType = segments.length > 1 ? segments[0] : 'cli';
  const target = path.join(reportsSubdir(appType), path.basename(fname));
  const err = await shell.openPath(target);
  return { ok: !err, error: err || null };
});

ipcMain.handle('reports:list', async () => {
  await migrateLegacyReports();
  const dir = reportsSubdir('cli');
  await fs.promises.mkdir(dir, { recursive: true });
  const files = await fs.promises.readdir(dir);
  const items = await Promise.all(
    files
      .filter((f) => /\.(txt|json|html|md|csv)$/i.test(f))
      .map(async (f) => {
        const st = await fs.promises.stat(path.join(dir, f));
        return { name: f, ext: path.extname(f).slice(1), sizeKB: round2(st.size / 1024), mtime: st.mtimeMs };
      })
  );
  items.sort((a, b) => b.mtime - a.mtime);
  return items;
});

ipcMain.handle('reports:delete', async (_e, name) => {
  const target = path.join(reportsSubdir('cli'), path.basename(name));
  await fs.promises.unlink(target);
  return true;
});

ipcMain.handle('reports:compare', async (_e, nameA, nameB) => {
  const dir = reportsSubdir('cli');
  const [a, b] = await Promise.all([
    fs.promises.readFile(path.join(dir, path.basename(nameA)), 'utf8'),
    fs.promises.readFile(path.join(dir, path.basename(nameB)), 'utf8'),
  ]);
  return diffLines(a, b).map((part) => ({ value: part.value, added: !!part.added, removed: !!part.removed }));
});

ipcMain.handle('report:export', async (_e, title, data, format, appType) => {
  const outPath = await exportReport(title, data, format, appType || 'cli');
  const name = path.relative(REPORTS_DIR, outPath).split(path.sep).join('/');
  return { path: outPath, name };
});

function psStr(s) {
  return `'${String(s).replace(/'/g, "''")}'`;
}

// Startup manager - Win32_StartupCommand only enumerates; toggling on/off
// uses the same HKCU "StartupApproved" binary flag that Task Manager's
// Startup tab and Settings > Apps > Startup read/write, so a toggle here
// actually takes effect the same way it would from either of those.
ipcMain.handle('startup:listManaged', async () => {
  const res = await runPSJson(
    `Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | ForEach-Object {
      $loc = $_.Location
      $subkey = if ($loc -match 'Startup') { 'StartupFolder' } elseif ($loc -match 'Wow6432Node') { 'Run32' } else { 'Run' }
      $regPath = "HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\$subkey"
      $enabled = $true
      try {
        $bytes = (Get-ItemProperty -Path $regPath -Name $_.Name -ErrorAction Stop).($_.Name)
        if ($bytes -and $bytes.Length -gt 0) { $enabled = ($bytes[0] -eq 2) }
      } catch {}
      [PSCustomObject]@{ Name=$_.Name; Command=$_.Command; Location=$_.Location; User=$_.User; Subkey=$subkey; Enabled=$enabled }
    } | ConvertTo-Json -Compress`,
    20000
  );
  const data = unwrap(res, []);
  return Array.isArray(data) ? data : data ? [data] : [];
});

ipcMain.handle('startup:toggle', async (_e, { name, subkey, enable }) => {
  if (!['Run', 'Run32', 'StartupFolder'].includes(subkey)) throw new Error(`Unrecognized startup entry type: ${subkey}`);
  const res = await runPS(
    `$regPath = "HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\${subkey}"
     if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
     $existing = $null
     try { $existing = (Get-ItemProperty -Path $regPath -Name ${psStr(name)} -ErrorAction Stop).${psStr(name)} } catch {}
     if ($existing -and $existing.Length -ge 12) { $bytes = [byte[]]$existing } else { $bytes = [byte[]](New-Object byte[] 12) }
     $bytes[0] = ${enable ? 2 : 3}
     Set-ItemProperty -Path $regPath -Name ${psStr(name)} -Value $bytes -Type Binary`,
    15000
  );
  if (!res.ok) throw new Error(res.error);
  return { ok: true };
});

// Restore points
ipcMain.handle('restorepoints:list', async () => {
  const res = await runPSJson(
    "Get-ComputerRestorePoint | Select-Object SequenceNumber,Description,RestorePointType,@{Name='CreationTime';Expression={$_.ConvertToDateTime($_.CreationTime).ToString('yyyy-MM-dd HH:mm:ss')}} | Sort-Object SequenceNumber -Descending | ConvertTo-Json -Compress",
    20000
  );
  const data = unwrap(res, []);
  return Array.isArray(data) ? data : data ? [data] : [];
});

ipcMain.handle('restorepoints:create', async (_e, description) => {
  const desc = psStr(description || `Syscan CLI checkpoint - ${new Date().toLocaleString()}`);
  const res = await runPS(`Checkpoint-Computer -Description ${desc} -RestorePointType MODIFY_SETTINGS`, 60000);
  if (!res.ok) throw new Error(res.error);
  return { ok: true };
});

// Score history/trend - scans previously saved reports for ones that carry
// a system-score payload instead of keeping a separate history store.
ipcMain.handle('reports:scoreHistory', async () => {
  const dir = reportsSubdir('cli');
  let files;
  try {
    files = await fs.promises.readdir(dir);
  } catch (e) {
    return [];
  }
  const points = [];
  for (const f of files) {
    if (!/\.json$/i.test(f)) continue;
    try {
      const raw = JSON.parse(await fs.promises.readFile(path.join(dir, f), 'utf8'));
      const payload = raw && raw.data;
      const score = payload && payload.overall != null ? payload : payload && payload.score && payload.score.overall != null ? payload.score : null;
      if (!score) continue;
      points.push({
        at: raw.generated || null,
        file: f,
        overall: score.overall,
        performance: score.performance,
        security: score.security,
        health: score.health,
        grade: score.grade,
      });
    } catch (e) {
      /* skip unreadable/unrelated report files */
    }
  }
  points.sort((a, b) => new Date(a.at || 0) - new Date(b.at || 0));
  return points;
});

ipcMain.handle('diag:run', async (_e, key) => {
  const handler = diagHandlers[key];
  if (!handler) return { ok: false, error: `Unknown diagnostic: ${key}` };
  try {
    const data = await handler();
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: err.message || String(err) };
  }
});

ipcMain.handle('diag:full', async () => {
  const result = {};
  for (const key of FULL_SCAN_KEYS) {
    try {
      result[key] = await diagHandlers[key]();
    } catch (err) {
      result[key] = { error: err.message || String(err) };
    }
  }
  return { ok: true, data: result };
});

function readCliLocalState() {
  const file = path.join(app.getPath('userData'), 'cli-local-state.json');
  try { const state = JSON.parse(fs.readFileSync(file, 'utf8')); return { file, state: { ...state, alerts: Array.isArray(state.alerts) ? state.alerts : [], cases: Array.isArray(state.cases) ? state.cases : [], logs: Array.isArray(state.logs) ? state.logs : [], ruleCounters: state.ruleCounters && typeof state.ruleCounters === 'object' ? state.ruleCounters : {}, ruleCheckedAt: state.ruleCheckedAt && typeof state.ruleCheckedAt === 'object' ? state.ruleCheckedAt : {} } }; }
  catch (_) { return { file, state: { alerts: [], cases: [], logs: [], ruleCounters: {}, ruleCheckedAt: {} } }; }
}
function writeCliLocalState(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(state, null, 2), 'utf8');
}
let cliHealthWatchBusy = false;
async function scanCliLocalHealth() {
  if (cliHealthWatchBusy) return { added: 0 };
  cliHealthWatchBusy = true;
  try {
    const { file, state } = readCliLocalState();
    const snapshot = await getLiveSnapshot();
    const findings = [];
    const deferredRuleKeys = new Set();
    state.ruleCounters ||= {};
    state.ruleCheckedAt ||= {};
    const volumes = Array.isArray(snapshot.volumes) ? snapshot.volumes : [];
    for (const volume of volumes) if (volume.freePct <= 75) {
      const mount = String(volume.mount || 'drive').trim();
      const isSystem = /^c:?$/i.test(mount) || mount.toLowerCase().includes('c:');
      const safeKey = isSystem ? 'disk-space' : `disk-space-${mount.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').toLowerCase()}`;
      const severity = volume.freePct <= 10 ? 'critical' : volume.freePct <= 25 ? 'high' : volume.freePct <= 40 ? 'medium' : 'low';
      findings.push({ key: safeKey, severity, title: `${mount} has ${volume.freePct}% free (${volume.freeGB} GB)`, recommendation: `Open Hardware → Storage and review the ${mount} drive for large folders. Review items before removing or moving them; Syscan does not delete files automatically.`, evidence: { drive: mount, ...volume } });
    }
    state.ruleCounters.ram = snapshot.ram >= 90 ? (state.ruleCounters.ram || 0) + 1 : 0;
    state.ruleCounters.cpu = snapshot.cpu >= 95 ? (state.ruleCounters.cpu || 0) + 1 : 0;
    const processEvidence = snapshot.ram >= 90 || snapshot.cpu >= 95 ? await diagHandlers.topprocesses().catch(() => null) : null;
    if (snapshot.ram >= 97 || (snapshot.ram >= 90 && state.ruleCounters.ram >= 3)) findings.push({ key: 'memory-pressure', severity: snapshot.ram >= 97 ? 'critical' : 'high', title: `Memory use has stayed high at ${snapshot.ram}%`, recommendation: 'Review Live Monitor → Top Memory and verify which applications are using memory. Save work before closing anything.', evidence: { usedPercent: snapshot.ram, sampleCount: state.ruleCounters.ram, topProcesses: processEvidence?.byMem || [] } });
    if (snapshot.cpu >= 99 || (snapshot.cpu >= 95 && state.ruleCounters.cpu >= 3)) findings.push({ key: 'cpu-pressure', severity: snapshot.cpu >= 99 ? 'high' : 'medium', title: `CPU use has stayed high at ${snapshot.cpu}%`, recommendation: 'Review Live Monitor → Top CPU. Check the process name and publisher, then decide whether it is expected.', evidence: { usedPercent: snapshot.cpu, sampleCount: state.ruleCounters.cpu, topProcesses: processEvidence?.byCpu || [] } });

    const checkDue = (name, interval) => Date.now() - (state.ruleCheckedAt[name] || 0) >= interval;
    const markChecked = (name) => { state.ruleCheckedAt[name] = Date.now(); };
    if (checkDue('scheduled-tasks', 5 * 60 * 1000) && diagHandlers.schedtasks) {
      markChecked('scheduled-tasks');
      const tasks = await diagHandlers.schedtasks().catch(() => null);
      if (!tasks) deferredRuleKeys.add('scheduled-task-review');
      const entries = Array.isArray(tasks) ? tasks : (tasks?.tasks || tasks?.data || []);
      const risky = entries.filter((task) => /powershell[^\n]*(?:-enc|encodedcommand)|\b(?:wscript|cscript|mshta)\.exe|(?:\\users\\[^\\]+\\(?:appdata|downloads|temp)\\|https?:\/\/)|frombase64string|\biex\b|windowstyle\s+hidden/i.test(JSON.stringify(task)));
      if (risky.length) findings.push({ key: 'scheduled-task-review', severity: 'medium', title: `${risky.length} scheduled task(s) use commands worth checking`, recommendation: 'Review each task action, publisher, schedule, and referenced file in System → Scheduled Background Tasks. These patterns can be used by legitimate software too; verify before disabling anything.', evidence: risky.slice(0, 12).map((task) => ({ name: task.TaskName || task.Name || 'Task', path: task.TaskPath || '', usesScriptHost: /powershell|wscript|cscript|mshta/i.test(JSON.stringify(task)), usesEncodedCommand: /-enc|encodedcommand|frombase64string/i.test(JSON.stringify(task)), usesUserWritablePath: /\\users\\[^\\]+\\(?:appdata|downloads|temp)\\/i.test(JSON.stringify(task)), containsRemoteUrl: /https?:\/\//i.test(JSON.stringify(task)) })) });
    } else deferredRuleKeys.add('scheduled-task-review');
    if (checkDue('startup-items', 15 * 60 * 1000) && diagHandlers.startup) {
      markChecked('startup-items');
      const startup = await diagHandlers.startup().catch(() => null);
      if (!startup) deferredRuleKeys.add('startup-command-review');
      const entries = Array.isArray(startup) ? startup : (startup?.items || startup?.data || []);
      const unusual = entries.filter((item) => /(?:powershell[^\n]*(?:-enc|encodedcommand)|\b(?:wscript|cscript|mshta)\.exe|\\users\\[^\\]+\\(?:appdata|downloads|temp)\\|https?:\/\/)/i.test(JSON.stringify(item)));
      if (unusual.length) findings.push({ key: 'startup-command-review', severity: 'medium', title: `${unusual.length} startup item(s) use script or user-writable paths`, recommendation: 'Review the program name, publisher, and startup command in System → Startup Programs. These patterns can be legitimate; verify before disabling an item.', evidence: unusual.slice(0, 12).map((item) => ({ name: item.Name, location: item.Location, user: item.User, usesScriptHost: /powershell|wscript|cscript|mshta/i.test(String(item.Command || '')), usesUserWritablePath: /\\users\\[^\\]+\\(?:appdata|downloads|temp)\\/i.test(String(item.Command || '')), containsRemoteUrl: /https?:\/\//i.test(String(item.Command || '')) })) });
    } else deferredRuleKeys.add('startup-command-review');
    if (checkDue('disk-health', 15 * 60 * 1000) && diagHandlers.diskhealth) {
      markChecked('disk-health');
      const disks = await diagHandlers.diskhealth().catch(() => null);
      if (!disks) deferredRuleKeys.add('disk-health');
      const entries = Array.isArray(disks) ? disks : [disks];
      const unhealthy = entries.filter((disk) => disk && /warning|unhealthy|failed/i.test(`${disk.HealthStatus || ''} ${disk.OperationalStatus || ''}`));
      if (unhealthy.length) findings.push({ key: 'disk-health', severity: unhealthy.some((disk) => /unhealthy|failed/i.test(`${disk.HealthStatus || ''} ${disk.OperationalStatus || ''}`)) ? 'critical' : 'high', title: `${unhealthy.length} physical disk(s) report a health warning`, recommendation: 'Back up important files and review Hardware → Drive Health. Storage reliability data may be unavailable on some devices; confirm with the drive manufacturer’s diagnostic utility.', evidence: unhealthy.slice(0, 10).map((disk) => ({ name: disk.FriendlyName || disk.Name, health: disk.HealthStatus, operation: disk.OperationalStatus, sizeGB: disk.SizeGB, temperatureC: disk.TemperatureC, wear: disk.Wear })) });
    } else deferredRuleKeys.add('disk-health');
    if (checkDue('defender', 10 * 60 * 1000) && diagHandlers.defender) {
      markChecked('defender');
      const defender = await diagHandlers.defender().catch(() => null);
      if (!defender) deferredRuleKeys.add('defender-realtime');
      if (defender?.RealTimeProtectionEnabled === false && defender?.AntivirusEnabled !== false) findings.push({ key: 'defender-realtime', severity: 'high', title: 'Microsoft Defender real-time protection is off', recommendation: 'Open Security → Windows Defender and confirm protection status. If another antivirus is installed, verify that it is active before changing Defender settings.', evidence: { antivirusEnabled: defender.AntivirusEnabled, realTimeProtectionEnabled: defender.RealTimeProtectionEnabled, serviceEnabled: defender.AMServiceEnabled } });
      if (Number(defender?.QuickScanAge) >= 14 && Number(defender.QuickScanAge) < 65535) findings.push({ key: 'defender-scan-age', severity: Number(defender.QuickScanAge) >= 30 ? 'medium' : 'low', title: `The last Defender quick scan was ${defender.QuickScanAge} days ago`, recommendation: 'Review Windows Security and consider running a scan at a convenient time. Syscan does not start scans automatically.', evidence: { quickScanAgeDays: defender.QuickScanAge, fullScanAgeDays: defender.FullScanAge } });
      const signatureAge = Math.max(Number(defender?.AntivirusSignatureAge) || 0, Number(defender?.AntispywareSignatureAge) || 0);
      if (signatureAge >= 7 && signatureAge < 65535) findings.push({ key: 'defender-signature-age', severity: signatureAge >= 14 ? 'high' : 'medium', title: `Defender security definitions are ${signatureAge} days old`, recommendation: 'Check Windows Security and confirm the device can receive protection updates. Syscan does not download or install updates.', evidence: { antivirusSignatureAgeDays: defender.AntivirusSignatureAge, antispywareSignatureAgeDays: defender.AntispywareSignatureAge } });
      if (defender?.IsTamperProtected === false) findings.push({ key: 'defender-tamper-protection', severity: 'medium', title: 'Defender tamper protection is off', recommendation: 'Review Windows Security or your organization’s endpoint policy before changing this setting.', evidence: { tamperProtection: defender.IsTamperProtected } });
    } else deferredRuleKeys.add('defender-realtime');
    if (checkDue('firewall', 10 * 60 * 1000) && diagHandlers.firewall) {
      markChecked('firewall');
      const firewall = await diagHandlers.firewall().catch(() => null);
      if (!firewall) { deferredRuleKeys.add('firewall-disabled'); deferredRuleKeys.add('firewall-profile-disabled'); }
      const profiles = Array.isArray(firewall) ? firewall : [firewall];
      const disabled = profiles.filter((profile) => profile?.Enabled === false || String(profile?.Enabled).toLowerCase() === 'false');
      if (disabled.length === profiles.length && profiles.length) findings.push({ key: 'firewall-disabled', severity: 'high', title: 'Windows Firewall is disabled for every profile', recommendation: 'Open Security → Firewall and check whether this is expected for your network. Enable appropriate profiles only after reviewing organization policy.', evidence: profiles.map((profile) => ({ profile: profile.Name, enabled: profile.Enabled, inbound: profile.DefaultInboundAction })) });
      else if (disabled.length) findings.push({ key: 'firewall-profile-disabled', severity: 'medium', title: `Windows Firewall is disabled for ${disabled.map((profile) => profile.Name || 'a profile').join(', ')}`, recommendation: 'Review Security → Firewall. A disabled profile may be intentional, but verify it against your network policy.', evidence: profiles.map((profile) => ({ profile: profile.Name, enabled: profile.Enabled, inbound: profile.DefaultInboundAction })) });
    } else { deferredRuleKeys.add('firewall-disabled'); deferredRuleKeys.add('firewall-profile-disabled'); }
    if (checkDue('temperature', 5 * 60 * 1000) && diagHandlers.temperature) {
      markChecked('temperature');
      const temperature = await diagHandlers.temperature().catch(() => null);
      if (!temperature || !Number.isFinite(Number(temperature.main)) || Number(temperature.main) < 0) deferredRuleKeys.add('cpu-temperature');
      else if (Number(temperature.main) >= 85) findings.push({ key: 'cpu-temperature', severity: Number(temperature.main) >= 95 ? 'critical' : 'high', title: `Processor temperature is ${Math.round(Number(temperature.main))}°C`, recommendation: 'Check airflow, vents, and fan operation. Save work and reduce heavy workloads while the device cools; temperature sensors may be unavailable or inaccurate on some systems.' });
    } else deferredRuleKeys.add('cpu-temperature');
    if (checkDue('battery', 5 * 60 * 1000) && diagHandlers.battery) {
      markChecked('battery');
      const battery = await diagHandlers.battery().catch(() => null);
      if (!battery) deferredRuleKeys.add('battery-low');
      else if (battery.hasBattery && !battery.acConnected && Number(battery.percent) <= 10) findings.push({ key: 'battery-low', severity: 'medium', title: `Battery is low at ${Math.round(Number(battery.percent))}%`, recommendation: 'Connect power or save your work soon. Syscan does not change power settings.' });
    } else deferredRuleKeys.add('battery-low');
    if (checkDue('pending-reboot', 30 * 60 * 1000) && diagHandlers.pendingreboot) {
      markChecked('pending-reboot');
      const reboot = await diagHandlers.pendingreboot().catch(() => null);
      if (!reboot) deferredRuleKeys.add('pending-reboot');
      else if (reboot.PendingReboot) findings.push({ key: 'pending-reboot', severity: 'low', title: 'Windows reports that a restart is pending', recommendation: `Save your work and plan a restart when convenient. ${Array.isArray(reboot.Reasons) ? reboot.Reasons.join(', ') : ''}` });
    } else deferredRuleKeys.add('pending-reboot');
    if (checkDue('updates', 6 * 60 * 60 * 1000) && diagHandlers.updates) {
      markChecked('updates');
      const updates = await diagHandlers.updates().catch(() => null);
      if (!updates) deferredRuleKeys.add('windows-updates');
      else if (Array.isArray(updates.pending) && updates.pending.length) findings.push({ key: 'windows-updates', severity: 'low', title: `${updates.pending.length} Windows update(s) are available`, recommendation: 'Review Windows Update and schedule installation at a convenient time. Syscan does not install updates automatically.' });
    } else deferredRuleKeys.add('windows-updates');
    if (checkDue('critical-events', 10 * 60 * 1000) && diagHandlers.criticalevents) {
      markChecked('critical-events');
      const events = await diagHandlers.criticalevents().catch(() => null);
      if (!events) deferredRuleKeys.add('critical-system-errors');
      const items = Array.isArray(events) ? events : [];
      const since = Date.now() - 24 * 60 * 60 * 1000;
      const recent = items.filter((item) => { const at = Date.parse(item.Time || item.time || ''); return Number.isFinite(at) && at >= since; });
      const storageFailures = recent.filter((item) => /disk|ntfs|storahci|stornvme|volmgr|iaStor/i.test(`${item.Source || ''} ${item.Message || ''}`));
      if (storageFailures.length >= 3) findings.push({ key: 'storage-event-errors', severity: storageFailures.length >= 8 ? 'high' : 'medium', title: `${storageFailures.length} storage-related errors appeared in the last 24 hours`, recommendation: 'Back up important files, then review System → Event Logs and Hardware → Drive Health for recurring disk or file-system errors.', evidence: storageFailures.slice(0, 12).map((item) => ({ time: item.Time, source: item.Source, eventId: item.Id, level: item.LevelDisplayName, log: item.LogName })) });
      if (recent.length >= 10) findings.push({ key: 'system-error-volume', severity: recent.length >= 25 ? 'high' : 'medium', title: `${recent.length} critical or error events were recorded in the last 24 hours`, recommendation: 'Review System → Quick Event Viewer (Critical/Error) and check whether the events repeat or affect normal use.', evidence: recent.slice(0, 15).map((item) => ({ time: item.Time, source: item.Source, eventId: item.Id, level: item.LevelDisplayName, log: item.LogName })) });
    } else { deferredRuleKeys.add('critical-system-errors'); deferredRuleKeys.add('storage-event-errors'); deferredRuleKeys.add('system-error-volume'); }
    const now = Date.now(); let added = 0;
    for (const finding of findings) {
      let alert = state.alerts.find((item) => item.key === finding.key && (item.status !== 'resolved' || item.resolvedByCondition));
      if (alert) { alert = { ...alert, ...finding, status: alert.resolvedByCondition ? 'new' : alert.status, resolvedByCondition: false, lastSeenAt: now }; Object.assign(state.alerts[state.alerts.findIndex((item) => item.id === alert.id)], alert); }
      else {
        alert = { id: `cli-${finding.key}-${now}`, ...finding, status: 'new', createdAt: now, lastSeenAt: now, tags: ['local-health'] };
        state.alerts.unshift(alert); added++;
        state.logs.unshift({ id: `alert-${alert.id}`, at: now, source: 'local-health-alert', message: `${finding.severity.toUpperCase()} · ${finding.title}`, raw: finding });
        if (Notification.isSupported()) new Notification({ title: 'Syscan CLI · Local system alert', body: `${finding.title}. ${finding.recommendation}` }).show();
      }
    }
    for (const alert of state.alerts) if (alert.status !== 'resolved' && !deferredRuleKeys.has(alert.key) && !findings.some((finding) => finding.key === alert.key)) { alert.status = 'resolved'; alert.resolvedByCondition = true; alert.updatedAt = now; state.logs.unshift({ id: `recovered-${alert.id}-${now}`, at: now, source: 'local-health-alert', message: `Resolved · ${alert.title}`, raw: { alertId: alert.id, key: alert.key } }); }
    state.logs.unshift({ id: `health-${now}`, at: now, source: 'local-health-watch', message: `CPU ${snapshot.cpu}% · RAM ${snapshot.ram}% · Disk ${snapshot.disk}% (${snapshot.diskFreePct ?? 'unknown'}% free)`, raw: snapshot });
    state.logs = state.logs.slice(0, 2000); state.alerts = state.alerts.slice(0, 500); state.cases = (state.cases || []).slice(0, 500);
    writeCliLocalState(file, state);
    return { added, snapshot, alerts: state.alerts.filter((alert) => alert.status !== 'resolved') };
  } finally { cliHealthWatchBusy = false; }
}

ipcMain.handle('cli:health:scan', scanCliLocalHealth);
ipcMain.handle('cli:alerts:list', () => readCliLocalState().state.alerts || []);
ipcMain.handle('cli:alerts:details', (_event, id) => {
  const { state } = readCliLocalState();
  const alert = (state.alerts || []).find((item) => item.id === id);
  if (!alert) throw new Error('Local alert not found.');
  const start = (alert.createdAt || Date.now()) - 5 * 60 * 1000;
  const end = Math.max(alert.lastSeenAt || alert.createdAt || Date.now(), alert.updatedAt || 0) + 5 * 60 * 1000;
  const logs = (state.logs || []).filter((item) => {
    if (item.raw?.alertId === id || item.raw?.key === alert.key) return true;
    const at = Number(item.at || item.createdAt || 0);
    return item.source === 'local-health-watch' && at >= start && at <= end;
  }).slice(0, 120);
  const relatedCases = (state.cases || []).filter((item) => item.alertId === id);
  return { alert, logs, relatedCases };
});
ipcMain.handle('cli:alerts:update', (_event, id, patch) => {
  const { file, state } = readCliLocalState(); const index = (state.alerts || []).findIndex((item) => item.id === id);
  if (index < 0) throw new Error('Local alert not found.');
  const previous = state.alerts[index]; const now = Date.now();
  const tags = Array.isArray(patch.tags) ? [...new Set(patch.tags.map((tag) => String(tag).trim().replace(/^#/, '').slice(0, 40)).filter(Boolean))].slice(0, 20) : previous.tags || [];
  state.alerts[index] = { ...previous, status: ['new','acknowledged','resolved'].includes(patch.status) ? patch.status : previous.status, resolvedByCondition: false, comment: String(patch.comment ?? previous.comment ?? '').slice(0, 4000), tags, updatedAt: now };
  const stateChanged = previous.status !== state.alerts[index].status;
  const notesChanged = previous.comment !== state.alerts[index].comment || JSON.stringify(previous.tags || []) !== JSON.stringify(state.alerts[index].tags || []);
  if (stateChanged || notesChanged) state.logs.unshift({ id: `alert-update-${id}-${now}`, at: now, source: 'local-alert-update', message: stateChanged ? `Alert marked ${state.alerts[index].status}: ${previous.title}` : `Investigation notes or tags updated: ${previous.title}`, raw: { alertId: id, status: state.alerts[index].status, notesChanged } });
  state.logs = state.logs.slice(0, 2000);
  writeCliLocalState(file, state); return state.alerts[index];
});
ipcMain.handle('cli:cases:list', () => readCliLocalState().state.cases || []);
ipcMain.handle('cli:cases:create', (_event, alertId) => {
  const { file, state } = readCliLocalState(); const alert = (state.alerts || []).find((item) => item.id === alertId);
  if (!alert) throw new Error('Local alert not found.');
  const existing = (state.cases || []).find((item) => item.alertId === alertId && item.status !== 'resolved'); if (existing) return existing;
  const record = { id: `local-case-${Date.now()}`, alertId, title: alert.title, severity: alert.severity, status: 'new', classification: 'System health', assignee: '', comment: alert.recommendation, createdAt: Date.now(), updatedAt: Date.now(), timeline: [] };
  state.cases = [record, ...(state.cases || [])]; writeCliLocalState(file, state); return record;
});
ipcMain.handle('cli:cases:update', (_event, id, patch) => {
  const { file, state } = readCliLocalState(); const index = (state.cases || []).findIndex((item) => item.id === id);
  if (index < 0) throw new Error('Local case not found.');
  state.cases[index] = { ...state.cases[index], status: ['new','in-progress','resolved'].includes(patch.status) ? patch.status : state.cases[index].status, assignee: String(patch.assignee ?? state.cases[index].assignee).slice(0, 120), comment: String(patch.comment ?? state.cases[index].comment).slice(0, 4000), updatedAt: Date.now() };
  writeCliLocalState(file, state); return state.cases[index];
});
ipcMain.handle('cli:logs:list', () => readCliLocalState().state.logs || []);

ipcMain.on('live:start', (event) => startLiveMonitor(event.sender));
ipcMain.on('live:stop', () => stopLiveMonitor());

// ---------------------------------------------------------------------------
// Window lifecycle
// ---------------------------------------------------------------------------
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 960,
    minHeight: 640,
    backgroundColor: '#0b0b0f',
    title: APP_NAME,
    icon: path.join(__dirname, 'assets', process.platform === 'win32' ? 'Syscan_logo.ico' : 'Syscan_logo.png'),
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      webviewTag: true,
    },
  });
  Menu.setApplicationMenu(null);
  mainWindow.loadFile(path.join(__dirname, 'src', 'index.html'));
  mainWindow.on('closed', () => {
    stopLiveMonitor();
    mainWindow = null;
  });
}

if (process.platform === 'win32') {
  app.setAppUserModelId('com.syscan.cli');
}

app.whenReady().then(async () => {
  await migrateLegacyReports();
  registerSiemIpc({ exportReport });
  scanCliLocalHealth().catch(() => {});
  setInterval(() => scanCliLocalHealth().catch(() => {}), 60 * 1000);
  createWindow();
});

app.on('window-all-closed', () => {
  stopLiveMonitor();
  if (process.platform !== 'darwin') app.quit();
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
