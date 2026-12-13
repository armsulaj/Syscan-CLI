const { ipcMain, app, safeStorage, shell, dialog, Notification } = require('electron');
const path = require('path');
const fs = require('fs');
const { Collection, sweepRetention } = require('./store');
const { Vault } = require('./vault');
const canarytokens = require('./integrations/canarytokens');
const firebaseIntegration = require('./integrations/firebase');
const gcloudIntegration = require('./integrations/gcloud');
const vercelIntegration = require('./integrations/vercel');
const resendIntegration = require('./integrations/resend');
const smtpIntegration = require('./integrations/smtp');
const osint = require('./integrations/osint');
const threatintel = require('./integrations/threatintel');
const ai = require('./integrations/ai');
const discordIntegration = require('./integrations/discord');
const steamIntegration = require('./integrations/steam');
const imapIntegration = require('./integrations/imap');
const superwallIntegration = require('./integrations/superwall');
const { buildIncidentReportHtml } = require('./reports/incidentReport');

let cachedLogoDataUri = null;
function siemLogoDataUri() {
  if (cachedLogoDataUri) return cachedLogoDataUri;
  try {
    const bytes = fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'SyscanSIEM_logo_sm.png'));
    cachedLogoDataUri = `data:image/png;base64,${bytes.toString('base64')}`;
  } catch (e) {
    cachedLogoDataUri = null;
  }
  return cachedLogoDataUri;
}

function registerSiemIpc({ exportReport } = {}) {
  const dataDir = path.join(app.getPath('userData'), 'siem');
  const logs = new Collection(path.join(dataDir, 'logs.json'));
  const alerts = new Collection(path.join(dataDir, 'alerts.json'));
  const cases = new Collection(path.join(dataDir, 'cases.json'));
  const analysts = new Collection(path.join(dataDir, 'analysts.json'));
  const rules = new Collection(path.join(dataDir, 'rules.json'));
  const canaryTriggers = new Collection(path.join(dataDir, 'canary-triggers.json'));
  const vault = new Vault(path.join(dataDir, 'vault.json'), safeStorage);

  // --- Retention settings (default 30 days, user-configurable) -----------
  const DEFAULT_RETENTION_DAYS = 30;
  function getRetentionDays() {
    const meta = vault.getConnectionMeta('settings-retention');
    return (meta && meta.days) || DEFAULT_RETENTION_DAYS;
  }
  ipcMain.handle('siem:settings:getRetention', () => ({ days: getRetentionDays() }));
  ipcMain.handle('siem:settings:saveRetention', (_e, { days }) =>
    vault.upsertConnection('settings-retention', { meta: { type: 'settings', days: Math.max(1, Number(days) || DEFAULT_RETENTION_DAYS) }, secrets: {} })
  );

  function runRetentionSweep() {
    const retentionMs = getRetentionDays() * 24 * 60 * 60 * 1000;
    sweepRetention(logs, retentionMs);
    sweepRetention(alerts, retentionMs);
    sweepRetention(cases, retentionMs);
  }
  runRetentionSweep();
  setInterval(runRetentionSweep, 60 * 60 * 1000);

  // Background inbox watch for the IMAP integration, once configured -
  // avoids needing to click "Pull" manually for the "watch an inbox" framing.
  setInterval(() => {
    const meta = vault.getConnectionMeta('imap-main');
    if (meta && meta.user) pullImapMessages().catch(() => {});
  }, 5 * 60 * 1000);

  // --- Alert correlation / dedup -------------------------------------------
  // Groups near-duplicate alerts (same source + near-identical message,
  // created within the dedup window and not yet closed) instead of creating
  // a new alert row for every repeat, so a noisy source doesn't bury signal.
  const DEDUP_WINDOW_MS = 24 * 60 * 60 * 1000;
  function dedupKeyFor(title, description) {
    return `${title || ''}|${description || ''}`
      .toLowerCase()
      .replace(/[0-9a-f]{6,}/g, '#')
      .replace(/\d+/g, '#')
      .replace(/\s+/g, ' ')
      .trim();
  }
  function createAlertDeduped(data) {
    const key = dedupKeyFor(data.title, data.description);
    const cutoff = Date.now() - DEDUP_WINDOW_MS;
    const existing = alerts.all().find(
      (a) => a.source === data.source && a.dedupKey === key && a.status !== 'closed' && (a.updatedAt || a.createdAt || 0) >= cutoff
    );
    if (existing) {
      const relatedLogIds = Array.from(new Set([...(existing.relatedLogIds || []), ...(data.relatedLogIds || [])]));
      const updated = alerts.update(existing.id, { count: (existing.count || 1) + 1, lastSeenAt: Date.now(), relatedLogIds });
      return { alert: updated, created: false };
    }
    const inserted = alerts.insert({ ...data, dedupKey: key, count: 1, lastSeenAt: Date.now() });
    return { alert: inserted, created: true };
  }

  // --- Detection rules ------------------------------------------------------
  // Lightweight "if message matches X and source = Y -> create alert at
  // severity Z" rules, evaluated against every newly ingested log. Pattern
  // is a case-insensitive substring match, or a /regex/ literal.
  function ruleMatches(rule, log) {
    if (rule.enabled === false) return false;
    if (rule.sourceFilter && !String(log.source || '').toLowerCase().includes(String(rule.sourceFilter).toLowerCase())) return false;
    const pattern = rule.pattern || '';
    const message = String(log.message || '');
    const regexLiteral = /^\/(.*)\/(i?)$/.exec(pattern);
    if (regexLiteral) {
      try {
        return new RegExp(regexLiteral[1], regexLiteral[2] || 'i').test(message);
      } catch (e) {
        return false;
      }
    }
    return pattern ? message.toLowerCase().includes(pattern.toLowerCase()) : false;
  }
  async function applyDetectionRules(log) {
    const enabledRules = rules.all().filter((r) => r.enabled !== false);
    for (const rule of enabledRules) {
      if (!ruleMatches(rule, log)) continue;
      const { alert, created } = createAlertDeduped({
        title: rule.name,
        description: log.message,
        severity: rule.severity || 'medium',
        source: log.source,
        status: 'new',
        relatedLogIds: [log.id],
        ruleId: rule.id,
        saved: false,
      });
      if (created) await notifyAlert(alert);
    }
  }

  ipcMain.handle('siem:rules:list', () => rules.all());
  ipcMain.handle('siem:rules:create', (_e, data) =>
    rules.insert({
      name: data.name || 'Untitled rule',
      sourceFilter: data.sourceFilter || '',
      pattern: data.pattern || '',
      severity: data.severity || 'medium',
      enabled: data.enabled !== false,
    })
  );
  ipcMain.handle('siem:rules:update', (_e, id, patch) => rules.update(id, patch));
  ipcMain.handle('siem:rules:delete', (_e, id) => rules.remove(id));

  function addLogs(source, entries, severityDefault = 'info') {
    const inserted = entries.map((entry) =>
      logs.insert({
        source,
        severity: entry.severity || severityDefault,
        message: entry.message || JSON.stringify(entry),
        raw: entry,
        saved: false,
      })
    );
    for (const log of inserted) applyDetectionRules(log).catch(() => {});
    return inserted;
  }

  // --- Global search --------------------------------------------------------
  ipcMain.handle('siem:search:global', (_e, query) => {
    const q = String(query || '').toLowerCase().trim();
    if (!q) return { logs: [], alerts: [], cases: [] };
    const matchLogs = logs.all().filter((l) => `${l.source} ${l.message}`.toLowerCase().includes(q)).slice(0, 10);
    const matchAlerts = alerts.all().filter((a) => `${a.title} ${a.description || ''} ${a.source || ''}`.toLowerCase().includes(q)).slice(0, 10);
    const matchCases = cases.all().filter((c) => `${c.title} ${c.description || ''}`.toLowerCase().includes(q)).slice(0, 10);
    return { logs: matchLogs, alerts: matchAlerts, cases: matchCases };
  });

  // --- Alert notifications (email + OS desktop) ---------------------------
  const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  function getNotificationSettings() {
    const meta = vault.getConnectionMeta('settings-notifications');
    return {
      minSeverity: (meta && meta.minSeverity) || 'medium',
      emailEnabled: meta ? meta.emailEnabled !== false : true,
      desktopEnabled: meta ? meta.desktopEnabled !== false : true,
      discordEnabled: meta ? meta.discordEnabled !== false : true,
    };
  }

  async function notifyAlert(alert) {
    const settings = getNotificationSettings();
    if (SEVERITY_RANK[alert.severity || 'info'] < SEVERITY_RANK[settings.minSeverity]) return;

    if (settings.desktopEnabled && Notification.isSupported()) {
      new Notification({
        title: `Syscan SIEM — ${(alert.severity || 'info').toUpperCase()} alert`,
        body: `${alert.title}\n${alert.source || ''}`,
      }).show();
    }

    if (settings.emailEnabled) {
      const subject = `[Syscan SIEM] ${(alert.severity || 'info').toUpperCase()}: ${alert.title}`;
      const body = `Severity: ${alert.severity}\nSource: ${alert.source}\n\n${alert.description || ''}`;
      try {
        const resendSecrets = vault.getConnectionSecrets('notify-resend');
        const resendMeta = vault.getConnectionMeta('notify-resend');
        if (resendSecrets && resendSecrets.apiKey && resendMeta && resendMeta.from) {
          await resendIntegration.sendEmail({ apiKey: resendSecrets.apiKey, from: resendMeta.from, to: resendMeta.from, subject, html: `<pre>${body}</pre>`, text: body });
          return;
        }
        const smtpSecrets = vault.getConnectionSecrets('notify-smtp');
        const smtpMeta = vault.getConnectionMeta('notify-smtp');
        if (smtpSecrets && smtpSecrets.pass && smtpMeta && smtpMeta.user) {
          await smtpIntegration.sendEmail({ ...smtpMeta, pass: smtpSecrets.pass }, { to: smtpMeta.user, subject, html: `<pre>${body}</pre>`, text: body });
        }
      } catch (e) {
        /* notification delivery failure should never block alert creation */
      }
    }

    if (settings.discordEnabled) {
      try {
        const discordSecrets = vault.getConnectionSecrets('notify-discord');
        if (discordSecrets && discordSecrets.webhookUrl) {
          await discordIntegration.notifyAlert(discordSecrets.webhookUrl, alert);
        }
      } catch (e) {
        /* notification delivery failure should never block alert creation */
      }
    }
  }

  ipcMain.handle('siem:settings:getNotifications', () => getNotificationSettings());
  ipcMain.handle('siem:settings:saveNotifications', (_e, { minSeverity, emailEnabled, desktopEnabled, discordEnabled }) =>
    vault.upsertConnection('settings-notifications', { meta: { type: 'settings', minSeverity, emailEnabled, desktopEnabled, discordEnabled }, secrets: {} })
  );

  // --- Logs ---
  ipcMain.handle('siem:logs:list', () => logs.all());
  ipcMain.handle('siem:logs:delete', (_e, id) => logs.remove(id));
  ipcMain.handle('siem:logs:promoteToAlert', async (_e, id, overrides = {}) => {
    const log = logs.get(id);
    if (!log) return null;
    const { alert: newAlert, created } = createAlertDeduped({
      title: overrides.title || `Alert from ${log.source}`,
      description: overrides.description || log.message,
      severity: overrides.severity || log.severity,
      source: log.source,
      status: 'new',
      relatedLogIds: [id],
      saved: false,
    });
    if (created) await notifyAlert(newAlert);
    return newAlert;
  });

  // --- Alerts ---
  ipcMain.handle('siem:alerts:list', () => alerts.all());
  ipcMain.handle('siem:alerts:update', (_e, id, patch) => alerts.update(id, patch));
  ipcMain.handle('siem:alerts:delete', (_e, id) => alerts.remove(id));
  ipcMain.handle('siem:alerts:promoteToCase', (_e, id, overrides = {}) => {
    const alert = alerts.get(id);
    if (!alert) return null;
    const newCase = cases.insert({
      title: overrides.title || alert.title,
      description: overrides.description || alert.description,
      severity: overrides.severity || alert.severity,
      status: 'open',
      assignedTo: overrides.assignedTo || null,
      pathInfo: overrides.pathInfo || '',
      timeline: [{ at: Date.now(), author: 'system', note: `Case opened from alert: ${alert.title}` }],
      relatedAlertIds: [id],
      saved: false,
    });
    alerts.update(id, { linkedCaseId: newCase.id, status: 'acknowledged' });
    return newCase;
  });

  // --- Cases ---
  ipcMain.handle('siem:cases:list', () => cases.all());
  ipcMain.handle('siem:cases:create', (_e, data) =>
    cases.insert({
      title: data.title || 'Untitled case',
      description: data.description || '',
      severity: data.severity || 'medium',
      status: data.status || 'open',
      assignedTo: data.assignedTo || null,
      pathInfo: data.pathInfo || '',
      timeline: [{ at: Date.now(), author: 'system', note: 'Case created' }],
      relatedAlertIds: [],
      saved: false,
    })
  );
  ipcMain.handle('siem:cases:update', async (_e, id, patch) => {
    const before = cases.get(id);
    const updated = cases.update(id, patch);
    if (updated && patch.status === 'closed' && before && before.status !== 'closed') {
      try {
        const analyst = updated.assignedTo ? analysts.get(updated.assignedTo) : null;
        const html = buildIncidentReportHtml({ theCase: updated, analystName: analyst ? analyst.name : null, logoDataUri: siemLogoDataUri() });
        await exportReport(`incident-report-${updated.title}`, html, 'pdf', 'siem');
      } catch (e) {
        // Closing the case must succeed even if the auto-generated report fails.
      }
    }
    return updated;
  });
  ipcMain.handle('siem:cases:addNote', (_e, id, note, author) => {
    const existing = cases.get(id);
    if (!existing) return null;
    const timeline = [...(existing.timeline || []), { at: Date.now(), author: author || 'analyst', note }];
    return cases.update(id, { timeline });
  });
  ipcMain.handle('siem:cases:delete', (_e, id) => cases.remove(id));
  ipcMain.handle('siem:cases:exportIncidentReport', async (_e, id) => {
    const theCase = cases.get(id);
    if (!theCase) throw new Error('Case not found.');
    const analyst = theCase.assignedTo ? analysts.get(theCase.assignedTo) : null;
    const html = buildIncidentReportHtml({ theCase, analystName: analyst ? analyst.name : null, logoDataUri: siemLogoDataUri() });
    const outPath = await exportReport(`incident-report-${theCase.title}`, html, 'pdf', 'siem');
    return { path: outPath, name: `siem/${path.basename(outPath)}` };
  });

  // --- Analysts ---
  ipcMain.handle('siem:analysts:list', () => analysts.all());
  ipcMain.handle('siem:analysts:create', (_e, data) => analysts.insert({ name: data.name, role: data.role || '' }));
  ipcMain.handle('siem:analysts:delete', (_e, id) => analysts.remove(id));

  // --- Overview ---
  ipcMain.handle('siem:overview', () => {
    const allLogs = logs.all();
    const allAlerts = alerts.all();
    const allCases = cases.all();
    const dayAgo = Date.now() - 24 * 60 * 60 * 1000;

    const severityBreakdown = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const a of allAlerts) {
      const s = (a.severity || 'info').toLowerCase();
      if (severityBreakdown[s] !== undefined) severityBreakdown[s]++;
    }

    const logsByHour = Array.from({ length: 24 }, (_, i) => ({ hour: i, count: 0 }));
    for (const l of allLogs) {
      if (l.createdAt < dayAgo) continue;
      const hoursAgo = Math.floor((Date.now() - l.createdAt) / (60 * 60 * 1000));
      const slot = 23 - Math.min(23, hoursAgo);
      logsByHour[slot].count++;
    }

    const sourceCounts = {};
    for (const l of allLogs) sourceCounts[l.source] = (sourceCounts[l.source] || 0) + 1;
    const topSources = Object.entries(sourceCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([source, count]) => ({ source, count }));

    return {
      logsToday: allLogs.filter((l) => l.createdAt >= dayAgo).length,
      totalLogs: allLogs.length,
      newAlerts: allAlerts.filter((a) => a.status === 'new').length,
      totalAlerts: allAlerts.length,
      openCases: allCases.filter((c) => c.status !== 'closed').length,
      totalConnections: vault.listConnections().filter((c) => c.configured).length,
      recentAlerts: allAlerts.slice(0, 8),
      recentCases: allCases.slice(0, 5),
      severityBreakdown,
      logsByHour,
      topSources,
    };
  });

  // --- Connections / vault ---
  ipcMain.handle('siem:connections:list', () => vault.listConnections());
  ipcMain.handle('siem:connections:delete', (_e, id) => vault.deleteConnection(id));

  // Canary Tokens
  ipcMain.handle('siem:canary:list', () => vault.listConnections().filter((c) => c.type === 'canarytoken'));
  ipcMain.handle('siem:canary:create', async (_e, { type, memo, email, webhookUrl }) => {
    const result = await canarytokens.generateToken({ type, memo, email, webhookUrl });
    const id = `canary-${Date.now()}`;
    return vault.upsertConnection(id, {
      meta: {
        type: 'canarytoken',
        label: memo,
        tokenType: type,
        url: result.url || result.hostname || null,
        hostname: result.hostname || null,
        webhookUrl: webhookUrl || null,
      },
      secrets: { token: result.token, auth: result.auth || '' },
    });
  });
  ipcMain.handle('siem:canary:addManual', (_e, { memo, type, url }) => {
    const id = `canary-${Date.now()}`;
    return vault.upsertConnection(id, {
      meta: { type: 'canarytoken', label: memo, tokenType: type, url, manual: true },
      secrets: { token: 'manual' },
    });
  });

  // Canary trigger history. canarytokens.org's free service has no
  // documented API for polling trigger state, and this app doesn't host a
  // public endpoint to receive its webhook, so triggers are logged here
  // either manually (an analyst noticing a real trigger email/webhook) or
  // by anything else in the app that detects one. Each trigger also becomes
  // a deduped, source-tagged alert so it flows through the normal
  // Logs -> Alerts -> Cases pipeline.
  ipcMain.handle('siem:canary:triggers:list', () => canaryTriggers.all());
  ipcMain.handle('siem:canary:recordTrigger', async (_e, { tokenId, label, detail, sourceIp }) => {
    const trigger = canaryTriggers.insert({ tokenId: tokenId || null, label: label || 'Unknown token', detail: detail || '', sourceIp: sourceIp || '' });
    const source = `canary:${label || tokenId || 'token'}`;
    const [log] = addLogs(source, [{ severity: 'high', message: `Canary token triggered: ${label || tokenId}${sourceIp ? ` from ${sourceIp}` : ''}${detail ? ` — ${detail}` : ''}` }]);
    const { alert, created } = createAlertDeduped({
      title: `Canary token triggered: ${label || tokenId}`,
      description: detail || `Token "${label || tokenId}" was triggered${sourceIp ? ` from ${sourceIp}` : ''}.`,
      severity: 'high',
      source,
      status: 'new',
      relatedLogIds: [log.id],
      saved: false,
    });
    if (created) await notifyAlert(alert);
    return trigger;
  });
  ipcMain.handle('siem:canary:triggers:delete', (_e, id) => canaryTriggers.remove(id));

  // Firebase
  ipcMain.handle('siem:firebase:test', async (_e, serviceAccountJson) => firebaseIntegration.testConnection(serviceAccountJson));
  ipcMain.handle('siem:firebase:save', (_e, { label, serviceAccountJson }) => {
    const parsed = JSON.parse(serviceAccountJson);
    return vault.upsertConnection('firebase-main', {
      meta: { type: 'firebase', label: label || parsed.project_id, projectId: parsed.project_id },
      secrets: { serviceAccountJson },
    });
  });
  ipcMain.handle('siem:firebase:pullUsers', async () => {
    const secrets = vault.getConnectionSecrets('firebase-main');
    if (!secrets || !secrets.serviceAccountJson) throw new Error('Firebase is not connected yet.');
    const users = await firebaseIntegration.listRecentUsers(secrets.serviceAccountJson);
    return addLogs(
      'firebase-auth',
      users.map((u) => ({ severity: 'info', message: `${u.email} - last sign-in ${u.lastSignIn || 'never'}`, ...u }))
    );
  });
  ipcMain.handle('siem:firebase:pullFirestore', async (_e, collectionPath) => {
    const secrets = vault.getConnectionSecrets('firebase-main');
    if (!secrets || !secrets.serviceAccountJson) throw new Error('Firebase is not connected yet.');
    const docs = await firebaseIntegration.listFirestoreDocs(secrets.serviceAccountJson, collectionPath);
    return addLogs(
      `firestore:${collectionPath}`,
      docs.map((d) => ({ severity: 'info', message: d.path, ...d }))
    );
  });

  // Google Cloud (reuses the Firebase service account credential)
  ipcMain.handle('siem:gcloud:test', async () => {
    const secrets = vault.getConnectionSecrets('firebase-main');
    if (!secrets || !secrets.serviceAccountJson) throw new Error('Connect Firebase/Google Cloud credentials first.');
    return gcloudIntegration.testConnection(secrets.serviceAccountJson);
  });
  ipcMain.handle('siem:gcloud:pullLogs', async (_e, filter) => {
    const secrets = vault.getConnectionSecrets('firebase-main');
    if (!secrets || !secrets.serviceAccountJson) throw new Error('Connect Firebase/Google Cloud credentials first.');
    const entries = await gcloudIntegration.listRecentLogEntries(secrets.serviceAccountJson, { filter });
    return addLogs(
      'google-cloud-logging',
      entries.map((e) => ({ severity: (e.severity || 'info').toLowerCase(), message: e.message || e.logName, ...e }))
    );
  });

  // Vercel
  ipcMain.handle('siem:vercel:test', async (_e, token) => vercelIntegration.testConnection(token));
  ipcMain.handle('siem:vercel:save', (_e, { label, token }) =>
    vault.upsertConnection('vercel-main', { meta: { type: 'vercel', label: label || 'Vercel' }, secrets: { token } })
  );
  ipcMain.handle('siem:vercel:pullDeployments', async () => {
    const secrets = vault.getConnectionSecrets('vercel-main');
    if (!secrets || !secrets.token) throw new Error('Vercel is not connected yet.');
    const deployments = await vercelIntegration.listRecentDeployments(secrets.token);
    return addLogs(
      'vercel',
      deployments.map((d) => ({ severity: d.state === 'ERROR' ? 'high' : 'info', message: `${d.name} (${d.target}) - ${d.state}`, ...d }))
    );
  });

  // Discord (outbound alert notifications via an incoming webhook)
  ipcMain.handle('siem:discord:test', async (_e, webhookUrl) => discordIntegration.testConnection(webhookUrl));
  ipcMain.handle('siem:discord:save', (_e, { webhookUrl }) =>
    vault.upsertConnection('notify-discord', { meta: { type: 'discord', label: 'Discord' }, secrets: { webhookUrl } })
  );
  ipcMain.handle('siem:discord:sendTest', async () => {
    const secrets = vault.getConnectionSecrets('notify-discord');
    if (!secrets || !secrets.webhookUrl) throw new Error('Discord is not connected yet.');
    return discordIntegration.sendMessage(secrets.webhookUrl, { content: 'Syscan SIEM test notification - this webhook is connected.' });
  });

  // Steam / anti-cheat (ban-status polling for configured SteamIDs)
  ipcMain.handle('siem:steam:test', async (_e, apiKey) => steamIntegration.testConnection(apiKey));
  ipcMain.handle('siem:steam:save', (_e, { apiKey, steamIds }) =>
    vault.upsertConnection('steam-main', { meta: { type: 'steam', label: 'Steam', steamIds }, secrets: { apiKey } })
  );
  ipcMain.handle('siem:steam:pullBans', async () => {
    const secrets = vault.getConnectionSecrets('steam-main');
    const meta = vault.getConnectionMeta('steam-main');
    if (!secrets || !secrets.apiKey) throw new Error('Steam is not connected yet.');
    const players = await steamIntegration.pullBanStatus(secrets.apiKey, (meta && meta.steamIds) || '');
    return addLogs(
      'steam',
      players.map((p) => ({
        severity: p.vacBanned || p.numberOfGameBans > 0 ? 'high' : p.communityBanned || p.economyBan ? 'medium' : 'info',
        message: `${p.name}: ${p.vacBanned ? `VAC banned (${p.numberOfVACBans})` : p.numberOfGameBans > 0 ? `${p.numberOfGameBans} game ban(s)` : p.communityBanned ? 'Community banned' : p.economyBan ? `Economy ban: ${p.economyBan}` : 'No bans'}`,
        ...p,
      }))
    );
  });

  // Email (IMAP) - polls an inbox for new messages (e.g. Canary Token email
  // triggers) and turns each into a log entry.
  ipcMain.handle('siem:imap:test', async (_e, config) => imapIntegration.testConnection(config));
  ipcMain.handle('siem:imap:save', (_e, config) =>
    vault.upsertConnection('imap-main', {
      meta: { type: 'imap', label: config.provider === 'gmail' ? 'Gmail' : config.provider === 'outlook' ? 'Outlook' : config.host, provider: config.provider, host: config.host, port: config.port, user: config.user, lastUid: null },
      secrets: { pass: config.pass },
    })
  );
  async function pullImapMessages() {
    const secrets = vault.getConnectionSecrets('imap-main');
    const meta = vault.getConnectionMeta('imap-main');
    if (!secrets || !secrets.pass || !meta || !meta.user) throw new Error('Email (IMAP) is not connected yet.');
    const { messages, newLastUid } = await imapIntegration.pullNewMessages({ ...meta, pass: secrets.pass }, meta.lastUid);
    vault.upsertConnection('imap-main', { meta: { ...meta, lastUid: newLastUid } });
    if (!messages.length) return [];
    return addLogs(
      'email-inbox',
      messages.map((m) => ({ severity: 'info', message: `${m.subject} (from ${m.from})`, ...m }))
    );
  }
  ipcMain.handle('siem:imap:pull', async () => pullImapMessages());

  // Superwall - no public endpoint to receive real webhooks on, so this
  // ingests an event payload pasted from the Superwall dashboard instead.
  ipcMain.handle('siem:superwall:ingest', async (_e, pastedJson) => {
    const entries = superwallIntegration.parsePastedEvents(pastedJson);
    return addLogs('superwall', entries);
  });

  // --- Secrets export (.env) ------------------------------------------------
  // Every stored integration credential, decrypted, written out as a .env
  // file so the user can back it up or move it to another machine/service.
  ipcMain.handle('siem:settings:exportEnv', async () => {
    const connections = vault.listConnections();
    const lines = [
      '# Syscan SIEM - exported integration secrets',
      `# Generated ${new Date().toISOString()}`,
      '# Keep this file private - it contains live credentials in plain text.',
      '',
    ];
    for (const conn of connections) {
      if (conn.type === 'settings') continue;
      const secrets = vault.getConnectionSecrets(conn.id);
      const entries = Object.entries(secrets || {}).filter(([, v]) => v);
      if (!entries.length) continue;
      const slug = conn.id.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
      lines.push(`# ${conn.label || conn.type || conn.id}`);
      for (const [key, value] of entries) {
        const varName = `${slug}_${key.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`;
        lines.push(`${varName}=${JSON.stringify(String(value))}`);
      }
      lines.push('');
    }
    const content = lines.join('\n');
    const { canceled, filePath } = await dialog.showSaveDialog({
      title: 'Export integration secrets',
      defaultPath: path.join(app.getPath('documents'), 'syscan-siem-secrets.env'),
      filters: [{ name: 'Env file', extensions: ['env'] }],
    });
    if (canceled || !filePath) return { canceled: true };
    await fs.promises.writeFile(filePath, content, 'utf8');
    return { canceled: false, path: filePath };
  });

  // Resend (outbound email notifications)
  ipcMain.handle('siem:notify:resend:test', async (_e, apiKey) => resendIntegration.testConnection(apiKey));
  ipcMain.handle('siem:notify:resend:save', (_e, { apiKey, from }) =>
    vault.upsertConnection('notify-resend', { meta: { type: 'resend', label: 'Resend', from }, secrets: { apiKey } })
  );
  ipcMain.handle('siem:notify:resend:send', async (_e, { to, subject, body }) => {
    const secrets = vault.getConnectionSecrets('notify-resend');
    const meta = vault.getConnectionMeta('notify-resend');
    if (!secrets || !secrets.apiKey) throw new Error('Resend is not connected yet.');
    return resendIntegration.sendEmail({ apiKey: secrets.apiKey, from: (meta && meta.from) || 'alerts@resend.dev', to, subject, html: `<p>${body}</p>`, text: body });
  });

  // SMTP (Gmail / Outlook / custom) outbound email notifications
  ipcMain.handle('siem:notify:smtp:test', async (_e, config) => smtpIntegration.testConnection(config));
  ipcMain.handle('siem:notify:smtp:save', (_e, config) =>
    vault.upsertConnection('notify-smtp', {
      meta: { type: 'smtp', label: config.provider === 'gmail' ? 'Gmail' : config.provider === 'outlook' ? 'Outlook' : config.host, provider: config.provider, host: config.host, port: config.port, secure: config.secure, user: config.user },
      secrets: { pass: config.pass },
    })
  );
  ipcMain.handle('siem:notify:smtp:send', async (_e, { to, subject, body }) => {
    const secrets = vault.getConnectionSecrets('notify-smtp');
    const meta = vault.getConnectionMeta('notify-smtp');
    if (!secrets || !secrets.pass || !meta) throw new Error('Email (SMTP) is not connected yet.');
    return smtpIntegration.sendEmail({ ...meta, pass: secrets.pass }, { to, subject, html: `<p>${body}</p>`, text: body });
  });

  // ---------------------------------------------------------------------
  // OSINT tools — each stores its own key (where one is needed) under
  // vault id `osint-<tool>`. Several of these (URLScan search, HIBP
  // passwords, WHOIS/RDAP, QR decode) need no key at all.
  // ---------------------------------------------------------------------
  function osintKey(tool) {
    const secrets = vault.getConnectionSecrets(`osint-${tool}`);
    return secrets && secrets.apiKey;
  }
  function saveOsintKey(tool, label, apiKey) {
    return vault.upsertConnection(`osint-${tool}`, { meta: { type: 'osint', tool, label }, secrets: { apiKey } });
  }

  ipcMain.handle('siem:osint:saveKey', (_e, { tool, label, apiKey }) => saveOsintKey(tool, label, apiKey));

  ipcMain.handle('siem:osint:virustotal', async (_e, { kind, value }) => osint.virusTotal(osintKey('virustotal'), kind, value));
  ipcMain.handle('siem:osint:abuseipdb', async (_e, ip) => osint.abuseIpDb(osintKey('abuseipdb'), ip));
  ipcMain.handle('siem:osint:urlscanSearch', async (_e, domain) => osint.urlscanSearch(domain));
  ipcMain.handle('siem:osint:urlscanSubmit', async (_e, url) => osint.urlscanSubmit(osintKey('urlscan'), url));
  ipcMain.handle('siem:osint:apivoid', async (_e, ip) => osint.apivoidIpReputation(osintKey('apivoid'), ip));
  ipcMain.handle('siem:osint:hibpBreach', async (_e, email) => osint.hibpBreachedAccount(osintKey('hibp'), email));
  ipcMain.handle('siem:osint:hibpPassword', async (_e, password) => osint.hibpPwnedPassword(password));
  ipcMain.handle('siem:osint:whois', async (_e, domain) => osint.whoisLookup(domain));
  ipcMain.handle('siem:osint:qrDecode', async (_e, imageUrl) => osint.qrDecode(imageUrl));
  ipcMain.handle('siem:osint:cybercheck360', async (_e, url) => osint.cyberCheck360(osintKey('cybercheck360'), url));

  ipcMain.handle('siem:osint:addLogFromResult', (_e, { source, severity, message, raw }) => addLogs(source, [{ severity, message, raw }])[0]);

  // ---------------------------------------------------------------------
  // Syscan AI agent — one configured provider shared by CLI, SIEM and ATTK.
  // The renderer passes only the active app and page names as context.
  // ---------------------------------------------------------------------
  const AI_APP_CONTEXT = {
    cli: { name: 'Syscan CLI', role: 'Help interpret Windows diagnostics, system health, hardware, network and security audit results.' },
    siem: { name: 'Syscan SIEM', role: 'Help investigate alerts, cases, logs, IOCs, detections and public threat intelligence.' },
    attk: { name: 'Syscan ATTK', role: 'Help plan safe, authorized security assessments and explain red-team concepts. Do not execute actions or provide instructions for unauthorized access.' },
  };
  function aiSystemPrompt(context) {
    const appContext = context && AI_APP_CONTEXT[context.app] ? AI_APP_CONTEXT[context.app] : AI_APP_CONTEXT.siem;
    const page = String(context && context.page || 'Current page').replace(/[\r\n]/g, ' ').slice(0, 160);
    return `You are Syscan AI, a security assistant shared by three local desktop apps. The active app is ${appContext.name}; ${appContext.role} The current page is ${page}. No page data is attached automatically. Do not claim to perform actions in Syscan. Give concise, grounded suggestions; distinguish observed facts from inference and ask the analyst to verify important conclusions.`;
  }

  function aiHistoryWithContext(history, context) {
    return Array.isArray(history) ? history.slice() : [];
  }

  function aiConfig() {
    const meta = vault.getConnectionMeta('ai-assistant') || {};
    const secrets = vault.getConnectionSecrets('ai-assistant') || {};
    return { provider: meta.provider || 'claude', model: meta.model || '', baseUrl: meta.baseUrl || '', apiKey: secrets.apiKey || '' };
  }

  ipcMain.handle('siem:ai:getConfig', () => {
    const { provider, model, baseUrl, apiKey } = aiConfig();
    return { provider, model, baseUrl, configured: !!apiKey };
  });

  ipcMain.handle('siem:ai:saveConfig', (_e, { provider, model, baseUrl, apiKey }) =>
    vault.upsertConnection('ai-assistant', { meta: { type: 'ai', provider, model: model || '', baseUrl: baseUrl || '' }, secrets: { apiKey } })
  );

  ipcMain.handle('siem:ai:chat', async (_e, history, context) => {
    const cfg = aiConfig();
    if (!cfg.apiKey) throw new Error('No AI Assistant API key configured yet — set one up under Integrations.');
    const systemPrompt = aiSystemPrompt(context);
    const contextualHistory = aiHistoryWithContext(history, context);
    if (cfg.provider === 'openai-compatible') {
      return ai.chatOpenAiCompatible(cfg.baseUrl, cfg.apiKey, cfg.model, systemPrompt, contextualHistory);
    }
    return ai.chatClaude(cfg.apiKey, cfg.model, systemPrompt, contextualHistory);
  });

  // ---------------------------------------------------------------------
  // Public Threat Intel — free, keyless feeds (The Hacker News, CISA KEV,
  // GDELT geopolitical news)
  // ---------------------------------------------------------------------
  const THREAT_INTEL_FETCHERS = {
    thehackernews: () => threatintel.theHackerNews(),
    cisakev: () => threatintel.cisaKev(),
    geopolitics: () => threatintel.gdeltGeopolitics(),
  };
  const THREAT_INTEL_LOG_MAPPERS = {
    thehackernews: { severity: () => 'info', message: (item) => item.title },
    cisakev: { severity: (item) => (item.ransomwareUse === 'Known' ? 'critical' : 'high'), message: (item) => `${item.cveID} - ${item.vulnerabilityName}` },
    geopolitics: { severity: () => 'info', message: (item) => item.title },
  };
  ipcMain.handle('siem:threatintel:fetch', async (_e, tool) => {
    const fn = THREAT_INTEL_FETCHERS[tool];
    if (!fn) throw new Error(`Unknown threat intel source: ${tool}`);
    return fn();
  });
  ipcMain.handle('siem:threatintel:pull', async (_e, tool) => {
    const fn = THREAT_INTEL_FETCHERS[tool];
    if (!fn) throw new Error(`Unknown threat intel source: ${tool}`);
    const items = await fn();
    const mapper = THREAT_INTEL_LOG_MAPPERS[tool] || { severity: () => 'info', message: (item) => JSON.stringify(item) };
    return addLogs(
      `public-threat-intel:${tool}`,
      items.map((item) => ({ severity: mapper.severity(item), message: mapper.message(item), ...item }))
    );
  });

  ipcMain.handle('app:openExternal', (_e, url) => shell.openExternal(url));

  ipcMain.handle('app:pickServiceAccountFile', async () => {
    const { canceled, filePaths } = await dialog.showOpenDialog({
      title: 'Select Firebase service account JSON',
      filters: [{ name: 'JSON', extensions: ['json'] }],
      properties: ['openFile'],
    });
    if (canceled || !filePaths[0]) return null;
    const content = await fs.promises.readFile(filePaths[0], 'utf8');
    return { content, fileName: path.basename(filePaths[0]) };
  });
}

module.exports = { registerSiemIpc };
