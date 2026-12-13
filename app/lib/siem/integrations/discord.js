const https = require('https');
const { URL } = require('url');

function requestJson(urlString, { method = 'GET', body } = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(urlString);
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(
      {
        hostname: target.hostname,
        path: target.pathname + target.search,
        method,
        headers: payload
          ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
          : undefined,
        timeout: 15000,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            reject(new Error(`Discord returned HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
            return;
          }
          if (!data) {
            resolve({ ok: true });
            return;
          }
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            resolve({ ok: true });
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request to Discord timed out')));
    if (payload) req.write(payload);
    req.end();
  });
}

function assertWebhookUrl(webhookUrl) {
  if (!webhookUrl || !/^https:\/\/discord(app)?\.com\/api\/webhooks\//.test(webhookUrl)) {
    throw new Error('That does not look like a Discord webhook URL.');
  }
}

async function testConnection(webhookUrl) {
  assertWebhookUrl(webhookUrl);
  const info = await requestJson(webhookUrl);
  return { ok: true, name: info.name || 'Webhook', channelId: info.channel_id || null };
}

async function sendMessage(webhookUrl, { content, embeds }) {
  assertWebhookUrl(webhookUrl);
  await requestJson(`${webhookUrl}?wait=true`, { method: 'POST', body: { content, embeds } });
  return { ok: true };
}

function severityColor(severity) {
  switch ((severity || 'info').toLowerCase()) {
    case 'critical':
      return 0xff4d6d;
    case 'high':
      return 0xf87171;
    case 'medium':
      return 0xfbbf24;
    case 'low':
      return 0x818cf8;
    default:
      return 0x9a9aa8;
  }
}

async function notifyAlert(webhookUrl, alert) {
  return sendMessage(webhookUrl, {
    embeds: [
      {
        title: `[${(alert.severity || 'info').toUpperCase()}] ${alert.title}`,
        description: alert.description || '',
        color: severityColor(alert.severity),
        fields: [{ name: 'Source', value: alert.source || 'unknown', inline: true }],
        footer: { text: 'Syscan SIEM' },
        timestamp: new Date().toISOString(),
      },
    ],
  });
}

module.exports = { testConnection, sendMessage, notifyAlert };
