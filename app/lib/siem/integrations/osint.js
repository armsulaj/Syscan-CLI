const https = require('https');
const crypto = require('crypto');

// Generic HTTPS JSON helper reused by every OSINT tool below. Returns parsed
// JSON when the response looks like JSON, otherwise the raw text (RDAP/HIBP
// both sometimes answer with a plain body on error). Follows redirects
// (RDAP registries route through rdap.org with a 302) up to 5 hops.
function httpRequest(url, { method = 'GET', headers = {}, body } = {}, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const payload = body ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
    const req = https.request(
      {
        hostname: u.hostname,
        path: u.pathname + u.search,
        method,
        headers: {
          'User-Agent': 'Syscan-SIEM/2.1.0',
          Accept: 'application/json, text/plain, */*',
          ...headers,
          ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        },
        timeout: 15000,
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
          res.resume();
          const nextUrl = new URL(res.headers.location, u).toString();
          resolve(httpRequest(nextUrl, { method, headers, body }, redirectsLeft - 1));
          return;
        }
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          let parsed;
          try {
            parsed = JSON.parse(data);
          } catch (e) {
            parsed = data;
          }
          if (res.statusCode >= 400) {
            const msg = (parsed && parsed.message) || (parsed && parsed.error) || (typeof parsed === 'string' ? parsed.slice(0, 300) : `HTTP ${res.statusCode}`);
            const err = new Error(typeof msg === 'string' ? msg : `HTTP ${res.statusCode}`);
            err.statusCode = res.statusCode;
            reject(err);
            return;
          }
          resolve(parsed);
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`Request to ${u.hostname} timed out`)));
    if (payload) req.write(payload);
    req.end();
  });
}

// --- VirusTotal (v3, free tier API key) ---------------------------------
// Looks up an existing report by computed ID rather than submitting/waiting,
// so a free-tier key (4 req/min) goes further.
async function virusTotal(apiKey, kind, value) {
  if (!apiKey) throw new Error('VirusTotal requires an API key (free tier at virustotal.com/gui/join-us).');
  const headers = { 'x-apikey': apiKey };
  let path;
  if (kind === 'url') {
    const id = Buffer.from(value).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    path = `/api/v3/urls/${id}`;
  } else if (kind === 'ip') path = `/api/v3/ip_addresses/${encodeURIComponent(value)}`;
  else if (kind === 'domain') path = `/api/v3/domains/${encodeURIComponent(value)}`;
  else if (kind === 'hash') path = `/api/v3/files/${encodeURIComponent(value)}`;
  else throw new Error(`Unknown VirusTotal lookup kind: ${kind}`);

  try {
    const result = await httpRequest(`https://www.virustotal.com${path}`, { headers });
    const attrs = (result.data || {}).attributes || {};
    return {
      type: kind,
      value,
      reputation: attrs.reputation,
      lastAnalysisStats: attrs.last_analysis_stats,
      categories: attrs.categories,
      tags: attrs.tags,
    };
  } catch (e) {
    if (e.statusCode === 404) {
      return { type: kind, value, note: 'Not yet analyzed by VirusTotal (no existing report). Submit it on virustotal.com to generate one.' };
    }
    throw e;
  }
}

// --- AbuseIPDB (free tier API key) --------------------------------------
async function abuseIpDb(apiKey, ip, maxAgeInDays = 90) {
  if (!apiKey) throw new Error('AbuseIPDB requires an API key (free tier at abuseipdb.com).');
  const result = await httpRequest(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=${maxAgeInDays}`, {
    headers: { Key: apiKey, Accept: 'application/json' },
  });
  return result.data;
}

// --- URLScan.io (search is free & keyless; submit needs a free API key) ---
async function urlscanSearch(domain) {
  const result = await httpRequest(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}`);
  return (result.results || []).slice(0, 15).map((r) => ({
    url: r.page && r.page.url,
    domain: r.page && r.page.domain,
    ip: r.page && r.page.ip,
    country: r.page && r.page.country,
    scanDate: r.task && r.task.time,
    reportUrl: r.result,
  }));
}

async function urlscanSubmit(apiKey, url) {
  if (!apiKey) throw new Error('Submitting a new scan needs a free URLScan.io API key. Searching recent scans does not.');
  const result = await httpRequest('https://urlscan.io/api/v1/scan/', {
    method: 'POST',
    headers: { 'API-Key': apiKey, 'Content-Type': 'application/json' },
    body: { url, visibility: 'public' },
  });
  return { message: result.message, resultUrl: result.result, apiUrl: result.api };
}

// --- APIVoid (IP/domain reputation; free trial API key) ------------------
async function apivoidIpReputation(apiKey, ip) {
  if (!apiKey) throw new Error('APIVoid (URLVoid successor) requires an API key (free trial credits at apivoid.com).');
  const result = await httpRequest(`https://endpoint.apivoid.com/iprep/v1/pay-as-you-go/?key=${encodeURIComponent(apiKey)}&ip=${encodeURIComponent(ip)}`);
  const d = result.data || {};
  return { blacklists: d.blacklists, information: d.information, risk_score: d.risk_score };
}

// --- HaveIBeenPwned -------------------------------------------------------
// Breach search needs a paid key (HIBP removed the free tier in 2024).
// Pwned Passwords is still fully free & keyless (k-anonymity: only a 5-char
// SHA-1 prefix ever leaves this machine).
async function hibpBreachedAccount(apiKey, email) {
  if (!apiKey) throw new Error('HaveIBeenPwned breach search requires a paid API key (haveibeenpwned.com/API/Key). Use "Check a password" below for a free, keyless option.');
  try {
    const result = await httpRequest(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`, {
      headers: { 'hibp-api-key': apiKey },
    });
    return Array.isArray(result) ? result.map((b) => ({ name: b.Name, breachDate: b.BreachDate, pwnCount: b.PwnCount, dataClasses: (b.DataClasses || []).join(', ') })) : result;
  } catch (e) {
    if (e.statusCode === 404) return { note: 'No breaches found for this account.' };
    throw e;
  }
}

async function hibpPwnedPassword(password) {
  const sha1 = crypto.createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  const text = await httpRequest(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'Add-Padding': 'true' } });
  const lines = String(text).split('\n');
  const match = lines.find((l) => l.startsWith(suffix));
  const count = match ? parseInt(match.split(':')[1], 10) : 0;
  return { pwned: count > 0, timesSeen: count };
}

// --- WHOIS via free, keyless RDAP (rdap.org routes to the right registry) -
async function whoisLookup(domain) {
  const result = await httpRequest(`https://rdap.org/domain/${encodeURIComponent(domain)}`);
  const events = result.events || [];
  const registration = events.find((e) => e.eventAction === 'registration');
  const expiration = events.find((e) => e.eventAction === 'expiration');
  const lastChanged = events.find((e) => e.eventAction === 'last changed');
  return {
    domain: result.ldhName || domain,
    status: result.status,
    registered: registration && registration.eventDate,
    expires: expiration && expiration.eventDate,
    lastChanged: lastChanged && lastChanged.eventDate,
    nameservers: (result.nameservers || []).map((n) => n.ldhName),
  };
}

// --- QR tools (goqr.me, free & keyless) -----------------------------------
function qrGenerateUrl(data, size = 300) {
  return `https://api.qrserver.com/v1/create-qr-code/?size=${size}x${size}&data=${encodeURIComponent(data)}`;
}

async function qrDecode(imageUrl) {
  const result = await httpRequest(`https://api.qrserver.com/v1/read-qr-code/?fileurl=${encodeURIComponent(imageUrl)}`);
  const first = Array.isArray(result) ? result[0] : null;
  const symbol = first && first.symbol && first.symbol[0];
  if (!symbol || symbol.error) throw new Error((symbol && symbol.error) || 'Could not decode a QR code from that image URL.');
  return { data: symbol.data };
}

// --- CyberCheck360 URL sandbox (free plan, API key) -----------------------
async function cyberCheck360(apiKey, url) {
  if (!apiKey) throw new Error('CyberCheck360 requires a free-plan API key (cybercheck360.com).');
  return httpRequest(`https://api.cybercheck360.com/v1/search/url?url=${encodeURIComponent(url)}`, {
    headers: { 'X-API-KEY': apiKey },
  });
}

module.exports = {
  virusTotal,
  abuseIpDb,
  urlscanSearch,
  urlscanSubmit,
  apivoidIpReputation,
  hibpBreachedAccount,
  hibpPwnedPassword,
  whoisLookup,
  qrGenerateUrl,
  qrDecode,
  cyberCheck360,
};
