const https = require('https');

// "Public Threat Intel" — free, keyless feeds only. No account, no webhook
// setup: these are either public search APIs or published feed files.
function httpGetJson(url, extraHeaders = {}, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request(
      { hostname: u.hostname, path: u.pathname + u.search, method: 'GET', headers: { 'User-Agent': 'Syscan-SIEM/2.1.0', Accept: 'application/json', ...extraHeaders }, timeout: 15000 },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
          res.resume();
          resolve(httpGetJson(new URL(res.headers.location, u).toString(), extraHeaders, redirectsLeft - 1));
          return;
        }
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            reject(new Error(`${u.hostname} returned HTTP ${res.statusCode}`));
            return;
          }
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(new Error(`Could not parse response from ${u.hostname}`));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`Request to ${u.hostname} timed out`)));
    req.end();
  });
}

function httpGetText(url, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request({ hostname: u.hostname, path: u.pathname + u.search, method: 'GET', headers: { 'User-Agent': 'Syscan-SIEM/2.1.0', Accept: 'application/rss+xml, application/xml, text/xml' }, timeout: 15000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
        res.resume();
        resolve(httpGetText(new URL(res.headers.location, u).toString(), redirectsLeft - 1));
        return;
      }
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => res.statusCode >= 400 ? reject(new Error(`${u.hostname} returned HTTP ${res.statusCode}`)) : resolve(data));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`Request to ${u.hostname} timed out`)));
    req.end();
  });
}

function xmlValue(xml, tag) {
  const match = xml.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'i'));
  if (!match) return '';
  return match[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').trim()
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([\da-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'");
}

async function theHackerNews(limit = 30) {
  const xml = await httpGetText('https://thehackernews.com/feeds/posts/default?alt=rss');
  return [...xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)].slice(0, limit).map((m) => ({
    title: xmlValue(m[1], 'title'),
    url: xmlValue(m[1], 'link'),
    createdAt: xmlValue(m[1], 'pubDate'),
  })).filter((item) => item.title && item.url);
}

// CISA Known Exploited Vulnerabilities catalog (published JSON feed, free & keyless)
async function cisaKev(limit = 20) {
  const result = await httpGetJson('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
  return (result.vulnerabilities || [])
    .slice()
    .sort((a, b) => new Date(b.dateAdded) - new Date(a.dateAdded))
    .slice(0, limit)
    .map((v) => ({
      cveID: v.cveID,
      vendorProject: v.vendorProject,
      product: v.product,
      vulnerabilityName: v.vulnerabilityName,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate,
      ransomwareUse: v.knownRansomwareCampaignUse,
      title: `${v.cveID} — ${v.vulnerabilityName}`,
      url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    }));
}

// Geopolitical news (GDELT DOC 2.0 API). Free & fully keyless, but GDELT
// itself asks callers to stay under one request every 5 seconds per IP.
async function gdeltGeopolitics(limit = 20) {
  const query = encodeURIComponent('(geopolitics OR sanctions OR "national security" OR diplomacy OR "armed conflict") sourcelang:english');
  const result = await httpGetJson(`https://api.gdeltproject.org/api/v2/doc/doc?query=${query}&mode=artlist&maxrecords=${limit}&format=json&sort=datedesc`);
  return (result.articles || []).map((a) => ({
    title: a.title,
    url: a.url,
    domain: a.domain,
    sourcecountry: a.sourcecountry,
    seendate: a.seendate,
  }));
}

module.exports = { theHackerNews, cisaKev, gdeltGeopolitics };
