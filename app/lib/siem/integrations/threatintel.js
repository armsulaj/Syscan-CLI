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

function httpGetText(url, redirectsLeft = 5, allowedRedirectHosts = null) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request({ hostname: u.hostname, path: u.pathname + u.search, method: 'GET', headers: { 'User-Agent': 'Syscan-SIEM/2.1.0', Accept: 'application/rss+xml, application/xml, text/xml' }, timeout: 15000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
        res.resume();
        const next = new URL(res.headers.location, u);
        if (allowedRedirectHosts && (next.protocol !== 'https:' || !allowedRedirectHosts.includes(next.hostname))) return reject(new Error('The article redirected outside the allowed Public Threat Intel hosts.'));
        resolve(httpGetText(next.toString(), redirectsLeft - 1, allowedRedirectHosts));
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

async function fetchArticleText(url) {
  const parsed = new URL(String(url || ''));
  if (parsed.protocol !== 'https:' || !['thehackernews.com', 'www.thehackernews.com', 'nvd.nist.gov', 'www.cisa.gov', 'cisa.gov'].includes(parsed.hostname)) throw new Error('Only HTTPS articles from The Hacker News, NVD, or CISA can be imported from Public Threat Intel.');
  const allowedHosts = ['thehackernews.com', 'www.thehackernews.com', 'nvd.nist.gov', 'www.cisa.gov', 'cisa.gov'];
  const html = await httpGetText(parsed.toString(), 5, allowedHosts);
  const text = html.replace(/<(script|style|noscript)[^>]*>[\s\S]*?<\/\1>/gi, ' ').replace(/<\/(p|div|h[1-6]|li|article|section|br)[^>]*>/gi, '\n').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/\s+/g, ' ').trim();
  if (!text) throw new Error('The article did not contain extractable text.');
  return text.slice(0, 50000);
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

async function nvdSearch(query, limit = 20) {
  const value = String(query || '').trim();
  if (!value) throw new Error('Enter a CVE ID, product, or vulnerability keyword.');
  const params = new URLSearchParams({ resultsPerPage: String(Math.max(1, Math.min(50, Number(limit) || 20))) });
  if (/^CVE-\d{4}-\d+$/i.test(value)) params.set('cveId', value.toUpperCase());
  else params.set('keywordSearch', value.slice(0, 200));
  const result = await httpGetJson(`https://services.nvd.nist.gov/rest/json/cves/2.0?${params.toString()}`);
  return (result.vulnerabilities || []).map(({ cve }) => {
    const metrics = cve.metrics || {};
    const metric = metrics.cvssMetricV40?.[0] || metrics.cvssMetricV31?.[0] || metrics.cvssMetricV30?.[0] || metrics.cvssMetricV2?.[0];
    return {
      cveID: cve.id,
      title: `${cve.id}${metric?.cvssData?.baseSeverity ? ` · ${metric.cvssData.baseSeverity}` : ''}`,
      description: cve.descriptions?.find((item) => item.lang === 'en')?.value || '',
      published: cve.published,
      lastModified: cve.lastModified,
      score: metric?.cvssData?.baseScore ?? null,
      severity: metric?.cvssData?.baseSeverity || metric?.baseSeverity || 'Not scored',
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`,
      references: (cve.references || []).slice(0, 8).map((item) => item.url),
    };
  });
}

async function epssLookup(cveId) {
  const value = String(cveId || '').trim().toUpperCase();
  if (!/^CVE-\d{4}-\d+$/.test(value)) throw new Error('Enter a valid CVE ID (for example, CVE-2024-3094).');
  const result = await httpGetJson(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(value)}`);
  const item = result.data?.[0];
  if (!item) return { cve: value, note: 'No EPSS score is available for this CVE.' };
  return { cve: item.cve, epss: Number(item.epss), percentile: Number(item.percentile), scoreDate: item.date, source: 'FIRST EPSS', sourceUrl: 'https://www.first.org/epss/' };
}

module.exports = { theHackerNews, cisaKev, gdeltGeopolitics, nvdSearch, epssLookup, fetchArticleText };
