const https = require('https');

function request(pathAndQuery) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      { hostname: 'api.steampowered.com', path: pathAndQuery, method: 'GET', timeout: 15000 },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          if (res.statusCode >= 400) {
            reject(new Error(`Steam API returned HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
            return;
          }
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(new Error('Could not parse Steam API response.'));
          }
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('Request to Steam timed out')));
    req.end();
  });
}

async function testConnection(apiKey) {
  // Validates the key without requiring a target SteamID.
  const result = await request(`/ISteamWebAPIUtil/GetSupportedAPIList/v1/?key=${encodeURIComponent(apiKey)}`);
  if (!result || !result.apilist) throw new Error('Invalid Steam Web API key.');
  return { ok: true };
}

function parseSteamIds(raw) {
  return String(raw || '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => /^\d{17}$/.test(s));
}

async function pullBanStatus(apiKey, steamIdsRaw) {
  const steamids = parseSteamIds(steamIdsRaw);
  if (!steamids.length) throw new Error('Provide at least one 17-digit SteamID64.');

  const [bansResult, summariesResult] = await Promise.all([
    request(`/ISteamUser/GetPlayerBans/v1/?key=${encodeURIComponent(apiKey)}&steamids=${steamids.join(',')}`),
    request(`/ISteamUser/GetPlayerSummaries/v2/?key=${encodeURIComponent(apiKey)}&steamids=${steamids.join(',')}`).catch(() => null),
  ]);

  const names = {};
  if (summariesResult && summariesResult.response && summariesResult.response.players) {
    for (const p of summariesResult.response.players) names[p.steamid] = p.personaname;
  }

  const players = (bansResult && bansResult.players) || [];
  return players.map((p) => ({
    steamId: p.SteamId,
    name: names[p.SteamId] || p.SteamId,
    vacBanned: !!p.VACBanned,
    numberOfVACBans: p.NumberOfVACBans || 0,
    numberOfGameBans: p.NumberOfGameBans || 0,
    communityBanned: !!p.CommunityBanned,
    economyBan: p.EconomyBan && p.EconomyBan !== 'none' ? p.EconomyBan : null,
    daysSinceLastBan: p.DaysSinceLastBan || 0,
  }));
}

module.exports = { testConnection, pullBanStatus, parseSteamIds };
