const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const BASE_SCORE = { info: 5, low: 20, medium: 48, high: 76, critical: 96 };

/** Explainable local triage policy. It prioritizes review but never closes or suppresses records. */
function evaluateHumanTriage(alert = {}, linkedLogs = []) {
  const severity = String(alert.severity || 'info').toLowerCase();
  const reasons = [];
  let score = BASE_SCORE[severity] ?? BASE_SCORE.low;
  if ((RANK[severity] ?? 1) >= RANK.medium) reasons.push(`${severity} severity meets the human-review policy`);
  const repeats = Math.max(1, Number(alert.count) || 1);
  if (repeats >= 3) {
    score += Math.min(12, Math.round(Math.log2(repeats) * 4));
    reasons.push(`${repeats} correlated occurrences`);
  }
  const text = `${alert.title || ''} ${alert.description || ''}`;
  if (/(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|https?:\/\/|\b[a-f0-9]{32,64}\b)/i.test(text)) {
    score += 8;
    reasons.push('contains a network or file indicator to validate');
  }
  const sources = new Set(linkedLogs.map((log) => log && log.source).filter(Boolean));
  if (sources.size > 1) {
    score += 7;
    reasons.push(`corroborated by ${sources.size} sources`);
  }
  score = Math.max(0, Math.min(100, score));
  const needsHuman = score >= 45;
  const queue = score >= 85 ? 'urgent' : needsHuman ? 'review' : 'monitor';
  if (!reasons.length) reasons.push('low-severity signal; retain for monitoring');
  return { score, queue, needsHuman, reasons, policy: 'local-transparent-v1' };
}

module.exports = { evaluateHumanTriage };
