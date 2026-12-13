// Superwall's webhooks need a publicly reachable HTTPS endpoint, which this
// local-first, offline-capable app cannot host on the user's behalf. Instead,
// this accepts an event payload pasted from Superwall's dashboard (Settings ->
// Webhooks -> "Send test event", or copied out of a receiving endpoint's own
// logs) and turns it into Syscan SIEM log entries - genuine ingestion of real
// Superwall event data, without pretending to run a server it can't host.

const ESCALATE_EVENTS = new Set(['subscription_fail', 'transaction_fail', 'transaction_abandon', 'freeTrial_transaction_fail']);

function severityFor(eventName) {
  if (ESCALATE_EVENTS.has(eventName)) return 'medium';
  return 'info';
}

function describeEvent(evt) {
  const name = evt.name || evt.event || evt.type || 'superwall_event';
  const appUserId = evt.app_user_id || evt.appUserId || evt.user_id || 'unknown user';
  const product = evt.product_id || evt.productId || '';
  return { name, message: `${name} - ${appUserId}${product ? ` (${product})` : ''}` };
}

// text is pasted JSON: either a single event object, an array of events, or
// a wrapped `{ events: [...] }` payload (the shapes Superwall's webhook docs
// show).
function parsePastedEvents(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw new Error('That is not valid JSON.');
  }
  const events = Array.isArray(parsed) ? parsed : Array.isArray(parsed.events) ? parsed.events : [parsed];
  if (!events.length) throw new Error('No events found in that payload.');
  return events.map((evt) => {
    const { name, message } = describeEvent(evt);
    return { severity: severityFor(name), message, raw: evt };
  });
}

module.exports = { parsePastedEvents };
