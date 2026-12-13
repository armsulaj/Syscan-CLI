const tls = require('tls');

// Minimal RFC 3501 IMAP client - just enough to log in, select INBOX, find
// messages newer than a remembered UID high-water mark, and read their
// headers. No external dependency, matching the rest of this app's
// integrations (raw protocol calls instead of a heavy SDK).

const PRESETS = {
  gmail: { host: 'imap.gmail.com', port: 993 },
  outlook: { host: 'outlook.office365.com', port: 993 },
};

function quote(str) {
  return `"${String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

class ImapConnection {
  constructor(host, port) {
    this.host = host;
    this.port = port;
    this.tagCounter = 0;
    this.buffer = Buffer.alloc(0);
    this.currentLineParts = [];
    this.awaitingLiteralBytes = 0;
    this.greeted = false;
    this.pending = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const onError = (e) => {
        if (!this.greeted) reject(e);
      };
      this.socket = tls.connect({ host: this.host, port: this.port, servername: this.host, timeout: 15000 }, () => {});
      this.socket.once('error', onError);
      this.socket.once('timeout', () => onError(new Error('Connection to mail server timed out')));
      this.socket.on('data', (chunk) => this._onData(chunk));
      this._greetingResolve = resolve;
    });
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    this._processBuffer();
  }

  _processBuffer() {
    for (;;) {
      if (this.awaitingLiteralBytes > 0) {
        if (this.buffer.length < this.awaitingLiteralBytes) return;
        this.currentLineParts.push(this.buffer.slice(0, this.awaitingLiteralBytes));
        this.buffer = this.buffer.slice(this.awaitingLiteralBytes);
        this.awaitingLiteralBytes = 0;
        continue;
      }
      const idx = this.buffer.indexOf('\r\n');
      if (idx === -1) return;
      const lineBuf = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 2);
      const text = lineBuf.toString('latin1');
      const litMatch = text.match(/\{(\d+)\}$/);
      if (litMatch) {
        this.currentLineParts.push(Buffer.from(text.slice(0, text.length - litMatch[0].length), 'latin1'));
        this.awaitingLiteralBytes = parseInt(litMatch[1], 10);
        continue;
      }
      this.currentLineParts.push(Buffer.from(text, 'latin1'));
      const fullLine = Buffer.concat(this.currentLineParts).toString('latin1');
      this.currentLineParts = [];
      this._handleLine(fullLine);
    }
  }

  _handleLine(line) {
    if (!this.greeted) {
      if (line.startsWith('* ')) {
        this.greeted = true;
        this._greetingResolve();
      }
      return;
    }
    if (this.pending && line.startsWith(this.pending.tag + ' ')) {
      const rest = line.slice(this.pending.tag.length + 1);
      const status = rest.split(' ')[0];
      const p = this.pending;
      this.pending = null;
      if (status === 'OK') p.resolve({ status, text: rest, untagged: p.untagged });
      else p.reject(new Error(`IMAP command failed: ${rest}`));
      return;
    }
    if (this.pending) this.pending.untagged.push(line);
  }

  command(cmd) {
    return new Promise((resolve, reject) => {
      const tag = `A${++this.tagCounter}`;
      this.pending = { tag, resolve, reject, untagged: [] };
      this.socket.write(`${tag} ${cmd}\r\n`);
    });
  }

  async login(user, pass) {
    await this.command(`LOGIN ${quote(user)} ${quote(pass)}`);
  }

  async selectInbox() {
    const result = await this.command('SELECT INBOX');
    let uidNext = null;
    for (const line of result.untagged) {
      const m = line.match(/UIDNEXT (\d+)/i);
      if (m) uidNext = parseInt(m[1], 10);
    }
    return { uidNext };
  }

  async searchUidsAbove(lastUid) {
    const result = await this.command(`UID SEARCH UID ${lastUid + 1}:*`);
    const searchLine = result.untagged.find((l) => l.startsWith('* SEARCH'));
    if (!searchLine) return [];
    return searchLine
      .replace('* SEARCH', '')
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map(Number)
      .filter((uid) => uid > lastUid);
  }

  async fetchHeaders(uids) {
    if (!uids.length) return [];
    const result = await this.command(
      `UID FETCH ${uids.join(',')} (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])`
    );
    const messages = [];
    for (const line of result.untagged) {
      if (!/FETCH/.test(line)) continue;
      const uidM = line.match(/UID (\d+)/);
      const fromM = line.match(/From:\s*([^\r\n]*)/i);
      const subjM = line.match(/Subject:\s*([^\r\n]*)/i);
      const dateM = line.match(/Date:\s*([^\r\n]*)/i);
      messages.push({
        uid: uidM ? parseInt(uidM[1], 10) : null,
        from: decodeMimeWords((fromM && fromM[1].trim()) || ''),
        subject: decodeMimeWords((subjM && subjM[1].trim()) || '(no subject)'),
        date: (dateM && dateM[1].trim()) || '',
      });
    }
    return messages;
  }

  async logout() {
    try {
      await this.command('LOGOUT');
    } catch (e) {
      /* ignore */
    }
    this.socket.end();
  }
}

// Decodes RFC 2047 encoded-word subjects/names (e.g. "=?UTF-8?B?....?=").
function decodeMimeWords(str) {
  return str.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset, enc, text) => {
    try {
      if (enc.toUpperCase() === 'B') return Buffer.from(text, 'base64').toString('utf8');
      return text.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
    } catch (e) {
      return text;
    }
  });
}

function resolveHostPort(config) {
  const preset = PRESETS[config.provider];
  return preset || { host: config.host, port: Number(config.port) || 993 };
}

async function testConnection(config) {
  const { host, port } = resolveHostPort(config);
  const conn = new ImapConnection(host, port);
  try {
    await conn.connect();
    await conn.login(config.user, config.pass);
    await conn.selectInbox();
    return { ok: true };
  } finally {
    await conn.logout();
  }
}

// lastUid === null means "never pulled before": establishes a baseline
// (current UIDNEXT) and reports zero new messages, rather than dumping the
// entire mailbox history as alerts on first connect.
async function pullNewMessages(config, lastUid) {
  const { host, port } = resolveHostPort(config);
  const conn = new ImapConnection(host, port);
  try {
    await conn.connect();
    await conn.login(config.user, config.pass);
    const { uidNext } = await conn.selectInbox();
    if (lastUid === null || lastUid === undefined) {
      return { messages: [], newLastUid: Math.max(0, (uidNext || 1) - 1) };
    }
    const uids = await conn.searchUidsAbove(lastUid);
    if (!uids.length) return { messages: [], newLastUid: lastUid };
    const messages = await conn.fetchHeaders(uids);
    const newLastUid = Math.max(lastUid, ...uids);
    return { messages, newLastUid };
  } finally {
    await conn.logout();
  }
}

module.exports = { testConnection, pullNewMessages, PRESETS };
