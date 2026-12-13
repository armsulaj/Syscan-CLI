const fs = require('fs');
const path = require('path');

// Stores integration credentials encrypted at rest using Electron's safeStorage
// (OS-backed: DPAPI on Windows), falling back to base64 only if encryption is
// unavailable on the host. Secrets are never sent to the renderer in plain text.
class Vault {
  constructor(filePath, safeStorage) {
    this.filePath = filePath;
    this.safeStorage = safeStorage;
  }

  _loadRaw() {
    try {
      return JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
    } catch (e) {
      return {};
    }
  }

  _saveRaw(data) {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(data, null, 2), 'utf8');
  }

  isEncryptionAvailable() {
    try {
      return this.safeStorage.isEncryptionAvailable();
    } catch (e) {
      return false;
    }
  }

  _encrypt(value) {
    if (this.isEncryptionAvailable()) {
      return this.safeStorage.encryptString(String(value)).toString('base64');
    }
    return Buffer.from(String(value), 'utf8').toString('base64');
  }

  _decrypt(value) {
    const buf = Buffer.from(value, 'base64');
    if (this.isEncryptionAvailable()) {
      try {
        return this.safeStorage.decryptString(buf);
      } catch (e) {
        return null;
      }
    }
    return buf.toString('utf8');
  }

  // secrets: plain object of string values to encrypt, e.g. { apiKey, serviceAccountJson }
  // meta: non-secret fields stored as-is, e.g. { type: 'vercel', label: 'Prod project' }
  upsertConnection(id, { secrets = {}, meta = {} } = {}) {
    const all = this._loadRaw();
    const existing = all[id] || {};
    const encryptedSecrets = { ...(existing.secrets || {}) };
    for (const [key, value] of Object.entries(secrets)) {
      if (value === undefined) continue;
      encryptedSecrets[key] = value === null ? undefined : this._encrypt(value);
    }
    all[id] = {
      ...existing,
      ...meta,
      id,
      secrets: encryptedSecrets,
      updatedAt: Date.now(),
      createdAt: existing.createdAt || Date.now(),
    };
    this._saveRaw(all);
    return this.getConnectionMeta(id);
  }

  getConnectionSecrets(id) {
    const record = this._loadRaw()[id];
    if (!record) return null;
    const decrypted = {};
    for (const [key, value] of Object.entries(record.secrets || {})) {
      if (!value) continue;
      decrypted[key] = this._decrypt(value);
    }
    return decrypted;
  }

  getConnectionMeta(id) {
    const record = this._loadRaw()[id];
    if (!record) return null;
    const { secrets, ...meta } = record;
    return { ...meta, configured: Object.values(secrets || {}).some(Boolean) };
  }

  listConnections() {
    const all = this._loadRaw();
    return Object.keys(all).map((id) => this.getConnectionMeta(id));
  }

  deleteConnection(id) {
    const all = this._loadRaw();
    if (!(id in all)) return false;
    delete all[id];
    this._saveRaw(all);
    return true;
  }
}

module.exports = { Vault };
