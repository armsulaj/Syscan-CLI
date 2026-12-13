const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

class Collection {
  constructor(filePath) {
    this.filePath = filePath;
    this._cache = null;
  }

  _load() {
    if (this._cache) return this._cache;
    try {
      this._cache = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      if (!Array.isArray(this._cache)) this._cache = [];
    } catch (e) {
      this._cache = [];
    }
    return this._cache;
  }

  _save() {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this._cache, null, 2), 'utf8');
  }

  all() {
    return [...this._load()].sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  }

  get(id) {
    return this._load().find((x) => x.id === id) || null;
  }

  insert(item) {
    const items = this._load();
    const now = Date.now();
    const record = { id: crypto.randomUUID(), createdAt: now, updatedAt: now, ...item };
    items.push(record);
    this._save();
    return record;
  }

  update(id, patch) {
    const items = this._load();
    const idx = items.findIndex((x) => x.id === id);
    if (idx === -1) return null;
    items[idx] = { ...items[idx], ...patch, id, updatedAt: Date.now() };
    this._save();
    return items[idx];
  }

  remove(id) {
    const items = this._load();
    const idx = items.findIndex((x) => x.id === id);
    if (idx === -1) return false;
    items.splice(idx, 1);
    this._save();
    return true;
  }

  removeWhere(predicate) {
    const items = this._load();
    const kept = items.filter((x) => !predicate(x));
    const removedCount = items.length - kept.length;
    this._cache = kept;
    if (removedCount > 0) this._save();
    return removedCount;
  }
}

function sweepRetention(collection, retentionMs = RETENTION_MS) {
  const cutoff = Date.now() - retentionMs;
  return collection.removeWhere((item) => !item.saved && (item.createdAt || 0) < cutoff);
}

module.exports = { Collection, sweepRetention, RETENTION_MS };
