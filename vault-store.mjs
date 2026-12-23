// vault-store.mjs: a small content-addressed store in plain files, no dependencies.
//
// An object is stored under the sha256 of its canonical JSON (sorted keys); raw bytes under the sha256 of the bytes.
// Features:
//   - writes are atomic: temp file, fsync, rename. A crash can no longer leave a half-written object that later put()
//     calls treat as "already stored";
//   - put() checks an existing file before calling it a duplicate, and rewrites it if it is broken;
//   - get() re-hashes the parsed object and throws if it no longer hashes to its key (getBytes() does the same for bytes);
//   - a hash must be 64 lowercase hex digits (no path tricks); get()/has() answer null/false for anything else;
//   - putBytes()/getBytes(): raw source bytes keyed by sha256 of exactly those bytes, so one source file has one name
//     everywhere (genome id, store key, Lean receipt source_sha256). Bytes live in *.bin, objects in *.json.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const HASH = /^[0-9a-f]{64}$/;
const isHash = (h) => typeof h === 'string' && HASH.test(h);
export const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

function canonicalStringify(value) {
  // Stable key order so identical content always hashes identically,
  // regardless of property insertion order.
  const sorter = (v) => {
    if (Array.isArray(v)) return v.map(sorter);
    if (v && typeof v === 'object') {
      const out = {};
      for (const k of Object.keys(v).sort()) out[k] = sorter(v[k]);
      return out;
    }
    return v;
  };
  return JSON.stringify(sorter(value));
}

export function contentHash(value) {
  return crypto.createHash('sha256').update(canonicalStringify(value)).digest('hex');
}

function readIfThere(p) {
  try { return fs.readFileSync(p); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
}

// Write so that the target is either the complete bytes or not there at all.
function writeAtomic(target, bytes) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const tmp = path.join(path.dirname(target), `.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`);
  try {
    const fd = fs.openSync(tmp, 'wx');
    try {
      fs.writeFileSync(fd, bytes);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, target);
  } catch (e) {
    fs.rmSync(tmp, { force: true });
    const there = readIfThere(target);
    if (!there || !there.equals(bytes)) throw e;      // another writer finished the same bytes first: that is fine
  }
}

export class VaultStore {
  constructor(vaultDir) {
    this.vaultDir = vaultDir;
    fs.mkdirSync(vaultDir, { recursive: true });
  }

  _pathFor(hash, ext = '.json') {
    if (!isHash(hash)) throw new TypeError(`not a sha256 (64 lowercase hex digits): ${String(hash).slice(0, 80)}`);
    return path.join(this.vaultDir, hash.slice(0, 2), hash.slice(2) + ext);
  }

  has(hash) {
    return isHash(hash) && fs.existsSync(this._pathFor(hash));
  }

  // Returns {hash, deduped}. deduped:true means this exact content was
  // already in the vault -- no new write happened. {repaired:true} means a
  // broken file was found under this hash and was rewritten.
  put(value) {
    const hash = contentHash(value);
    const p = this._pathFor(hash);
    const bytes = Buffer.from(JSON.stringify(value, null, 2), 'utf8');
    const there = readIfThere(p);
    if (there) {
      let intact = there.equals(bytes);
      if (!intact) {
        try { intact = contentHash(JSON.parse(there.toString('utf8'))) === hash; } catch { intact = false; }
      }
      if (intact) return { hash, deduped: true };
    }
    writeAtomic(p, bytes);
    return there ? { hash, deduped: false, repaired: true } : { hash, deduped: false };
  }

  get(hash) {
    if (!isHash(hash)) return null;
    const bytes = readIfThere(this._pathFor(hash));
    if (bytes === null) return null;
    const value = JSON.parse(bytes.toString('utf8'));
    if (contentHash(value) !== hash) throw new Error(`store corruption: the object under ${hash} no longer hashes to it`);
    return value;
  }

  // ── Raw bytes: the key is the sha256 of the bytes themselves. ──

  putBytes(bytes) {
    if (!Buffer.isBuffer(bytes)) throw new TypeError('putBytes needs a Buffer');
    const hash = sha256(bytes);
    const p = this._pathFor(hash, '.bin');
    const there = readIfThere(p);
    if (there && sha256(there) === hash) return { hash, deduped: true };
    writeAtomic(p, bytes);
    return there ? { hash, deduped: false, repaired: true } : { hash, deduped: false };
  }

  // Re-hashed on every read: a changed file is an error, never silently returned.
  getBytes(hash) {
    if (!isHash(hash)) return null;
    const bytes = readIfThere(this._pathFor(hash, '.bin'));
    if (bytes === null) return null;
    if (sha256(bytes) !== hash) throw new Error(`store corruption: the bytes under ${hash} no longer hash to it`);
    return bytes;
  }

  hasBytes(hash) {
    return isHash(hash) && fs.existsSync(this._pathFor(hash, '.bin'));
  }

  _countFiles(ext) {
    let n = 0;
    if (!fs.existsSync(this.vaultDir)) return 0;
    const name = new RegExp(`^[0-9a-f]{62}\\${ext}$`);
    for (const shard of fs.readdirSync(this.vaultDir)) {
      const shardPath = path.join(this.vaultDir, shard);
      if (/^[0-9a-f]{2}$/.test(shard) && fs.statSync(shardPath).isDirectory()) {
        n += fs.readdirSync(shardPath).filter((f) => name.test(f)).length;
      }
    }
    return n;
  }

  count() { return this._countFiles('.json'); }

  countBytes() { return this._countFiles('.bin'); }
}
