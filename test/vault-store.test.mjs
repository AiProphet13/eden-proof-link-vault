// Tests for vault-store.mjs. Run from the repo root:  node --test
// Everything happens in a temp folder that is removed at the end.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { VaultStore, contentHash, sha256 } from '../vault-store.mjs';

const MODULE_URL = pathToFileURL(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'vault-store.mjs')).href;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-store-tests-'));
const dir = () => fs.mkdtempSync(path.join(TMP, 'v-'));
test.after(() => fs.rmSync(TMP, { recursive: true, force: true }));
const listing = (d) => fs.readdirSync(d, { recursive: true }).filter((f) => fs.statSync(path.join(d, f)).isFile()).sort();
const rawSha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const objectFile = (d, hash) => path.join(d, hash.slice(0, 2), hash.slice(2) + '.json');
const bytesFile = (d, hash) => path.join(d, hash.slice(0, 2), hash.slice(2) + '.bin');

const VALUES = [{ a: 1, b: [2, 3], c: { z: null, y: 'ü 漢 🜲' } }, 'just text', 42, [], {}, { nested: { deep: { deeper: [true, false, 1.5] } } }];

test('the key of an object is the sha256 of its canonical JSON (sorted keys), whatever the property order', () => {
  assert.equal(contentHash({ b: 1, a: 2 }), rawSha('{"a":2,"b":1}'));
  assert.equal(contentHash({ a: 2, b: 1 }), rawSha('{"a":2,"b":1}'));
  assert.equal(contentHash({ o: { y: [{ d: 1, c: 2 }], x: null } }), rawSha('{"o":{"x":null,"y":[{"c":2,"d":1}]}}'));
  assert.equal(contentHash('just text'), rawSha('"just text"'));
  assert.equal(contentHash([]), rawSha('[]'));
  assert.equal(sha256(Buffer.from('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('API shapes: put returns {hash, deduped}, get returns the value, has and count agree, files are named by the key', () => {
  const d = dir();
  const store = new VaultStore(d);
  for (const v of VALUES) {
    const key = contentHash(v);
    assert.equal(store.has(key), false);
    assert.equal(store.get(key), null);
    assert.deepEqual(store.put(v), { hash: key, deduped: false });
    assert.deepEqual(store.put(v), { hash: key, deduped: true });
    assert.deepEqual(store.get(key), v);
    assert.equal(store.has(key), true);
    assert.equal(fs.readFileSync(objectFile(d, key), 'utf8'), JSON.stringify(v, null, 2));
  }
  assert.equal(store.count(), VALUES.length);
  assert.equal(store.countBytes(), 0);
  assert.deepEqual(store.put({ b: 2, a: 1 }), { hash: contentHash({ a: 1, b: 2 }), deduped: false });
  assert.deepEqual(store.put({ a: 1, b: 2 }), { hash: contentHash({ a: 1, b: 2 }), deduped: true }, 'property order does not matter');
});

test('data written by the original, unhardened store layout (key = sha256 of canonical JSON, pretty-printed file) reads fine', () => {
  const d = dir();
  const store = new VaultStore(d);
  for (const v of VALUES) {
    const key = contentHash(v);
    fs.mkdirSync(path.dirname(objectFile(d, key)), { recursive: true });
    fs.writeFileSync(objectFile(d, key), JSON.stringify(v, null, 2));
    assert.deepEqual(store.get(key), v);
    assert.deepEqual(store.put(v), { hash: key, deduped: true }, 'an intact legacy file counts as stored');
  }
  // the same content with another key order or compact layout on disk is still the same object
  const v = { a: 1, b: { c: 2, d: 3 } };
  const key = contentHash(v);
  fs.mkdirSync(path.dirname(objectFile(d, key)), { recursive: true });
  fs.writeFileSync(objectFile(d, key), '{"b":{"d":3,"c":2},"a":1}');
  assert.deepEqual(store.get(key), v);
  assert.deepEqual(store.put(v), { hash: key, deduped: true });
});

test('a half-written file is not "already stored": put() repairs it', () => {
  const d = dir();
  const store = new VaultStore(d);
  const v = { big: 'x'.repeat(5000) };
  const hash = contentHash(v);
  fs.mkdirSync(path.dirname(objectFile(d, hash)), { recursive: true });
  fs.writeFileSync(objectFile(d, hash), JSON.stringify(v, null, 2).slice(0, 100));       // what a crash mid-write leaves
  assert.throws(() => store.get(hash));
  assert.deepEqual(store.put(v), { hash, deduped: false, repaired: true });
  assert.deepEqual(store.get(hash), v);
  assert.deepEqual(store.put(v), { hash, deduped: true });
});

test('get() re-hashes: an object file edited into other valid JSON throws, and put() repairs it', () => {
  const d = dir();
  const store = new VaultStore(d);
  const v = { kind: 'thing', amount: 5 };
  const hash = store.put(v).hash;
  fs.writeFileSync(objectFile(d, hash), JSON.stringify({ kind: 'thing', amount: 6 }, null, 2));      // valid JSON, wrong content
  assert.throws(() => store.get(hash), /store corruption/);
  assert.equal(store.has(hash), true, 'has() only tests existence');
  fs.writeFileSync(objectFile(d, hash), 'null');
  assert.throws(() => store.get(hash), /store corruption/);
  fs.writeFileSync(objectFile(d, hash), '{"kind":"thing"');                                            // not JSON at all
  assert.throws(() => store.get(hash));
  fs.writeFileSync(objectFile(d, hash), JSON.stringify({ kind: 'thing', amount: 6 }));
  assert.deepEqual(store.put(v), { hash, deduped: false, repaired: true });
  assert.deepEqual(store.get(hash), v);
  // a file that is another object's file moved under the wrong name
  const other = store.put({ other: true }).hash;
  fs.copyFileSync(objectFile(d, other), objectFile(d, hash));
  assert.throws(() => store.get(hash), /store corruption/);
  assert.deepEqual(store.get(other), { other: true });
});

test('documented limit: values must be plain JSON data; a value that JSON turns into something else cannot be read back', () => {
  const store = new VaultStore(dir());
  const { hash } = store.put({ when: new Date(0) });       // keyed as {"when":{}}, but the file holds an ISO string
  assert.throws(() => store.get(hash), /store corruption/);
});

test('a failure while writing leaves no object and no temp file; the next put works', () => {
  for (const broken of ['fsyncSync', 'renameSync']) {
    const d = dir();
    const store = new VaultStore(d);
    const real = fs[broken];
    fs[broken] = () => { throw Object.assign(new Error('power cut'), { code: 'EIO' }); };
    try {
      assert.throws(() => store.put({ n: 1 }), /power cut/);
      assert.throws(() => store.putBytes(Buffer.from('abc')), /power cut/);
    } finally { fs[broken] = real; }
    assert.deepEqual(listing(d), [], `${broken}: nothing may be left behind`);
    assert.equal(store.put({ n: 1 }).deduped, false);
    assert.deepEqual(store.get(contentHash({ n: 1 })), { n: 1 });
  }
});

test('a failed rename is fine only if another writer already stored exactly these bytes', () => {
  const real = fs.renameSync;
  const failing = () => { throw Object.assign(new Error('rename lost the race'), { code: 'EPERM' }); };
  const bytes = Buffer.from('some raw bytes');
  const hash = rawSha(bytes);
  // the target holds other content (a broken file): the failure must surface and no temp file may stay behind
  const d1 = dir();
  const s1 = new VaultStore(d1);
  fs.mkdirSync(path.dirname(bytesFile(d1, hash)), { recursive: true });
  fs.writeFileSync(bytesFile(d1, hash), 'broken');
  fs.renameSync = failing;
  try { assert.throws(() => s1.putBytes(bytes), /rename lost the race/); } finally { fs.renameSync = real; }
  assert.deepEqual(listing(d1), [path.join(hash.slice(0, 2), hash.slice(2) + '.bin')]);
  assert.equal(fs.readFileSync(bytesFile(d1, hash), 'utf8'), 'broken');
  // the other writer finished the same bytes first: no error, no temp file
  const d2 = dir();
  const s2 = new VaultStore(d2);
  fs.renameSync = () => {
    fs.mkdirSync(path.dirname(bytesFile(d2, hash)), { recursive: true });
    fs.writeFileSync(bytesFile(d2, hash), bytes);
    throw Object.assign(new Error('rename lost the race'), { code: 'EPERM' });
  };
  try { assert.deepEqual(s2.putBytes(bytes), { hash, deduped: false }); } finally { fs.renameSync = real; }
  assert.deepEqual(listing(d2), [path.join(hash.slice(0, 2), hash.slice(2) + '.bin')]);
  assert.ok(s2.getBytes(hash).equals(bytes));
});

test('hostile keys: only 64 lowercase hex digits name anything', () => {
  const d = dir();
  const store = new VaultStore(d);
  const good = store.put({ ok: true }).hash;
  fs.writeFileSync(path.join(d, 'outside.json'), '{"outside":true}');
  const hostile = ['../../elsewhere', '../outside', '..\\outside', 'D:\\other\\file.txt', '\\\\server\\share\\x', '/etc/passwd', `${good.slice(0, 2)}/../${good.slice(2)}`,
    good.toUpperCase(), good.slice(1), good + '0', good + '\0', 'g'.repeat(64), '', ' ', 'x'.repeat(5000), null, undefined, 7, {}, [good], { toString: () => good }];
  for (const bad of hostile) {
    const label = String(bad).slice(0, 20);
    assert.throws(() => store._pathFor(bad), TypeError, `_pathFor(${label})`);
    assert.equal(store.get(bad), null, `get(${label})`);
    assert.equal(store.has(bad), false, `has(${label})`);
    assert.equal(store.getBytes(bad), null, `getBytes(${label})`);
    assert.equal(store.hasBytes(bad), false, `hasBytes(${label})`);
  }
  assert.throws(() => store._pathFor('a'.repeat(63) + 'A'), TypeError);
  assert.equal(store._pathFor('ab'.repeat(32)), path.join(d, 'ab', 'ab'.repeat(31) + '.json'));
  assert.equal(store.get(good) !== null, true);
});

test('raw bytes are named by their own sha256, checked on every read, and counted apart from objects', () => {
  const d = dir();
  const store = new VaultStore(d);
  const bytes = Buffer.from('def f(x):\n    return x\n', 'utf8');
  const { hash, deduped } = store.putBytes(bytes);
  assert.equal(hash, rawSha(bytes));
  assert.equal(deduped, false);
  assert.equal(store.putBytes(Buffer.from(bytes)).deduped, true);
  assert.ok(store.getBytes(hash).equals(bytes));
  assert.equal(store.hasBytes(hash), true);
  assert.equal(fs.existsSync(bytesFile(d, hash)), true);
  store.put({ an: 'object' });
  assert.equal(store.countBytes(), 1);
  assert.equal(store.count(), 1);
  fs.writeFileSync(path.join(d, hash.slice(0, 2), '.tmp-left-over'), 'junk');
  assert.equal(store.countBytes(), 1, 'a leftover temp file is not counted');
  fs.appendFileSync(bytesFile(d, hash), ' ');
  assert.throws(() => store.getBytes(hash), /corruption/);
  assert.deepEqual(store.putBytes(bytes), { hash, deduped: false, repaired: true });
  assert.ok(store.getBytes(hash).equals(bytes));
  assert.throws(() => store.putBytes('a string'), TypeError);
  assert.deepEqual(store.putBytes(Buffer.alloc(0)), { hash: rawSha(''), deduped: false });
});

// ---- crash safety: kill a writer process at several moments ----

const WRITER = `
const [mod, dirPath, tag] = process.argv.slice(1);
const { VaultStore } = await import(mod);
const store = new VaultStore(dirPath);
const pad = 'abcdefghij'.repeat(30000);
console.log('ready');
for (let i = 0; ; i++) {
  store.put({ i, tag, pad: pad + i });
  store.putBytes(Buffer.from(pad + i + tag));
  console.log('done ' + i);
}
`;

const CONTENDER = `
const [mod, dirPath, startAt] = process.argv.slice(1);
const { VaultStore } = await import(mod);
const store = new VaultStore(dirPath);
const value = { shared: 'z'.repeat(400000) };
const bytes = Buffer.from('q'.repeat(400000));
while (Date.now() < Number(startAt)) { /* start together */ }
for (let i = 0; i < 40; i++) { store.put(value); store.putBytes(bytes); }
`;

function runChild(source, args, killAfterMs = null) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', source, ...args], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let out = '', err = '', killed = false;
    child.stdout.on('data', (b) => {
      out += b;
      if (killAfterMs !== null && !killed && out.includes('ready')) {
        killed = true;
        setTimeout(() => child.kill('SIGKILL'), killAfterMs);
      }
    });
    child.stderr.on('data', (b) => { err += b; });
    child.on('error', reject);
    child.on('close', (code, signal) => resolve({ code, signal, out, err }));
  });
}

// Every object and byte file in the store must be complete and match its name. Temp files may be left over.
function audit(d) {
  const result = { objects: 0, bytes: 0, temps: 0, bad: [] };
  for (const shard of fs.readdirSync(d)) {
    if (!/^[0-9a-f]{2}$/.test(shard)) { result.bad.push(shard); continue; }
    for (const name of fs.readdirSync(path.join(d, shard))) {
      const file = path.join(d, shard, name);
      const key = shard + name.slice(0, 62);
      if (name.startsWith('.tmp-')) { result.temps++; continue; }
      if (/^[0-9a-f]{62}\.json$/.test(name)) {
        try {
          if (contentHash(JSON.parse(fs.readFileSync(file, 'utf8'))) === key) result.objects++; else result.bad.push(file);
        } catch { result.bad.push(file); }
      } else if (/^[0-9a-f]{62}\.bin$/.test(name)) {
        if (rawSha(fs.readFileSync(file)) === key) result.bytes++; else result.bad.push(file);
      } else result.bad.push(file);
    }
  }
  return result;
}

test('a writer killed with SIGKILL at several moments never leaves a torn object', async () => {
  const d = dir();
  const delays = [0, 5, 15, 30, 50, 80, 120, 180, 260, 400];
  let completed = 0;
  for (const [n, delay] of delays.entries()) {
    const r = await runChild(WRITER, [MODULE_URL, d, `k${n}`], delay);
    assert.notEqual(r.code, 0, 'the writer must have been killed, not finished');
    const a = audit(d);
    assert.deepEqual(a.bad, [], `kill after ${delay} ms left a damaged file`);
    completed = a.objects + a.bytes;
    const store = new VaultStore(d);
    assert.equal(store.count(), a.objects);
    assert.equal(store.countBytes(), a.bytes);
  }
  assert.ok(completed > 0, 'at least some writes finished between the kills');
  // the store is still fully usable afterwards, and re-putting what was interrupted works
  const store = new VaultStore(d);
  const pad = 'abcdefghij'.repeat(30000);
  for (let i = 0; i < 3; i++) {
    const v = { i, tag: 'k0', pad: pad + i };
    const { hash } = store.put(v);
    assert.deepEqual(store.get(hash), v);
  }
  assert.deepEqual(audit(d).bad, []);
});

test('concurrent writers on one key: no errors, one valid object, no leftover temp files', async () => {
  const d = dir();
  const startAt = String(Date.now() + 700);
  const runs = await Promise.all([1, 2, 3, 4].map(() => runChild(CONTENDER, [MODULE_URL, d, startAt])));
  for (const r of runs) assert.deepEqual({ code: r.code, err: r.err.trim() }, { code: 0, err: '' });
  const a = audit(d);
  assert.deepEqual(a, { objects: 1, bytes: 1, temps: 0, bad: [] });
  const store = new VaultStore(d);
  assert.equal(store.get(contentHash({ shared: 'z'.repeat(400000) })).shared.length, 400000);
  assert.ok(store.getBytes(rawSha(Buffer.from('q'.repeat(400000)))).length === 400000);
});
