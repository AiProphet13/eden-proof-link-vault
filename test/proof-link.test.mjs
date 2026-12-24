// Tests for proof-link.mjs. Run from the repo root:  node --test
//
// No real Lean is needed. Each test builds a STUB verifier chamber in a temp folder: a tiny Python script with the same
// command line and exit codes as a real verifier (see README), plus a release manifest file. The stub reads its behaviour from
// the "stub" field of the receipt it is asked to replay, so one stub covers every case. If Python 3 is not on PATH the
// tests that need it are skipped (the others still run).
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkProof } from '../proof-link.mjs';
import { VaultStore, contentHash } from '../vault-store.mjs';

const HERE = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'proof-link-tests-'));
test.after(() => fs.rmSync(TMP, { recursive: true, force: true }));

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const fwd = (p) => p.replaceAll('\\', '/');

function findPython() {
  for (const candidate of ['python3', 'python']) {
    const r = spawnSync(candidate, ['-c', 'import sys; print(sys.version_info[0])'], { encoding: 'utf8', timeout: 30000, windowsHide: true });
    if (!r.error && r.status === 0 && r.stdout.trim() === '3') return candidate;
  }
  return null;
}
const PY = findPython();
const pytest = (name, fn) => (PY ? test(name, fn) : test(name, { skip: 'Python 3 was not found on PATH (tried python3, python)' }, () => {}));

// ---- the stub verifier ----
// usage: verify_receipt.py <chamber> <receipt.json> <module source> <contract.json> --release <file> --release-sha256 <hex> [--require-second-kernel]
// It logs its command line to <chamber>/argv.log, then checks what a real verifier would be handed (the exact source bytes, the
// contract, the pinned release file, a clean interpreter) and finally obeys receipt["stub"]: sleep, print, exit code, agree.
const STUB = `import hashlib, json, os, sys, time
args = sys.argv[1:]
chamber, rec, src, con = args[0], args[1], args[2], args[3]
with open(os.path.join(chamber, 'argv.log'), 'a', encoding='utf-8') as log:
    log.write(json.dumps(args) + '\\n')
if not (sys.flags.isolated and sys.flags.dont_write_bytecode):
    sys.exit(6)
with open(rec, 'rb') as fh:
    receipt = json.loads(fh.read().decode('utf-8'))
stub = receipt.get('stub', {})
time.sleep(stub.get('sleep', 0))
for i in range(stub.get('lines', 0)):
    print('line %d' % i)
release = args[args.index('--release') + 1]
with open(release, 'rb') as fh:
    if hashlib.sha256(fh.read()).hexdigest() != args[args.index('--release-sha256') + 1]:
        sys.exit(3)
with open(src, 'rb') as fh:
    if hashlib.sha256(fh.read()).hexdigest() != receipt['source_sha256']:
        sys.exit(4)
with open(con, 'rb') as fh:
    if json.loads(fh.read().decode('utf-8')) != receipt['contract_text']:
        sys.exit(5)
if stub.get('agree', True) is False:
    print('replay disagrees')
    sys.exit(1)
sys.exit(stub.get('exit', 0))
`;
const MANIFEST = '{"release":"stub release manifest"}\n';

const SCHEMA = 'example.receipt/1';
const PID = 'stub-profile';
const CAP = 'example.clamp.v1';
const GOOD = 'def clamp(x: int, lo: int, hi: int) -> int:\n    return max(lo, min(x, hi))\n';
const OTHER = 'def clamp(x: int, lo: int, hi: int) -> int:\n    return x\n';
const CONTRACT = { function: 'clamp', params: ['x', 'lo', 'hi'], precondition: 'lo <= hi', spec: 'min(max(x, lo), hi)' };
const TOOLCHAIN = { lean_exe_sha256: 'ab'.repeat(32) };
const KIND = 'eden.lean-proof.v1';          // the record kind proof-link.mjs expects in the store

let chamberCount = 0;
function makeProfile({ dirName = 'chamber', ...over } = {}) {
  const root = path.join(fs.mkdtempSync(path.join(TMP, `c${++chamberCount}-`)), dirName);
  fs.mkdirSync(path.join(root, 'tools'), { recursive: true });
  fs.mkdirSync(path.join(root, 'release'), { recursive: true });
  fs.writeFileSync(path.join(root, 'tools', 'verify_receipt.py'), STUB);
  fs.writeFileSync(path.join(root, 'release', 'manifest.json'), MANIFEST);
  return {
    what: 'unknown keys are ignored', chamber: root, python: PY, verifier: 'tools/verify_receipt.py', release_manifest: 'release/manifest.json',
    verifier_sha256: sha(STUB), release_sha256: sha(MANIFEST), receipt_schema: SCHEMA, toolchain: { ...TOOLCHAIN },
    allowed_axioms: ['propext', 'Quot.sound', 'Classical.choice'], require_second_kernel: false, timeout_ms: 60000, ...over,
  };
}

const baseReceipt = (text) => ({ schema: SCHEMA, status: 'PROVEN_BY_LEAN_KERNEL', source_sha256: sha(Buffer.from(text, 'utf8')), contract_text: CONTRACT,
  contract_sha256: sha('contract'), precondition_status: 'satisfiable', axioms: ['propext'], toolchain: { ...TOOLCHAIN } });

// Everything checkProof needs, in the shapes it reads. Options override one piece at a time.
function world(o = {}) {
  const profile = o.profile ?? makeProfile();
  const text = o.text ?? GOOD;
  const receipt = baseReceipt(o.receiptFor ?? text);
  o.edit?.(receipt);
  const receiptText = o.receiptText ?? JSON.stringify(receipt);
  const vault = 'vault' in o ? o.vault : new VaultStore(fs.mkdtempSync(path.join(TMP, 'vault-')));
  const proofHash = o.proofHash ?? vault.put(o.record ?? { kind: KIND, receipt_text: receiptText }).hash;
  const obj = 'obj' in o ? o.obj : { kind: 'module', files: o.files ?? [{ path: 'clamp.py', text, sha256: sha(Buffer.from(text, 'utf8')) }], dependencies: o.deps ?? [] };
  const entry = 'entry' in o ? o.entry : { capability: CAP, proof_object_hash: proofHash };
  const proofPolicy = 'policy' in o ? o.policy : { note: 'unknown keys are ignored', verifier_profiles: { [PID]: profile },
    capabilities: { [CAP]: 'rule' in o ? o.rule : { proof_required: true, verifier_profile: PID, contract: CONTRACT } } };
  return { input: { entry, obj, capability: o.capability ?? CAP, proofPolicy, vault }, profile, vault, proofHash, receipt };
}
const check = (w) => checkProof(w.input);
const spawns = (w) => {
  try { return fs.readFileSync(path.join(w.profile.chamber, 'argv.log'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; }
};

// A refusal has exactly this shape, and the stub verifier ran the stated number of times.
function refused(w, reason, { verdict = 'REFUSED', ran = 0, detail } = {}) {
  const r = check(w);
  assert.equal(r.ok, false, `${r.reason} ${r.detail}`);
  assert.deepEqual(Object.keys(r).sort(), ['detail', 'ok', 'reason', 'verdict']);
  assert.equal(r.verdict, verdict);
  assert.equal(r.reason, reason, String(r.detail));
  if (detail !== undefined) assert.match(String(r.detail), detail);
  assert.equal(spawns(w).length, ran, `the verifier ran ${spawns(w).length} time(s), expected ${ran}`);
  return r;
}
// "Never authorizes": either a refusal or an exception, never ok:true.
function neverAuthorizes(w) {
  let r = null;
  try { r = check(w); } catch { return; }
  assert.equal(r.ok, false, `authorized: ${JSON.stringify(r)}`);
}

// ---- the happy path and what the verifier is handed ----

pytest('a valid receipt with a replaying verifier authorizes, and returns exactly the verified bytes', () => {
  const text = 'def clamp(x: int, lo: int, hi: int) -> int:\n    # \u00fc \u6f22 "quoted" $HOME `x` & ; |\n    return max(lo, min(x, hi))\n';
  const w = world({ text });
  const r = check(w);
  assert.deepEqual(r, {
    ok: true,
    proof: { profile: PID, proof_object_hash: w.proofHash, source_sha256: sha(Buffer.from(text, 'utf8')), contract_sha256: w.receipt.contract_sha256, kernel: 'lean+second-kernel' },
    verified_source: { path: 'clamp.py', sha256: sha(Buffer.from(text, 'utf8')), text },
  });
  const runs = spawns(w);
  assert.equal(runs.length, 1);
  const [chamber, rec, src, con, f1, release, f2, relSha, ...rest] = runs[0];
  assert.equal(chamber, w.profile.chamber);
  assert.deepEqual([f1, f2, relSha, rest], ['--release', '--release-sha256', w.profile.release_sha256, []]);
  assert.equal(release, path.join(w.profile.chamber, 'release', 'manifest.json'));
  assert.equal(path.basename(rec), 'receipt.json');
  assert.equal(path.basename(src), 'gene.py');
  assert.equal(path.basename(con), 'contract.json');
  assert.equal(fs.existsSync(path.dirname(rec)), false, 'the temp folder is removed afterwards');
});

pytest('exit codes: 0 = two kernels agree, 10 = Lean kernel only; anything else denies, with the last stdout lines as detail', () => {
  assert.equal(check(world({ edit: (r) => { r.stub = { exit: 0 }; } })).proof.kernel, 'lean+second-kernel');
  assert.equal(check(world({ edit: (r) => { r.stub = { exit: 10 }; } })).proof.kernel, 'lean');
  for (const code of [1, 2, 3, 4, 5, 6, 7, 9, 11, 100, 127, 255]) {
    const w = world({ edit: (r) => { r.stub = { exit: code, lines: 10 }; } });
    const r = refused(w, 'PROOF_REPLAY_FAILED', { ran: 1 });
    assert.equal(r.detail, `verifier exit ${code}: line 6 | line 7 | line 8 | line 9`);
  }
});

pytest('require_second_kernel: the flag is passed, only exit 0 authorizes, exit 10 denies', () => {
  const profile = makeProfile({ require_second_kernel: true });
  const ok = world({ profile });
  assert.equal(check(ok).proof.kernel, 'lean+second-kernel');
  assert.equal(spawns(ok)[0].at(-1), '--require-second-kernel');
  refused(world({ profile: makeProfile({ require_second_kernel: true }), edit: (r) => { r.stub = { exit: 10 }; } }), 'PROOF_REPLAY_FAILED', { ran: 1, detail: /^verifier exit 10/ });
  const lax = world({ profile: makeProfile({ require_second_kernel: false }) });
  check(lax);
  assert.equal(spawns(lax)[0].includes('--require-second-kernel'), false);
});

pytest('the verifier replays and disagrees: a receipt that passes every cheap check is still refused', () => {
  refused(world({ edit: (r) => { r.stub = { agree: false }; } }), 'PROOF_REPLAY_FAILED', { ran: 1, detail: /^verifier exit 1: replay disagrees$/ });
  // forgery: a receipt for GOOD re-pointed at other source bytes; the cheap checks pass, the replay does not
  refused(world({ text: OTHER, edit: (r) => { r.stub = { agree: false }; } }), 'PROOF_REPLAY_FAILED', { ran: 1 });
});

pytest('the verifier is handed the exact bytes and contract (it rejects anything else, so exit 4 and 5 must never happen on the good path)', () => {
  const r = check(world({ rule: { proof_required: true, verifier_profile: PID, contract: { spec: CONTRACT.spec, precondition: CONTRACT.precondition, params: CONTRACT.params, function: CONTRACT.function } } }));
  assert.equal(r.ok, true, 'same contract in another key order is the same contract');
});

// ---- cheap checks refuse before the verifier is ever started ----

pytest('receipt problems are refused without running the verifier', () => {
  const cases = [
    ['schema', (r) => { r.schema = 'someone.else/1'; }, 'PROOF_WRONG_SCHEMA'],
    ['schema missing', (r) => { delete r.schema; }, 'PROOF_WRONG_SCHEMA'],
    ['REFUTED', (r) => { r.status = 'REFUTED_BY_LEAN_KERNEL'; }, 'PROOF_NOT_PROVEN'],
    ['UNRESOLVED', (r) => { r.status = 'UNRESOLVED'; }, 'PROOF_NOT_PROVEN'],
    ['status missing', (r) => { delete r.status; }, 'PROOF_NOT_PROVEN'],
    ['status other case', (r) => { r.status = 'proven_by_lean_kernel'; }, 'PROOF_NOT_PROVEN'],
    ['source hash missing', (r) => { delete r.source_sha256; }, 'PROOF_SOURCE_MISMATCH'],
    ['source hash of other bytes', (r) => { r.source_sha256 = sha(OTHER); }, 'PROOF_SOURCE_MISMATCH'],
    ['contract changed', (r) => { r.contract_text = { ...CONTRACT, spec: 'x' }; }, 'PROOF_CONTRACT_MISMATCH'],
    ['contract missing', (r) => { delete r.contract_text; }, 'PROOF_CONTRACT_MISMATCH'],
    ['contract is a string', (r) => { r.contract_text = JSON.stringify(CONTRACT); }, 'PROOF_CONTRACT_MISMATCH'],
    ['vacuous precondition', (r) => { r.precondition_status = 'unsatisfiable'; }, 'PROOF_VACUOUS'],
    ['precondition missing', (r) => { delete r.precondition_status; }, 'PROOF_VACUOUS'],
    ['axiom not allowed', (r) => { r.axioms = ['propext', 'sorryAx']; }, 'PROOF_AXIOMS'],
    ['axioms missing', (r) => { delete r.axioms; }, 'PROOF_AXIOMS'],
    ['axioms not a list', (r) => { r.axioms = 'propext'; }, 'PROOF_AXIOMS'],
    ['toolchain value differs', (r) => { r.toolchain.lean_exe_sha256 = '0'.repeat(64); }, 'PROOF_TOOLCHAIN_MISMATCH'],
    ['toolchain missing', (r) => { delete r.toolchain; }, 'PROOF_TOOLCHAIN_MISMATCH'],
  ];
  for (const [name, edit, reason] of cases) {
    const w = world({ edit });
    const r = refused(w, reason);
    assert.equal(r.verified_source, undefined, name);
  }
});

pytest('the module bytes changed after the receipt was made: source mismatch', () => {
  refused(world({ text: OTHER, receiptFor: GOOD }), 'PROOF_SOURCE_MISMATCH');
  refused(world({ text: GOOD + ' ', receiptFor: GOOD }), 'PROOF_SOURCE_MISMATCH');
  refused(world({ text: GOOD.replace('hi', 'hj'), receiptFor: GOOD }), 'PROOF_SOURCE_MISMATCH');
});

pytest('the policy pins the contract: a receipt for another contract is refused', () => {
  refused(world({ rule: { proof_required: true, verifier_profile: PID, contract: { ...CONTRACT, spec: 'max(lo, x)' } } }), 'PROOF_CONTRACT_MISMATCH');
  refused(world({ rule: { proof_required: true, verifier_profile: PID, contract: { ...CONTRACT, precondition: 'True' } } }), 'PROOF_CONTRACT_MISMATCH');
});

pytest('the module must be one canonical file with nothing unproven riding along', () => {
  const file = (text, extra = {}) => ({ path: 'clamp.py', text, sha256: sha(Buffer.from(text, 'utf8')), ...extra });
  refused(world({ text: GOOD.replace(/\n/g, '\r\n') }), 'NONCANONICAL_SOURCE');
  refused(world({ text: '\uFEFF' + GOOD }), 'NONCANONICAL_SOURCE');
  refused(world({ text: GOOD + '# \uD800\n' }), 'NONCANONICAL_SOURCE');
  refused(world({ files: [file(GOOD), file(OTHER)] }), 'PROOF_GENE_SHAPE');
  refused(world({ files: [] }), 'PROOF_GENE_SHAPE');
  refused(world({ files: 'clamp.py' }), 'PROOF_GENE_SHAPE');
  refused(world({ files: [null] }), 'PROOF_GENE_SHAPE');
  refused(world({ files: [{ path: 'clamp.py', sha256: sha(GOOD) }] }), 'PROOF_GENE_SHAPE');
  refused(world({ files: [{ path: 'clamp.py', text: 7, sha256: sha(GOOD) }] }), 'PROOF_GENE_SHAPE');
  refused(world({ files: [file(GOOD, { sha256: sha(OTHER) })] }), 'PROOF_GENE_SHAPE', { detail: /sha256/ });
  refused(world({ files: [file(GOOD, { sha256: undefined })] }), 'PROOF_GENE_SHAPE');
  refused(world({ deps: [{ object_hash: 'a'.repeat(64) }] }), 'PROOF_DOES_NOT_COVER_DEPENDENCIES');
});

// ---- the record in the store ----

pytest('the receipt record: missing, malformed, wrong kind, not JSON', () => {
  refused(world({ entry: { capability: CAP } }), 'PROOF_MISSING');
  refused(world({ entry: { capability: CAP, proof_object_hash: '' } }), 'PROOF_MISSING');
  for (const bad of ['ABC', 'a'.repeat(63), 'A'.repeat(64), '../' + 'a'.repeat(61), 123, { x: 1 }, true]) {
    refused(world({ entry: { capability: CAP, proof_object_hash: bad } }), 'PROOF_MALFORMED', { detail: /proof_object_hash/ });
  }
  // an array holding one valid hash string passes the pattern when coerced, but the store only knows real strings: not found, never authorized
  refused(world({ entry: { capability: CAP, proof_object_hash: ['a'.repeat(64)] } }), 'PROOF_NOT_IN_STORE', { verdict: 'DEFER' });
  refused(world({ receiptText: 'not json' }), 'PROOF_MALFORMED');
  refused(world({ receiptText: 'null' }), 'PROOF_MALFORMED');
  refused(world({ receiptText: '"a string"' }), 'PROOF_MALFORMED');
  refused(world({ receiptText: '' }), 'PROOF_MALFORMED');
  refused(world({ record: { kind: 'other.kind', receipt_text: JSON.stringify(baseReceipt(GOOD)) } }), 'PROOF_MALFORMED');
  refused(world({ record: { kind: KIND, receipt_text: baseReceipt(GOOD) } }), 'PROOF_MALFORMED');
  refused(world({ record: { kind: KIND } }), 'PROOF_MALFORMED');
  refused(world({ record: 'just a string' }), 'PROOF_MALFORMED');
  refused(world({ receiptText: '[]' }), 'PROOF_WRONG_SCHEMA');
});

pytest('tampering with the store: a changed record file, a record that does not hash to its key, a missing record', () => {
  const w = world();
  fs.writeFileSync(w.vault._pathFor(w.proofHash), JSON.stringify({ kind: KIND, receipt_text: JSON.stringify({ ...baseReceipt(OTHER), stub: { agree: false } }) }, null, 2));
  refused(w, 'PROOF_MALFORMED');                                              // the store itself notices (get() re-hashes)

  const real = world();
  const record = real.vault.get(real.proofHash);
  const lying = { get: () => ({ ...record, receipt_text: JSON.stringify(baseReceipt(OTHER)) }) };    // a store that does not re-hash
  refused(world({ vault: lying, proofHash: real.proofHash, profile: real.profile }), 'PROOF_HASH_MISMATCH');

  const gone = world();
  fs.rmSync(gone.vault._pathFor(gone.proofHash));
  refused(gone, 'PROOF_NOT_IN_STORE', { verdict: 'DEFER' });
  refused(world({ vault: { get: () => null }, proofHash: 'a'.repeat(64) }), 'PROOF_NOT_IN_STORE', { verdict: 'DEFER' });
  refused(world({ vault: { get: () => { throw new Error('disk on fire'); } }, proofHash: 'a'.repeat(64) }), 'PROOF_MALFORMED');
  refused(world({ vault: undefined, proofHash: 'a'.repeat(64) }), 'PROOF_MALFORMED');
});

// ---- the policy ----

pytest('default deny: no policy, no rule, a sloppy rule, an unknown profile', () => {
  const noPolicy = (policy) => refused(world({ policy }), 'PROOF_POLICY_MISSING');
  for (const policy of [undefined, null, {}, { capabilities: null }, { capabilities: {} }, { capabilities: { 'other.cap': { proof_required: false } } }, 'policy', 42]) noPolicy(policy);
  refused(world({ rule: null }), 'PROOF_POLICY_MISSING');
  refused(world({ capability: 'constructor' }), 'PROOF_POLICY_MISSING');
  refused(world({ capability: '__proto__' }), 'PROOF_POLICY_MISSING');
  refused(world({ capability: undefined, policy: { capabilities: { undefined: { proof_required: false } } } }), 'PROOF_POLICY_MISSING');
  for (const rule of [{ proof_required: 'no' }, { proof_required: 1 }, { proof_required: null }, {}, { verifier_profile: PID, contract: CONTRACT },
    { proof_required: true, verifier_profile: PID }, { proof_required: true, verifier_profile: PID, contract: 'text' }, { proof_required: true, verifier_profile: PID, contract: null }]) {
    refused(world({ rule }), 'PROOF_POLICY_INVALID');
  }
  for (const verifier_profile of ['nope', 'constructor', '__proto__', 'toString', undefined, null, 7, '']) {
    refused(world({ rule: { proof_required: true, verifier_profile, contract: CONTRACT } }), 'VERIFIER_PROFILE_UNKNOWN');
  }
});

pytest('documented behaviour: proof_required false authorizes with no proof at all, so protect the policy file', () => {
  const rule = { proof_required: false };
  assert.deepEqual(check(world({ rule, entry: { capability: CAP } })), { ok: true });
  assert.deepEqual(check(world({ rule, entry: null, obj: null })), { ok: true });
  const w = world({ rule, receiptText: 'garbage' });
  assert.deepEqual(check(w), { ok: true });
  assert.equal(spawns(w).length, 0);
});

pytest('a record of the wrong shape is a clean refusal, never an exception', () => {
  for (const bad of [null, undefined, 'text', 42, true]) {
    const e = world({ entry: bad });
    assert.deepEqual(refused(e, 'PROOF_GENE_SHAPE'), { ok: false, verdict: 'REFUSED', reason: 'PROOF_GENE_SHAPE', detail: 'entry must be an object' });
    const o = world({ obj: bad });
    assert.deepEqual(refused(o, 'PROOF_GENE_SHAPE'), { ok: false, verdict: 'REFUSED', reason: 'PROOF_GENE_SHAPE', detail: 'obj must be an object' });
  }
  refused(world({ entry: [] }), 'PROOF_MISSING');
  refused(world({ obj: [] }), 'PROOF_GENE_SHAPE');
  refused(world({ obj: {} }), 'PROOF_GENE_SHAPE');
  refused(world({ obj: { files: null, dependencies: null } }), 'PROOF_GENE_SHAPE');
  // the whole argument
  for (const arg of [undefined, null, {}, 'x', 7, [], { entry: null, obj: null }]) {
    assert.doesNotThrow(() => checkProof(arg));
    const r = checkProof(arg);
    assert.equal(r.ok, false);
    assert.equal(r.verdict, 'REFUSED');
    assert.equal(r.reason, 'PROOF_POLICY_MISSING');
  }
  assert.doesNotThrow(() => checkProof());
});

// ---- the verifier and its pins ----

pytest('the verifier and the release manifest are pinned: changed, missing or wrongly pinned files refuse without running', () => {
  const changedVerifier = world(); fs.appendFileSync(path.join(changedVerifier.profile.chamber, 'tools', 'verify_receipt.py'), '\n# changed\n');
  refused(changedVerifier, 'VERIFIER_NOT_PINNED');
  const changedRelease = world(); fs.appendFileSync(path.join(changedRelease.profile.chamber, 'release', 'manifest.json'), ' ');
  refused(changedRelease, 'RELEASE_NOT_PINNED');
  const noVerifier = world(); fs.rmSync(path.join(noVerifier.profile.chamber, 'tools', 'verify_receipt.py'));
  refused(noVerifier, 'VERIFIER_NOT_PINNED');
  const noRelease = world(); fs.rmSync(path.join(noRelease.profile.chamber, 'release', 'manifest.json'));
  refused(noRelease, 'RELEASE_NOT_PINNED');
  refused(world({ profile: makeProfile({ verifier_sha256: '0'.repeat(64) }) }), 'VERIFIER_NOT_PINNED');
  refused(world({ profile: makeProfile({ verifier_sha256: undefined }) }), 'VERIFIER_NOT_PINNED');
  refused(world({ profile: makeProfile({ verifier_sha256: sha(STUB).toUpperCase() }) }), 'VERIFIER_NOT_PINNED');
  refused(world({ profile: makeProfile({ release_sha256: '0'.repeat(64) }) }), 'RELEASE_NOT_PINNED');
  refused(world({ profile: makeProfile({ release_sha256: undefined }) }), 'RELEASE_NOT_PINNED');
  // control: the unmodified chamber passes
  assert.equal(check(world()).ok, true);
  // a missing verifier with a null pin must still never authorize
  const nullPin = world({ profile: makeProfile({ verifier_sha256: null }) });
  fs.rmSync(path.join(nullPin.profile.chamber, 'tools', 'verify_receipt.py'));
  neverAuthorizes(nullPin);
  // a profile without a chamber or verifier never authorizes either (it may throw; that is still a deny)
  for (const missing of ['chamber', 'verifier', 'release_manifest']) {
    const p = makeProfile(); delete p[missing];
    neverAuthorizes(world({ profile: p }));
  }
});

pytest('if the check cannot run it refuses: no such Python, a Python that is not Python, timeouts, bad timeout values', () => {
  refused(world({ profile: makeProfile({ python: path.join(TMP, 'no-such-python.exe') }) }), 'PROOF_CHECK_ERROR', { detail: /ENOENT/ });
  refused(world({ profile: makeProfile({ python: undefined }) }), 'PROOF_CHECK_ERROR');
  refused(world({ profile: makeProfile({ python: '' }) }), 'PROOF_CHECK_ERROR');
  // a "Python" that exits 0 without checking anything is a policy mistake the pins cannot see, but a missing file is not that:
  const t0 = Date.now();
  const slow = world({ profile: makeProfile({ timeout_ms: 400 }), edit: (r) => { r.stub = { sleep: 30 }; } });
  refused(slow, 'PROOF_CHECK_ERROR', { ran: 1, detail: /ETIMEDOUT/ });
  assert.ok(Date.now() - t0 < 20000, 'the slow verifier was cut off');
  for (const timeout_ms of [-1, 'abc', {}]) refused(world({ profile: makeProfile({ timeout_ms }) }), 'PROOF_CHECK_ERROR');
});

pytest('documented behaviour: timeout_ms 0 or missing falls back to the 15 minute default (a normal run still authorizes)', () => {
  assert.equal(check(world({ profile: makeProfile({ timeout_ms: 0 }) })).ok, true);
  assert.equal(check(world({ profile: makeProfile({ timeout_ms: undefined }) })).ok, true);
  assert.equal(check(world({ profile: makeProfile({ timeout_ms: 0 }), edit: (r) => { r.stub = { sleep: 1 }; } })).ok, true);
});

pytest('shell metacharacters in names do nothing: no shell is involved', () => {
  const marker = path.join(TMP, 'INJECTED.txt');
  const nasty = `ch am&ber ; $(x) \`y\` 'z' %PATH% (1)`;
  const w = world({ profile: makeProfile({ dirName: nasty }) });
  assert.equal(check(w).ok, true, 'a chamber folder full of shell characters still works');
  assert.equal(path.basename(spawns(w)[0][0]), nasty);
  // a capability and a module path full of shell characters are only strings
  const cap = 'x"; echo INJECTED > "' + fwd(marker) + '"; "';
  const text = GOOD;
  const w2 = world({ files: [{ path: `a b; echo INJECTED > ${fwd(marker)}.py`, text, sha256: sha(Buffer.from(text, 'utf8')) }] });
  w2.input.capability = cap;
  w2.input.proofPolicy.capabilities[cap] = w2.input.proofPolicy.capabilities[CAP];
  assert.equal(check(w2).ok, true);
  // a Python setting that tries to chain a second command is just a program name that does not exist
  const chained = `${PY} -c "open('${fwd(marker)}','w')" ; ${PY} -c "open('${fwd(marker)}','w')"`;
  refused(world({ profile: makeProfile({ python: chained }) }), 'PROOF_CHECK_ERROR');
  refused(world({ profile: makeProfile({ python: `${PY} && ${PY}` }) }), 'PROOF_CHECK_ERROR');
  assert.equal(fs.existsSync(marker), false);
  assert.equal(fs.existsSync(marker + '.py'), false);
});

// ---- an incomplete or wrongly typed verifier profile is a policy error, found before anything else is done ----
// Before this check, an omitted receipt_schema matched a receipt with no schema, an omitted or empty toolchain pinned nothing,
// and an omitted require_second_kernel accepted a single kernel. Each is now PROOF_POLICY_INVALID, and no verifier is started.

const omit = (...keys) => { const p = makeProfile(); for (const k of keys) delete p[k]; return p; };
const invalid = (profile, detail, o = {}) => refused(world({ profile, ...o }), 'PROOF_POLICY_INVALID', { ran: 0, detail });

pytest('profile.receipt_schema: omitted or not a non-empty string is refused; a receipt with no schema cannot match it', () => {
  invalid(omit('receipt_schema'), /receipt_schema/);
  // the old hole: no schema in the profile AND none in the receipt (undefined === undefined) used to pass this check
  invalid(omit('receipt_schema'), /receipt_schema/, { edit: (r) => { delete r.schema; } });
  for (const bad of [null, '', 7, true, ['x'], { a: 1 }]) invalid(makeProfile({ receipt_schema: bad }), /receipt_schema/);
});

pytest('profile.toolchain: omitted, not a plain object, empty, or with a pin that is not a non-empty string is refused', () => {
  invalid(omit('toolchain'), /toolchain/);
  // the old hole: with no toolchain in the profile, a receipt that carries any toolchain (or none) was accepted
  invalid(omit('toolchain'), /toolchain/, { edit: (r) => { delete r.toolchain; } });
  for (const bad of [null, 'abc', 7, true, [], [TOOLCHAIN.lean_exe_sha256], {}, new Map([['a', 'x']]), new (class T { constructor() { this.a = 'x'; } })(), Object.setPrototypeOf({ a: 'x' }, { b: 1 })]) invalid(makeProfile({ toolchain: bad }), /^toolchain must be/);
  for (const pin of ['', 7, null, true, ['ab'], { a: 1 }]) {
    invalid(makeProfile({ toolchain: { ...TOOLCHAIN, other_key: pin } }), /^toolchain\.other_key must be a non-empty string/);
  }
  invalid(makeProfile({ toolchain: { lean_exe_sha256: '' } }), /toolchain\.lean_exe_sha256/);
});

pytest('profile.allowed_axioms: omitted or not an array of strings is refused; an empty array is allowed and means no axioms', () => {
  invalid(omit('allowed_axioms'), /allowed_axioms/);
  for (const bad of [null, 'propext', 7, true, { 0: 'propext' }, [1], ['propext', null], [['propext']]]) invalid(makeProfile({ allowed_axioms: bad }), /allowed_axioms/);
  // [] is a complete profile: a receipt that lists an axiom is refused by the axiom check, one that lists none authorizes
  refused(world({ profile: makeProfile({ allowed_axioms: [] }) }), 'PROOF_AXIOMS', { ran: 0 });
  assert.equal(check(world({ profile: makeProfile({ allowed_axioms: [] }), edit: (r) => { r.axioms = []; } })).ok, true);
});

pytest('profile.require_second_kernel: omitted or not a boolean is refused (it used to default to accepting one kernel)', () => {
  // the old hole: with the key omitted, a replay that ends in exit 10 (Lean kernel only) was authorized
  invalid(omit('require_second_kernel'), /require_second_kernel/, { edit: (r) => { r.stub = { exit: 10 }; } });
  for (const bad of [null, 'true', 'false', 0, 1, [], {}]) invalid(makeProfile({ require_second_kernel: bad }), /require_second_kernel/);
  // booleans keep their documented meaning
  assert.equal(check(world({ profile: makeProfile({ require_second_kernel: false }), edit: (r) => { r.stub = { exit: 10 }; } })).proof.kernel, 'lean');
  refused(world({ profile: makeProfile({ require_second_kernel: true }), edit: (r) => { r.stub = { exit: 10 }; } }), 'PROOF_REPLAY_FAILED', { ran: 1 });
});

pytest('a profile that is not an object is a policy error, and an omitted key is named even when several are wrong', () => {
  for (const bad of ['stub', 7, true, ['x']]) {
    const w = world({ policy: { verifier_profiles: { [PID]: bad }, capabilities: { [CAP]: { proof_required: true, verifier_profile: PID, contract: CONTRACT } } } });
    refused(w, 'PROOF_POLICY_INVALID', { ran: 0, detail: /verifier profile must be an object/ });
  }
  const r = check(world({ profile: omit('receipt_schema', 'toolchain', 'allowed_axioms', 'require_second_kernel') }));
  assert.equal(r.reason, 'PROOF_POLICY_INVALID');
  assert.match(r.detail, /receipt_schema/);
});

pytest('positive control: a complete profile still authorizes, and the verifier runs once', () => {
  const w = world();
  const r = check(w);
  assert.equal(r.ok, true);
  assert.equal(r.proof.kernel, 'lean+second-kernel');
  assert.equal(spawns(w).length, 1);
  // extra keys in the profile stay ignored, and timeout_ms is still optional
  assert.equal(check(world({ profile: { ...makeProfile(), extra: { anything: [1] } } })).ok, true);
  assert.equal(check(world({ profile: omit('timeout_ms', 'what') })).ok, true);
});

pytest('an invalid profile is refused before ANY other use of it: no verifier process starts, even when everything else is also wrong', () => {
  const marker = path.join(TMP, `RAN-${++chamberCount}.txt`);
  const markerStub = `import sys\nopen(${JSON.stringify(fwd(marker))}, 'w').close()\nsys.exit(0)\n`;
  // a verifier that would authorize anything and leaves a marker file; its pins are right, so only the profile check stands in the way
  const withMarkerStub = (edit) => {
    const p = makeProfile();
    fs.writeFileSync(path.join(p.chamber, 'tools', 'verify_receipt.py'), markerStub);
    p.verifier_sha256 = sha(markerStub);
    edit?.(p);
    return p;
  };
  // control: with a complete profile this stub IS started, so the marker is a real witness
  assert.equal(check(world({ profile: withMarkerStub() })).ok, true);
  assert.equal(fs.existsSync(marker), true, 'control: the marker stub ran');
  fs.rmSync(marker);
  const breakers = [(p) => { delete p.receipt_schema; }, (p) => { p.toolchain = {}; }, (p) => { p.allowed_axioms = 'propext'; }, (p) => { delete p.require_second_kernel; }];
  for (const breakIt of breakers) {
    const w = world({ profile: withMarkerStub(breakIt) });
    refused(w, 'PROOF_POLICY_INVALID', { ran: 0 });
    assert.equal(fs.existsSync(marker), false, 'no verifier process was started');
    // the profile is checked before the entry and the module are even looked at
    const w2 = world({ profile: withMarkerStub(breakIt), entry: null, obj: null });
    assert.equal(check(w2).reason, 'PROOF_POLICY_INVALID');
    assert.equal(fs.existsSync(marker), false, 'no verifier process was started (bad entry and obj too)');
  }
});

pytest('policy errors keep the shape of every other refusal, and rules without a proof requirement never read the profile', () => {
  const r = check(world({ profile: omit('toolchain') }));
  assert.deepEqual(Object.keys(r).sort(), ['detail', 'ok', 'reason', 'verdict']);
  assert.equal(r.verdict, 'REFUSED');
  // documented behaviour kept: proof_required false authorizes without reading any profile
  assert.deepEqual(check(world({ profile: omit('toolchain'), rule: { proof_required: false } })), { ok: true });
  // an invalid profile that no rule selects is not looked at
  const w = world();
  w.input.proofPolicy.verifier_profiles.unused = { receipt_schema: 5 };
  assert.equal(check(w).ok, true);
});

pytest('obj.dependencies: omitted or null means none; a non-array value is refused instead of being skipped', () => {
  const file = [{ path: 'clamp.py', text: GOOD, sha256: sha(Buffer.from(GOOD, 'utf8')) }];
  assert.equal(check(world({ obj: { files: file } })).ok, true);
  assert.equal(check(world({ obj: { files: file, dependencies: null } })).ok, true);
  for (const bad of [{ object_hash: 'a'.repeat(64) }, 5, true, 'dep', 0, '']) {
    refused(world({ obj: { files: file, dependencies: bad } }), 'PROOF_GENE_SHAPE', { detail: /dependencies must be an array/ });
  }
  refused(world({ obj: { files: file, dependencies: [{ object_hash: 'a'.repeat(64) }] } }), 'PROOF_DOES_NOT_COVER_DEPENDENCIES');
});

// ---- no Python needed ----

test('both shipped modules import only node: builtins and ./vault-store.mjs, and never start a shell or run strings as code', () => {
  for (const file of ['proof-link.mjs', 'vault-store.mjs']) {
    const src = fs.readFileSync(path.join(HERE, file), 'utf8');
    const specs = [...src.matchAll(/^\s*import\s[^;]*?from\s+['"]([^'"]+)['"]/gm)].map((m) => m[1]);
    assert.ok(specs.length > 0, `${file}: found no imports (the check is not looking at the right thing)`);
    for (const spec of specs) assert.ok(spec.startsWith('node:') || spec === './vault-store.mjs', `${file} imports ${spec}`);
    assert.equal(/^\s*import\s+['"]/m.test(src), false, `${file}: bare side-effect import`);
    assert.equal(/\bimport\s*\(|\brequire\s*\(|\beval\s*\(|new\s+Function\s*\(|\bvm\./.test(src), false, `${file}: dynamic code`);
    assert.equal(/\bexec(Sync)?\s*\(|\bshell\s*:\s*true/.test(src), false, `${file}: shell`);
  }
  assert.deepEqual([...fs.readFileSync(path.join(HERE, 'vault-store.mjs'), 'utf8').matchAll(/from\s+'([^']+)'/g)].map((m) => m[1]).sort(), ['node:crypto', 'node:fs', 'node:path']);
});

test('the example policy is valid JSON with the keys proof-link reads, and nothing private in it', () => {
  const policy = JSON.parse(fs.readFileSync(path.join(HERE, 'proof-policy.example.json'), 'utf8'));
  const profile = Object.values(policy.verifier_profiles)[0];
  for (const key of ['chamber', 'python', 'verifier', 'verifier_sha256', 'release_manifest', 'release_sha256', 'receipt_schema', 'toolchain', 'allowed_axioms', 'require_second_kernel', 'timeout_ms']) {
    assert.ok(key in profile, `profile key ${key}`);
  }
  const [cap, rule] = Object.entries(policy.capabilities)[0];
  assert.equal(typeof cap, 'string');
  assert.equal(rule.proof_required, true);
  assert.ok(policy.verifier_profiles[rule.verifier_profile]);
  assert.equal(typeof rule.contract, 'object');
  assert.equal(contentHash(rule.contract), contentHash(JSON.parse(JSON.stringify(rule.contract))));
  // as shipped, the placeholders must never authorize anything
  const w = world({ policy, capability: cap });
  assert.equal(check(w).ok, false);
  // the shipped profile is complete (every key proof-link requires is there with the right type), so it is not refused as a
  // policy error; it stops later, at the pins, because the placeholders are not real hashes
  assert.notEqual(check(w).reason, 'PROOF_POLICY_INVALID', String(check(w).detail));
});
