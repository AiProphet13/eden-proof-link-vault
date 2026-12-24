// e2e.mjs - run eden-proof-link-vault and Lean-Rack-v0.3 together, end to end, from clean scratch COPIES of both folders.
//
// usage:   node e2e.mjs <proof-link folder> <Lean-Rack folder> [--no-second] [--keep]
// needs:   LEAN_RACK_TOOLCHAIN = the Lean 4.36.0-rc1 folder (holds bin and lib); Node 20+; Python 3.12
//          PYTHON = the python executable (default: python on PATH; a 0-byte Windows Store stub is detected and refused)
//          E2E_SCRATCH = where the copies go (default: a new folder under the system temp folder)
// effect:  1 issue a real receipt, 2 build the release manifest and pin it, 3 write a complete policy,
//          4 call checkProof (expect ok: true), 5 negative controls (each must be refused with the named code).
// The two source folders are never modified; everything happens in the copies. Exit code 0 only if every expectation held.
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith('--')));
const [plSrc, lrSrc] = args.filter((a) => !a.startsWith('--')).map((a) => path.resolve(a));
if (!plSrc || !lrSrc) { console.log('usage: node e2e.mjs <proof-link folder> <Lean-Rack folder> [--no-second] [--keep]'); process.exit(2); }
const TOOLCHAIN = process.env.LEAN_RACK_TOOLCHAIN;
if (!TOOLCHAIN || !fs.existsSync(path.join(TOOLCHAIN, 'bin', 'lean.exe'))) { console.log('LEAN_RACK_TOOLCHAIN must name the Lean 4.36.0-rc1 folder (the one with bin and lib)'); process.exit(2); }
const PYTHON = process.env.PYTHON || 'python';
{
  const v = spawnSync(PYTHON, ['--version'], { encoding: 'utf8', windowsHide: true });
  if (v.status !== 0 || !/Python 3/.test(`${v.stdout}${v.stderr}`)) { console.log(`PYTHON (${PYTHON}) does not print a Python 3 version; set PYTHON to a real python executable`); process.exit(2); }
}
const SECOND = !flags.has('--no-second');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const fileSha = (p) => sha(fs.readFileSync(p));
const flipHex = (h) => (h[0] === '0' ? '1' : '0') + h.slice(1);
const results = [];
const t0 = Date.now();
const secs = (t) => ((Date.now() - t) / 1000).toFixed(1);
function record(name, ok, got, t) { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}  ->  ${got}  (${secs(t)} s)`); }

const scratch = fs.mkdtempSync(process.env.E2E_SCRATCH ? path.join(path.resolve(process.env.E2E_SCRATCH), 'e2e-') : path.join(os.tmpdir(), 'pair-e2e-'));
const copyTree = (from, to) => fs.cpSync(from, to, { recursive: true, filter: (p) => !/(^|[\\/])(__pycache__|\.git|node_modules)([\\/]|$)/.test(p) });
const plDir = path.join(scratch, 'proof-link'), chamber = path.join(scratch, 'chamber');
copyTree(plSrc, plDir); copyTree(lrSrc, chamber);
console.log(`scratch copies in ${scratch}`);
const { VaultStore } = await import(pathToFileURL(path.join(plDir, 'vault-store.mjs')).href);
const { checkProof } = await import(pathToFileURL(path.join(plDir, 'proof-link.mjs')).href);

// ---- the module and its contract (small on purpose)
const SOURCE = 'def clamp(x, lo, hi):\n    return max(lo, min(x, hi))\n';
const CONTRACT = { function: 'clamp', params: ['x', 'lo', 'hi'], precondition: 'lo <= hi', spec: 'lo if x < lo else (hi if hi < x else x)' };
const srcFile = path.join(scratch, 'clamp.py'), conFile = path.join(scratch, 'contract.json');
fs.writeFileSync(srcFile, SOURCE); fs.writeFileSync(conFile, JSON.stringify(CONTRACT));

function issue(name, chamberDir, source, extra = []) {
  const t = Date.now();
  const sf = path.join(scratch, `${name}.py`), out = path.join(scratch, `${name}.receipt.json`);
  fs.writeFileSync(sf, source);
  const r = spawnSync(PYTHON, ['-I', '-B', path.join(HERE, 'issue_receipt.py'), chamberDir, sf, conFile, out, path.join(scratch, `work-${name}`), ...extra],
    { encoding: 'utf8', windowsHide: true, timeout: 240000, env: process.env });
  const line = String(r.stdout || '').trim().split(/\r?\n/).pop();
  record(`3a issue receipt (${name})`, r.status === 0, `exit ${r.status}: ${line}`, t);
  if (r.status !== 0) { console.log(String(r.stderr || '').slice(-600)); process.exit(1); }
  return fs.readFileSync(out, 'utf8');
}

// ---- 3a  issue receipts from the SAME tree that will be pinned
const receiptSecond = SECOND ? issue('with-second-kernel', chamber, SOURCE, ['--second']) : null;
const receiptLean = issue('lean-only', chamber, SOURCE);
const mainReceiptText = receiptSecond ?? receiptLean;
const mainReceipt = JSON.parse(mainReceiptText);

// ---- 3b  release manifest: {relative path: sha256} over candidate/ and tools/ (files only)
let t = Date.now();
const manifest = {};
for (const sub of ['candidate', 'tools']) {
  for (const n of fs.readdirSync(path.join(chamber, sub)).sort()) {
    const p = path.join(chamber, sub, n);
    if (fs.statSync(p).isFile()) manifest[`${sub}/${n}`] = fileSha(p);
  }
}
const manifestPath = path.join(chamber, 'release-manifest.json');
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 1) + '\n');
const manifestSha = fileSha(manifestPath);
record('3b release manifest', Object.keys(manifest).length > 0, `${Object.keys(manifest).length} files, manifest sha256 ${manifestSha.slice(0, 16)}...`, t);

// ---- 3c  complete policy (every profile key explicit). The toolchain pins are cross-checked against the real files, not only the receipt.
t = Date.now();
const tc = mainReceipt.toolchain;
const exeSha = fileSha(path.join(TOOLCHAIN, 'bin', 'lean.exe')), dllSha = fileSha(path.join(TOOLCHAIN, 'bin', 'libleanshared.dll'));
record('3c toolchain hashes in the receipt equal the files on disk', tc.lean_exe_sha256 === exeSha && tc.libleanshared_sha256 === dllSha, `lean.exe ${exeSha.slice(0, 16)}...`, t);
const TC_PIN = { version: tc.version, lean_exe_sha256: tc.lean_exe_sha256, libleanshared_sha256: tc.libleanshared_sha256, bin_tree_sha256: tc.bin_tree_sha256, init_tree_sha256: tc.init_tree_sha256 };
const profile = (over = {}) => ({
  chamber, python: PYTHON, verifier: 'tools/verify_receipt.py', verifier_sha256: fileSha(path.join(chamber, 'tools', 'verify_receipt.py')),
  release_manifest: 'release-manifest.json', release_sha256: manifestSha, receipt_schema: 'eden.lean-rack.receipt/4', toolchain: { ...TC_PIN },
  allowed_axioms: ['propext', 'Quot.sound', 'Classical.choice'], require_second_kernel: SECOND, timeout_ms: 240000, ...over,
});
const CAP = 'pair.clamp.v1';
const policyOf = (prof) => ({ verifier_profiles: { pair: prof }, capabilities: { [CAP]: { proof_required: true, verifier_profile: 'pair', contract: CONTRACT } } });
const policy = policyOf(profile());
fs.writeFileSync(path.join(scratch, 'proof-policy.json'), JSON.stringify(policy, null, 1) + '\n');

const vault = new VaultStore(path.join(scratch, 'vault'));
const objOf = (text) => ({ files: [{ path: 'clamp.py', text, sha256: sha(Buffer.from(text, 'utf8')) }], dependencies: [] });
const entryOf = (receiptText) => ({ proof_object_hash: vault.put({ kind: 'eden.lean-proof.v1', receipt_text: receiptText }).hash });
function call(name, expectCode, { receiptText = mainReceiptText, text = SOURCE, pol = policy, obj = null } = {}) {
  const t1 = Date.now();
  let d;
  try { d = checkProof({ entry: entryOf(receiptText), obj: obj ?? objOf(text), capability: CAP, proofPolicy: pol, vault }); } catch (e) { d = { ok: false, reason: `THROWN ${e?.name}` }; }
  const got = d.ok ? `ok: true (${d.proof.kernel})` : `${d.verdict ?? ''} ${d.reason}${d.detail ? ` [...${String(d.detail).slice(-170)}]` : ''}`;
  record(name, expectCode === 'OK' ? d.ok === true : (d.ok === false && d.reason === expectCode), got, t1);
  return d;
}

// ---- 3d  the good path
call(`3d checkProof, receipt ${SECOND ? 'with' : 'without'} second kernel, require_second_kernel=${SECOND}`, 'OK');
if (SECOND) call('3d checkProof, same receipt, require_second_kernel=false', 'OK', { pol: policyOf(profile({ require_second_kernel: false })) });
call('3d checkProof, Lean-only receipt, require_second_kernel=false (exit 10 accepted)', 'OK', { receiptText: receiptLean, pol: policyOf(profile({ require_second_kernel: false })) });

// ---- 3e  negative controls
const bad = SOURCE.replace('max', 'nax');                       // exactly one byte changed
call('3e one byte changed in the source (file hash field recomputed)', 'PROOF_SOURCE_MISMATCH', { text: bad });
call('3e one byte changed in the source (file hash field NOT recomputed)', 'PROOF_GENE_SHAPE', { obj: { files: [{ path: 'clamp.py', text: bad, sha256: sha(Buffer.from(SOURCE, 'utf8')) }], dependencies: [] } });
{ // a forged receipt for a really wrong module: every cheap check passes, only the replay can refuse it
  const wrong = 'def clamp(x, lo, hi):\n    return max(lo, max(x, hi))\n';
  const forged = JSON.parse(mainReceiptText); forged.source_sha256 = sha(Buffer.from(wrong, 'utf8'));
  call('3e forged receipt (source hash and status copied onto a WRONG clamp)', 'PROOF_REPLAY_FAILED', { receiptText: JSON.stringify(forged), text: wrong });
}
{ // manifest: one byte changed, policy pin unchanged
  const tam = JSON.parse(JSON.stringify(manifest)); const k = Object.keys(tam)[0]; tam[k] = flipHex(tam[k]);
  const tamText = JSON.stringify(tam, null, 1) + '\n';
  fs.writeFileSync(path.join(chamber, 'release-manifest.tampered.json'), tamText);
  call('3e one byte changed in the manifest, policy pin unchanged', 'RELEASE_NOT_PINNED', { pol: policyOf(profile({ release_manifest: 'release-manifest.tampered.json' })) });
  call('3e one byte changed in the manifest AND the policy re-pinned to it', 'PROOF_REPLAY_FAILED', { pol: policyOf(profile({ release_manifest: 'release-manifest.tampered.json', release_sha256: sha(Buffer.from(tamText)) })) });
}
call('3e wrong toolchain pin (lean_exe_sha256 changed)', 'PROOF_TOOLCHAIN_MISMATCH', { pol: policyOf(profile({ toolchain: { ...TC_PIN, lean_exe_sha256: flipHex(TC_PIN.lean_exe_sha256) } })) });
call('3e policy pin does not match the manifest (release_sha256 changed)', 'RELEASE_NOT_PINNED', { pol: policyOf(profile({ release_sha256: flipHex(manifestSha) })) });
call('3e policy pin for the verifier does not match (verifier_sha256 changed)', 'VERIFIER_NOT_PINNED', { pol: policyOf(profile({ verifier_sha256: flipHex(profile().verifier_sha256) })) });
{ // a chamber file edited after the manifest was built
  const ch2 = path.join(scratch, 'chamber-edited'); copyTree(chamber, ch2);
  fs.appendFileSync(path.join(ch2, 'candidate', 'lr3_frontend.py'), '# one more line\n');
  call('3e a candidate/ file edited after the manifest was built', 'PROOF_REPLAY_FAILED', { pol: policyOf(profile({ chamber: ch2 })) });
}
call('3e Lean-only receipt, require_second_kernel=true', 'PROOF_REPLAY_FAILED', { receiptText: receiptLean, pol: policyOf(profile({ require_second_kernel: true })) });
{ // the environment variable is missing in the node process
  const saved = process.env.LEAN_RACK_TOOLCHAIN; delete process.env.LEAN_RACK_TOOLCHAIN;
  call('3e LEAN_RACK_TOOLCHAIN not set in the node process', 'PROOF_REPLAY_FAILED');
  process.env.LEAN_RACK_TOOLCHAIN = saved;
}

const failed = results.filter((x) => !x).length;
console.log(`\n${results.length - failed} of ${results.length} expectations held, ${failed} did not; total ${secs(t0)} s; scratch ${flags.has('--keep') ? 'kept in' : 'removed:'} ${scratch}`);
if (!flags.has('--keep')) fs.rmSync(scratch, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
