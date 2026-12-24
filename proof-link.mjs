// PROOF LINK. Decides whether a module's Lean proof receipt is good enough for its capability.
//
// A capability whose policy says proof_required is authorized only when the receipt
//   1. is the record the catalog entry points to (entry.proof_object_hash; the record is re-hashed from the store),
//   2. is about exactly the module bytes in the object (one file, UTF-8, LF, no BOM) and exactly the contract the policy pins,
//   3. says PROVEN_BY_LEAN_KERNEL, with a satisfiable precondition, only allowed axioms and the pinned Lean toolchain, and
//   4. is reproduced by the pinned verifier, which re-runs Lean in a clean process.
// The receipt producer does not sign receipts, so steps 1-3 alone could be forged: step 4 is what makes the proof real.
// Anything else, including any error while checking, refuses. The module source is parsed by the verifier, never executed.
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { contentHash } from './vault-store.mjs';

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
const fileSha = (p) => { try { return sha256(fs.readFileSync(p)); } catch { return null; } };
const refuse = (reason, detail = null, verdict = 'REFUSED') => ({ ok: false, verdict, reason, detail });
const own = (obj, key) => (obj && typeof key === 'string' && Object.hasOwn(obj, key) ? obj[key] : null);

const isRecord = (v) => v !== null && typeof v === 'object';
const isPlainObject = (v) => isRecord(v) && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const isNonEmptyString = (v) => typeof v === 'string' && v.length > 0;

// Why this exists: the checks below that read the profile (receipt schema, toolchain pins, allowed axioms, second kernel)
// each compare the receipt with a value from the profile. If the profile omits that value, the comparison silently
// disappears (undefined === undefined for the schema, an empty loop for the toolchain, a lax default for the kernel
// rule) and a weaker check would run without any sign of it. So an incomplete or wrongly typed profile is a policy
// error, found before the profile is used for anything and before any process is started.
// Returns null for a complete profile, otherwise the detail string that names the offending key.
function profileProblem(profile) {
  if (!isRecord(profile) || Array.isArray(profile)) return 'the verifier profile must be an object';
  if (!isNonEmptyString(profile.receipt_schema)) return 'receipt_schema must be a non-empty string';
  if (!isPlainObject(profile.toolchain) || Object.keys(profile.toolchain).length === 0) return 'toolchain must be an object with at least one key';
  for (const [key, pinned] of Object.entries(profile.toolchain)) {
    if (!isNonEmptyString(pinned)) return `toolchain.${key} must be a non-empty string`;
  }
  if (!Array.isArray(profile.allowed_axioms) || !profile.allowed_axioms.every((a) => typeof a === 'string')) return 'allowed_axioms must be an array of strings (an empty array means no axioms)';
  if (typeof profile.require_second_kernel !== 'boolean') return 'require_second_kernel must be true or false';
  return null;
}

export function checkProof(input) {
  const { entry, obj, capability, proofPolicy, vault } = input ?? {};
  // Default deny: every capability must say whether it needs a proof.
  const rule = own(proofPolicy?.capabilities, capability);
  if (!rule) return refuse('PROOF_POLICY_MISSING');
  if (rule.proof_required === false) return { ok: true };
  if (rule.proof_required !== true || !rule.contract || typeof rule.contract !== 'object') return refuse('PROOF_POLICY_INVALID');
  const profile = own(proofPolicy.verifier_profiles, rule.verifier_profile);
  if (!profile) return refuse('VERIFIER_PROFILE_UNKNOWN', String(rule.verifier_profile));
  const problem = profileProblem(profile);
  if (problem) return refuse('PROOF_POLICY_INVALID', problem);

  // The receipt the catalog entry points to.
  if (!isRecord(entry)) return refuse('PROOF_GENE_SHAPE', 'entry must be an object');
  if (!entry.proof_object_hash) return refuse('PROOF_MISSING');
  if (!/^[0-9a-f]{64}$/.test(entry.proof_object_hash)) return refuse('PROOF_MALFORMED', 'proof_object_hash');
  let record, receipt;
  try {
    record = vault.get(entry.proof_object_hash);
    if (!record) return refuse('PROOF_NOT_IN_STORE', null, 'DEFER');
    if (contentHash(record) !== entry.proof_object_hash) return refuse('PROOF_HASH_MISMATCH');
    if (record.kind !== 'eden.lean-proof.v1' || typeof record.receipt_text !== 'string') return refuse('PROOF_MALFORMED');
    receipt = JSON.parse(record.receipt_text);
  } catch { return refuse('PROOF_MALFORMED'); }
  if (!receipt || typeof receipt !== 'object') return refuse('PROOF_MALFORMED');

  // The module: one self-contained file in canonical bytes. Nothing unproven rides along (there are no composition proofs).
  if (!isRecord(obj)) return refuse('PROOF_GENE_SHAPE', 'obj must be an object');
  // Omitted or null means no dependencies. Anything else must be an array: a non-array value (an object, a number) has no
  // .length and used to pass as "no dependencies" without being looked at.
  const deps = obj.dependencies ?? [];
  if (!Array.isArray(deps)) return refuse('PROOF_GENE_SHAPE', 'dependencies must be an array');
  if (deps.length) return refuse('PROOF_DOES_NOT_COVER_DEPENDENCIES');
  const files = Array.isArray(obj.files) ? obj.files : [];
  if (files.length !== 1 || typeof files[0]?.text !== 'string') return refuse('PROOF_GENE_SHAPE', 'exactly one source file is required');
  const { path: genePath, text } = files[0];
  if (!text.isWellFormed() || text.includes('\r') || text.charCodeAt(0) === 0xfeff) return refuse('NONCANONICAL_SOURCE');
  const source = Buffer.from(text, 'utf8');
  const sourceSha = sha256(source);
  if (files[0].sha256 !== sourceSha) return refuse('PROOF_GENE_SHAPE', 'the file sha256 is not the sha256 of its text');

  // What the receipt claims (cheap checks first; nothing is believed yet).
  if (receipt.schema !== profile.receipt_schema) return refuse('PROOF_WRONG_SCHEMA', String(receipt.schema));
  if (receipt.status !== 'PROVEN_BY_LEAN_KERNEL') return refuse('PROOF_NOT_PROVEN', String(receipt.status));
  if (receipt.source_sha256 !== sourceSha) return refuse('PROOF_SOURCE_MISMATCH');
  if (!receipt.contract_text || contentHash(receipt.contract_text) !== contentHash(rule.contract)) return refuse('PROOF_CONTRACT_MISMATCH');
  if (receipt.precondition_status !== 'satisfiable') return refuse('PROOF_VACUOUS', String(receipt.precondition_status));
  const allowed = new Set(profile.allowed_axioms);
  if (!Array.isArray(receipt.axioms) || receipt.axioms.some((a) => !allowed.has(a))) return refuse('PROOF_AXIOMS', JSON.stringify(receipt.axioms ?? null));
  for (const [key, pinned] of Object.entries(profile.toolchain)) {
    if (receipt.toolchain?.[key] !== pinned) return refuse('PROOF_TOOLCHAIN_MISMATCH', key);
  }

  const replayed = replay(profile, rule.contract, source, record.receipt_text);
  if (!replayed.ok) return replayed;
  return {
    ok: true,
    proof: { profile: rule.verifier_profile, proof_object_hash: entry.proof_object_hash, source_sha256: sourceSha,
             contract_sha256: receipt.contract_sha256, kernel: replayed.kernel },
    verified_source: { path: genePath, sha256: sourceSha, text },     // a loader must use THESE bytes, never re-read a file
  };
}

// Reproduce the receipt. The verifier and the release manifest are checked against pins that live in the policy,
// not in the verifier folder they describe.
function replay(profile, contract, source, receiptText) {
  const verifier = path.join(profile.chamber, profile.verifier);
  const release = path.join(profile.chamber, profile.release_manifest);
  if (fileSha(verifier) !== profile.verifier_sha256) return refuse('VERIFIER_NOT_PINNED');
  if (fileSha(release) !== profile.release_sha256) return refuse('RELEASE_NOT_PINNED');
  let dir = null;
  try {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rack-proof-'));
    const src = path.join(dir, 'gene.py'), con = path.join(dir, 'contract.json'), rec = path.join(dir, 'receipt.json');
    fs.writeFileSync(src, source);
    fs.writeFileSync(con, JSON.stringify(contract));
    fs.writeFileSync(rec, receiptText);
    const args = ['-I', '-B', verifier, profile.chamber, rec, src, con, '--release', release, '--release-sha256', profile.release_sha256];
    if (profile.require_second_kernel) args.push('--require-second-kernel');
    const run = spawnSync(profile.python, args, { encoding: 'utf8', windowsHide: true, timeout: profile.timeout_ms || 900000, maxBuffer: 4 << 20 });
    if (run.error || run.status === null) return refuse('PROOF_CHECK_ERROR', String(run.error?.code || run.signal || 'no exit status'));
    const accepted = profile.require_second_kernel ? [0] : [0, 10];    // 0 = two kernels agree, 10 = Lean kernel only
    if (!accepted.includes(run.status)) {
      const lines = String(run.stdout || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      return refuse('PROOF_REPLAY_FAILED', `verifier exit ${run.status}: ${lines.slice(-4).join(' | ').slice(0, 600)}`);
    }
    return { ok: true, kernel: run.status === 0 ? 'lean+second-kernel' : 'lean' };
  } catch (e) {
    return refuse('PROOF_CHECK_ERROR', String(e?.code || e?.name));
  } finally {
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
}
