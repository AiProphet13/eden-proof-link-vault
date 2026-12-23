# proof-link and vault-store

Two small, dependency-free Node.js modules.

- `proof-link.mjs` decides whether a module may be authorized. It says yes only if a Lean proof receipt matches the module's exact bytes and a pinned verifier, which you supply, replays the proof. On every other path, including every error, it refuses or throws; it never authorizes (the one case that throws instead of refusing is listed under Known limits).
- `vault-store.mjs` is a content-addressed store in plain files. An object is filed under the SHA-256 of its canonical JSON, raw bytes under the SHA-256 of the bytes. Writes are atomic, and every read is re-hashed.

`proof-link.mjs` imports `vault-store.mjs` for its hash function. Nothing else is imported except Node built-ins.

## What this is not

- It is not a Lean prover and does not make receipts. Receipts and the verifier come from a separate Lean proof tool that you must provide (see "The verifier contract").
- It does not check who made a catalog entry or a stored object. Authenticating those (signatures, access control) is up to the caller. `checkProof` trusts the `entry` and `obj` it is given and checks the proof against them.
- It does not say your contract is the right one. A proof shows the module meets the contract the policy pins, nothing more.
- It is not a sandbox. The module source is never executed by this code; it is written to a temp file and handed to the verifier as data.

## Security model

For a capability whose policy rule says `proof_required: true`, `checkProof` runs these checks in this order and stops at the first failure:

1. The policy has a rule for the capability, a valid rule shape, and a known verifier profile. No rule means no.
2. `entry` is an object (null or undefined is refused with `PROOF_GENE_SHAPE`), and `entry.proof_object_hash` is 64 lowercase hex digits.
3. The receipt record is read from the store, which re-hashes it (a record edited on disk makes the store throw, and `checkProof` reports that as `PROOF_MALFORMED`; `PROOF_HASH_MISMATCH` is only reachable with a custom store that does not re-hash). It must be a record of kind `eden.lean-proof.v1` holding a `receipt_text` string of JSON. (The kind string is a fixed format name; it must match what your tooling stores.)
4. `obj` is an object (otherwise `PROOF_GENE_SHAPE`), and the module is exactly one file in canonical form (well-formed UTF-8, LF line ends, no BOM), with no dependencies, and the file's `sha256` field matches its text.
5. The receipt is about those exact bytes (`source_sha256`) and the exact contract the policy pins, says `PROVEN_BY_LEAN_KERNEL`, has a satisfiable precondition, uses only allowed axioms, and records the pinned toolchain values.
6. The verifier and the release manifest on disk match the SHA-256 pins in the policy.
7. The verifier is run and replays the proof (exit code 0, or 10 when a second kernel is not required).

Steps 1 to 5 only read the receipt, which anyone could forge. Step 7 is what makes the proof real. Any error, missing tool, timeout or other exit code is a refusal. Python is started with an argument list, never through a shell.

A refusal looks like `{ ok: false, verdict: 'REFUSED', reason: 'PROOF_...', detail }`. The verdict is `DEFER` when the receipt record is not in the store yet. Success looks like `{ ok: true, proof: {...}, verified_source: { path, sha256, text } }`. Use `verified_source.text`: those are the bytes that were checked. Never re-read the file.

## Usage

```js
import { VaultStore } from './vault-store.mjs';
import { checkProof } from './proof-link.mjs';
import fs from 'node:fs';

const vault = new VaultStore('./my-vault');                       // creates the folder
const { hash, deduped } = vault.put({ any: 'json', data: [1, 2] }); // key = sha256 of canonical JSON
vault.get(hash);                                                  // the value; throws if the file no longer hashes to its key
const bytes = vault.putBytes(Buffer.from('raw bytes'));           // { hash, deduped }; read back with vault.getBytes(bytes.hash)

const proofPolicy = JSON.parse(fs.readFileSync('./proof-policy.json', 'utf8'));   // your copy of proof-policy.example.json
const decision = checkProof({
  entry: { proof_object_hash: '<hash of the stored receipt record>' },
  obj: { files: [{ path: 'module.py', text: sourceText, sha256: '<sha256 of the UTF-8 bytes of sourceText>' }], dependencies: [] },
  capability: 'example.clamp.v1',
  proofPolicy,
  vault,
});
if (!decision.ok) throw new Error(`${decision.reason} ${decision.detail ?? ''}`);
run(decision.verified_source.text);
```

Store `{ kind: 'eden.lean-proof.v1', receipt_text: JSON.stringify(receipt) }` with `vault.put(...)` to make the receipt record; its hash is `proof_object_hash`.

### The policy file

`proof-policy.example.json` shows the shape. `checkProof` reads only these keys, and ignores any others (the `note` and `what` entries are free text).

- Top level: `capabilities` (an object keyed by capability name) and `verifier_profiles` (an object keyed by profile name).
- Each capability rule: `proof_required` (must be exactly `true` or `false`), `verifier_profile` (a key of `verifier_profiles`), `contract` (an object).
- Each profile: `chamber` (folder holding the verifier), `python` (the interpreter to run), `verifier` and `release_manifest` (paths inside `chamber`), `verifier_sha256` and `release_sha256` (the pins), `receipt_schema` (the exact `schema` string receipts must carry), `toolchain` (key/value pairs the receipt's `toolchain` must repeat exactly), `allowed_axioms` (list), `require_second_kernel` (boolean), `timeout_ms` (number).

Keep the policy file where only you can write it. Default is deny: a capability with no rule is never authorized.

## The verifier contract

`proof-link.mjs` runs this, with no shell, once all earlier checks pass:

```
<python> -I -B <chamber>/<verifier> <chamber> <receipt.json> <module-source> <contract.json> \
         --release <chamber>/<release_manifest> --release-sha256 <release_sha256> [--require-second-kernel]
```

The three files are fresh temp files: the receipt text as stored, the module's exact bytes, and the policy's contract as JSON. The temp folder is removed afterwards. The verifier's exit code decides:

| Exit code | Meaning | Result |
|---|---|---|
| 0 | The replay reproduces the receipt, with a second kernel agreeing | authorized (`kernel: 'lean+second-kernel'`) |
| 10 | The replay reproduces the receipt with the Lean kernel only | authorized, unless `require_second_kernel` is true (`kernel: 'lean'`) |
| anything else, no exit status, a timeout, output over 4 MiB, or failure to start | not reproduced | refused (`PROOF_REPLAY_FAILED` or `PROOF_CHECK_ERROR`) |

The last four stdout lines of a failed run are returned in `detail`.

A compatible verifier must, on its own and in a clean process: re-run Lean on the module source against the contract and compare the result with the receipt (it must not trust the receipt's own claims); refuse a release manifest whose SHA-256 differs from `--release-sha256`; treat the module source as data and never run it; and exit 0 or 10 only when everything agrees. The tests include a small stub verifier that follows this contract, so you can read a working example of the command line and exit codes.

The receipt (the JSON inside `receipt_text`) must carry at least: `schema`, `status` (`PROVEN_BY_LEAN_KERNEL`), `source_sha256`, `contract_text` (the contract object), `contract_sha256`, `precondition_status` (`satisfiable`), `axioms` (list of names) and `toolchain` (object).

## Requirements

- Node.js 20 or later.
- Python 3, only for the verifier you supply (not needed to use `vault-store.mjs`).
- No npm packages.

## Tests

```
node --test
```

Run from this folder. No Lean, network, or other project is needed. The tests build a stub verifier in your temp folder. If Python 3 is not on `PATH` (as `python3` or `python`), the tests that need it are skipped and say so. The tests include killing a writer process at several moments and several processes writing one key at once.

## Known limits

- The store does not fsync the folder after the rename. A killed process cannot leave a torn object, but a power cut right after a write may lose that write.
- Temp files (`.tmp-*`) left by killed writers are never cleaned up. They are harmless and not counted, but they use disk space.
- `has()` and `hasBytes()` only test that the file exists; they do not read or hash it. Use `get()` / `getBytes()` when integrity matters.
- Objects must be plain JSON data. A value that JSON turns into something else (a `Date`, a `Map`, an object with `toJSON`) is keyed by what it looks like in memory but stored as what JSON makes of it, so `get()` will refuse it as corrupt.
- A policy rule with `proof_required: false` authorizes with no proof at all, with or without a receipt. Whoever can edit the policy file controls this. Protect it.
- `timeout_ms` of 0 or a missing value falls back to the 15 minute default.
- Only the verifier file and the release manifest are hashed by `proof-link.mjs`. Anything else in the verifier's folder (for example library code it imports) is not checked by this module, so a write into that folder between the check and the run is not defended. Have your verifier check its own inputs against the release manifest, and keep the folder write-protected.
- A profile that lacks `chamber`, `verifier` or `release_manifest` makes `checkProof` throw instead of returning a refusal. It still never authorizes. Wrap the call in try/catch and treat a throw as a refusal.
- The canonical hash ignores an own key named `__proto__`. A stored object file with an extra `"__proto__"` entry hashes like the file without it, so `get()` does not detect that particular edit.
- `get()` throws a `SyntaxError` on a file that is not valid JSON. Any read error means refuse.
- If Python 3 is missing, 15 of the `proof-link` tests are skipped and `node --test` still exits 0. On a bare CI machine, check the skip count.
