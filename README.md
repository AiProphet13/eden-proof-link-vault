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

1. The policy has a rule for the capability, a valid rule shape, and a known verifier profile, and that profile is complete (see the table under "The policy file"). No rule means no. An incomplete profile is refused with `PROOF_POLICY_INVALID` before anything else is read and before any process is started, because an omitted value would otherwise switch its check off silently.
2. `entry` is an object (null or undefined is refused with `PROOF_GENE_SHAPE`), and `entry.proof_object_hash` is 64 lowercase hex digits.
3. The receipt record is read from the store, which re-hashes it (a record edited on disk makes the store throw, and `checkProof` reports that as `PROOF_MALFORMED`; `PROOF_HASH_MISMATCH` is only reachable with a custom store that does not re-hash). It must be a record of kind `eden.lean-proof.v1` holding a `receipt_text` string of JSON. (The kind string is a fixed format name; it must match what your tooling stores.)
4. `obj` is an object (otherwise `PROOF_GENE_SHAPE`), and the module is exactly one file in canonical form (well-formed UTF-8, LF line ends, no BOM), with no dependencies, and the file's `sha256` field matches its text.
5. The receipt is about those exact bytes (`source_sha256`) and the exact contract the policy pins, says `PROVEN_BY_LEAN_KERNEL`, has a satisfiable precondition, uses only allowed axioms, and repeats every pinned toolchain value.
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
- Each profile: the keys in the table below.

| Profile key | Required | What it must be | If it is omitted or the wrong type |
|---|---|---|---|
| `chamber` | yes | folder holding the verifier | `checkProof` throws (see Known limits); it never authorizes |
| `python` | yes | the interpreter to run | `PROOF_CHECK_ERROR` |
| `verifier`, `release_manifest` | yes | paths inside `chamber` | `checkProof` throws (see Known limits); it never authorizes |
| `verifier_sha256`, `release_sha256` | yes | the SHA-256 pins, 64 lowercase hex digits | `VERIFIER_NOT_PINNED` or `RELEASE_NOT_PINNED` |
| `receipt_schema` | yes | a non-empty string: the exact `schema` a receipt must carry | `PROOF_POLICY_INVALID`, detail names `receipt_schema` |
| `toolchain` | yes | an object with at least one key, every value a non-empty string | `PROOF_POLICY_INVALID`, detail names `toolchain` or `toolchain.<key>` |
| `allowed_axioms` | yes | an array of strings; an empty array is allowed and means no axioms | `PROOF_POLICY_INVALID`, detail names `allowed_axioms` |
| `require_second_kernel` | yes | exactly `true` or `false` | `PROOF_POLICY_INVALID`, detail names `require_second_kernel` |
| `timeout_ms` | no | a non-negative integer number of milliseconds; 0, null or omitted means the 15 minute default | any other value (negative, fractional, text, boolean) gives `PROOF_CHECK_ERROR` |

Every other key in a profile is ignored. The four `PROOF_POLICY_INVALID` rows are checked first, before the profile is used for anything: omitting one never switches its check off, and it never falls back to a laxer default.

- `toolchain`: every key listed is compared with the same key of the receipt's `toolchain` field, and a receipt that lacks the key or has a different value is refused (`PROOF_TOOLCHAIN_MISMATCH`). Keys you do not list are not compared. Pin at least the Lean executable hash, `lean_exe_sha256`. Without a pin nothing in the policy names the Lean build: the verifier replays with whichever toolchain it finds in its own environment and accepts a receipt that matches that one. This check is what ties the receipt to a named toolchain.
- `require_second_kernel`: `true` passes `--require-second-kernel` to the verifier and authorizes only on exit code 0 (the Lean kernel and a second kernel agree); exit code 10 (Lean kernel only) is then refused. `false` omits the flag and authorizes on exit code 0 or 10. The choice is written in the policy, never defaulted.
- `allowed_axioms`: a receipt may list only these axioms. `[]` allows none.

Keep the policy file where only you can write it. Default is deny: a capability with no rule is never authorized.

## Reason codes

Every refusal carries one of these in `reason`. The verdict is `REFUSED` except where marked.

| Reason | Meaning |
|---|---|
| `PROOF_POLICY_MISSING` | the policy has no rule for the capability (default deny) |
| `PROOF_POLICY_INVALID` | the rule is malformed (`proof_required` is not exactly `true` or `false`, or `contract` is not an object), or the selected verifier profile is incomplete or wrongly typed; `detail` names the key |
| `VERIFIER_PROFILE_UNKNOWN` | the rule names a profile the policy does not have |
| `PROOF_GENE_SHAPE` | `entry` or `obj` is not an object, the module is not exactly one file with text, the file's `sha256` is not the hash of its text, or `dependencies` is present and not an array |
| `PROOF_MISSING` | the entry has no `proof_object_hash` |
| `PROOF_MALFORMED` | the hash is not 64 lowercase hex digits, or the record is wrong, unreadable or not JSON |
| `PROOF_NOT_IN_STORE` | no receipt record under that hash (verdict `DEFER`) |
| `PROOF_HASH_MISMATCH` | the record does not hash to its key (only a store that does not re-hash can get here) |
| `PROOF_DOES_NOT_COVER_DEPENDENCIES` | the module lists dependencies, and no proof covers them |
| `NONCANONICAL_SOURCE` | the module text is not well-formed UTF-8 with LF line ends and no BOM |
| `PROOF_WRONG_SCHEMA` | the receipt's `schema` is not the profile's `receipt_schema` |
| `PROOF_NOT_PROVEN` | the receipt's `status` is not `PROVEN_BY_LEAN_KERNEL` |
| `PROOF_SOURCE_MISMATCH` | the receipt is about other bytes than the module |
| `PROOF_CONTRACT_MISMATCH` | the receipt's contract is not the contract the policy pins |
| `PROOF_VACUOUS` | the receipt's precondition is not `satisfiable` |
| `PROOF_AXIOMS` | the receipt lists an axiom that is not in `allowed_axioms` (or no list) |
| `PROOF_TOOLCHAIN_MISMATCH` | a pinned `toolchain` key differs from, or is missing in, the receipt (`detail` is the key) |
| `VERIFIER_NOT_PINNED`, `RELEASE_NOT_PINNED` | the verifier file or release manifest on disk does not match its pin |
| `PROOF_REPLAY_FAILED` | the verifier ran and did not accept (exit code not allowed); `detail` has its last output lines |
| `PROOF_CHECK_ERROR` | the verifier could not be run or finished abnormally (no such interpreter, timeout, no exit status, output too large) |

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

## Using this with Lean-Rack-v0.3

[Lean-Rack-v0.3](https://github.com/AiProphet13/Lean-Rack-v0.3) is the tool this module was written to fit: it makes the Lean proof receipts (schema `eden.lean-rack.receipt/4`), and its `tools/verify_receipt.py` is the verifier `checkProof` runs (same command line; exit 0 = Lean and the second kernel agree, exit 10 = Lean only). The two were run together on 2026-12-23 (one Windows 11 PC, Python 3.12.10, Node v26.15.0, Lean 4.36.0-rc1; Lean-Rack-v0.3 at commit 4414267, whose `candidate/` and `tools/` files are unchanged since; this `proof-link.mjs` with SHA-256 beginning 248622871bc8).

What you have to supply, because Lean-Rack-v0.3 says its scripts were edited after its approved release, so the sealed release manifest cannot match the public copy:

1. A release manifest of your own: a JSON object `{"candidate/lr3_lean.py": "<sha256>", ...}` with one entry per file in the Lean-Rack `candidate/` and `tools/` folders (no subfolders), stored outside those two folders. Its SHA-256 is `release_sha256` in the policy.
2. Receipts issued from that same tree (`lr3_lean.check(...)` under `python -I -B`, with `LEAN_RACK_TOOLCHAIN` set). The receipt binds the hash of every file in `candidate/` and `tools/`; after any edit there, build the manifest again and issue the receipts again.
3. `LEAN_RACK_TOOLCHAIN` in the environment of the Node process that calls `checkProof` (the verifier inherits it). If it is missing the call is refused as `PROOF_REPLAY_FAILED` with an unhelpful `detail`, because the real message goes to stderr.
4. A complete profile: `chamber` = the Lean-Rack folder, `verifier` = `tools/verify_receipt.py` with its `verifier_sha256`, `release_manifest` and `release_sha256` from step 1, `receipt_schema` = `eden.lean-rack.receipt/4`, `toolchain` = `version`, `lean_exe_sha256`, `libleanshared_sha256`, `bin_tree_sha256` and `init_tree_sha256` copied from a receipt (check `lean_exe_sha256` against your own `lean.exe`), `allowed_axioms`, `require_second_kernel` and, optionally, `timeout_ms`.

What was run: one small module (`clamp`) was proved, stored as an `eden.lean-proof.v1` record and accepted by `checkProof` with `ok: true` (`kernel: 'lean+second-kernel'`, 6 to 9 s per call). The script `examples/with-lean-rack/e2e.mjs` does all of it, from scratch copies of both folders, and then runs 11 refusal controls: all 18 expectations held on each of four runs, in 37 to 55 s. Refused with the expected code: one byte changed in the source, a forged receipt for a wrong `clamp`, one byte changed in the manifest (pin unchanged, and re-pinned), a wrong toolchain pin, a wrong manifest pin, a wrong verifier pin, a Lean-Rack file edited after the manifest was built, a Lean-only receipt under `require_second_kernel: true`, and the variable unset. The script needs the Lean toolchain and is written for the Windows layout of its folder (see `examples/with-lean-rack/README.md`).

Not shown: any other program; the test suites of either repository on this pairing; other machines or Lean builds; review by a person. Receipts hold absolute paths of the issuing PC (toolchain and generator files), and the vault stores the receipt text as given: read a receipt before you publish it. A receipt issued with the second kernel requested but unable to run ends with verifier exit 11, which `checkProof` refuses in both settings (read from the code, NOT RUN).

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
- If Python 3 is missing, 27 of the 29 tests in `test/proof-link.test.mjs` are skipped and `node --test` still exits 0. On a bare CI machine, check the skip count.
