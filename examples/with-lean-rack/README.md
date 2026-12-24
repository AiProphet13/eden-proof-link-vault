# examples/with-lean-rack

`e2e.mjs` runs eden-proof-link-vault and [Lean-Rack-v0.3](https://github.com/AiProphet13/Lean-Rack-v0.3) together, end to end, in scratch copies of both folders (neither source folder is modified). It issues real receipts, builds and pins a release manifest, writes a complete policy, calls `checkProof` (expects `ok: true`) and then runs 11 refusal controls, each of which must be refused with the named reason code. Exit code 0 only if every expectation held. `issue_receipt.py` is a helper the script calls; it has to stay next to it.

Needs: Node 20 or later; Python 3 (3.12.10 was used); the Lean 4.36.0-rc1 toolchain folder (the one with `bin` and `lib`, and `nanoda_bin.exe` in `bin` for the second kernel) named in `LEAN_RACK_TOOLCHAIN`; a clone of Lean-Rack-v0.3. The script is written for the Windows layout of the toolchain (`bin/lean.exe`, `bin/libleanshared.dll`); on another system those two names have to be changed. It was run on one Windows 11 PC only.

Run it from the root of this repository:

```
set LEAN_RACK_TOOLCHAIN=<folder of the Lean toolchain>
set PYTHON=<full path of a real python executable>
node examples/with-lean-rack/e2e.mjs . <folder of the Lean-Rack-v0.3 clone>
```

`PYTHON` matters on Windows, where a bare `python` can be a zero-byte store stub; the script refuses such a stub. `--no-second` skips the second-kernel receipt (use it when `nanoda_bin.exe` is not in the toolchain). `--keep` keeps the scratch copies (policy, vault, receipts, manifest). `E2E_SCRATCH` chooses where the copies go (the folder must exist). If the script stops early, the scratch folder named on its first output line is left behind; delete it by hand.

Measured on 2026-12-23, four runs: all 18 expectations held every time, in 37 to 55 s (51 s on a cold start); with `--no-second` 16 of 16 in 23 s (one run).

What this does not show: any program other than the small `clamp` module; the test suites of either repository on this pairing; other machines or Lean builds; review by a person. The receipt text contains absolute paths of the machine that issued it.
