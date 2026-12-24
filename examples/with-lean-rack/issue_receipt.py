"""issue_receipt.py <chamber> <source.py> <contract.json> <out receipt.json> <workdir> [--second]
Issues one Lean-Rack receipt from the given chamber folder. Needs LEAN_RACK_TOOLCHAIN in the environment.
Run as: python -I -B issue_receipt.py ... (the receipt binds the exact code of the chamber's candidate/ and tools/ files)."""
import json
import os
import sys

chamber, src_path, con_path, out_path, workdir = [os.path.abspath(a) for a in sys.argv[1:6]]
second = "--second" in sys.argv[6:]
sys.path.insert(0, os.path.join(chamber, "candidate"))
import lr3_lean as ll  # noqa: E402

source = open(src_path, "rb").read().decode("utf-8")
contract = json.loads(open(con_path, "rb").read().decode("utf-8"))
os.makedirs(workdir, exist_ok=True)
receipt = ll.check(source, contract, workdir, label="pair", mem_gib=4.0, time_s=220, second_kernel=second)
with open(out_path, "wb") as fh:
    fh.write((json.dumps(receipt, indent=1, ensure_ascii=True) + "\n").encode("ascii"))
print("status:", receipt.get("status"), "| second kernel:", (receipt.get("second_kernel") or {}).get("status", "not requested"))
if receipt.get("status") == "UNRESOLVED":
    print("reason:", str(receipt.get("reason"))[:300])
sys.exit(0 if receipt.get("status") == "PROVEN_BY_LEAN_KERNEL" else 1)
