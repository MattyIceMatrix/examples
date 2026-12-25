#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Check the point-in-time beacon vectors (v1): recompute every expected.json from day.jsonl and query.json.

Usage: python3 check.py <suite-dir>     (exit 0 when every vector agrees)
Stdlib only, no network. It does not check the drand BLS signature (that needs a BLS12-381 library).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pit_beacon import facts  # noqa: E402


def main(suite):
    with open(os.path.join(suite, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    bad = undecided = 0
    for v in manifest["vectors"]:
        d = os.path.join(suite, v["dir"])
        with open(os.path.join(d, "day.jsonl"), encoding="utf-8") as f:
            recs = [json.loads(l) for l in f if l.strip()]
        with open(os.path.join(d, "query.json"), encoding="utf-8") as f:
            q = json.load(f)
        with open(os.path.join(d, "expected.json"), encoding="utf-8") as f:
            exp = json.load(f)
        got = {"description": exp["description"], **facts(recs, q["entry_seq"], q["T"])}
        if exp.get("bls_required"):
            # The checks above pass here by design; only the BLS signature decides, and it is not checked.
            if got["chain_valid"] and got["beacon_valid"]:
                undecided += 1
                print("NO BLS  " + v["id"] + " (all checks here pass; verify the BLS signature to refuse it)")
                continue
        ok = got == exp
        bad += not ok
        print(("agree   " if ok else "DIFFER  ") + v["id"])
    print(f"{len(manifest['vectors']) - bad - undecided} of {len(manifest['vectors'])} vectors agree, "
          f"{undecided} undecided without BLS")
    return 1 if bad or undecided else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
