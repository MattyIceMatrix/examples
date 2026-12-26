#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Check the point-in-time beacon vectors (v1): recompute every expected.json from day.jsonl and query.json.

Usage: python3 check.py <suite-dir>     (exit 0 when every vector agrees)
Stdlib only, no network. With a BLS12-381 library present (py_ecc: `pip install py_ecc`) it also verifies the
drand BLS signature of every beacon, and then every vector is decided; without one, the vectors that only the
signature refuses are reported as undecided and the exit code is 1.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pit_beacon import facts, started_at_problem  # noqa: E402

# drand default chain (pedersen-bls-chained): the group public key, from https://api.drand.sh/8990e7a9.../info
DRAND_PUBLIC_KEY = bytes.fromhex(
    "868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31")


def bls_verdict(beacon):
    """True or False when a BLS12-381 library is present, None when it is not (the caller says undecided).
    Chained scheme: the signature is over SHA-256(previous_signature || round as 8 bytes, big-endian)."""
    try:
        from py_ecc.bls import G2Basic
    except Exception:
        return None
    try:
        msg = hashlib.sha256(bytes.fromhex(beacon["previous_signature"]) + int(beacon["round"]).to_bytes(8, "big")).digest()
        return bool(G2Basic.Verify(DRAND_PUBLIC_KEY, msg, bytes.fromhex(beacon["signature"])))
    except Exception:
        return False  # not a valid curve point, or a field is missing: refused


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
        beacon = recs[0].get("beacon") if recs else None
        bls = bls_verdict(beacon) if got["chain_valid"] and got["beacon_valid"] else None
        if exp.get("bls_required"):
            # Every check in pit_beacon.facts() passes here by design. Two further checks can refuse the case:
            # the started_at rule (stdlib) and the BLS signature (needs a library).
            if got["chain_valid"] and got["beacon_valid"]:
                why = started_at_problem(recs)
                if bls is False:
                    print("agree   " + v["id"] + " (refused: BLS signature does not verify"
                          + ("; also refused by the started_at rule)" if why else ")"))
                elif bls is True:
                    bad += 1
                    print("DIFFER  " + v["id"] + " (the BLS signature verifies, but the vector expects a refusal)")
                elif why:
                    print("agree   " + v["id"] + " (refused by the started_at rule; BLS not checked)")
                else:
                    undecided += 1
                    print("NO BLS  " + v["id"] + " (all stdlib checks pass; verify the BLS signature to refuse it)")
                continue
        elif bls is False:
            bad += 1
            print("DIFFER  " + v["id"] + " (the vector expects a valid beacon, but its BLS signature does not verify)")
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
