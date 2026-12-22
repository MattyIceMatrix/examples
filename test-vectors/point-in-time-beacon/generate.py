#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Build the point-in-time beacon vectors (v1) from source/octa-sample-v2-day.jsonl.

Usage: python3 generate.py <suite-dir>     (writes <suite-dir>/v1/, manifest.json and SHA256SUMS; deterministic)
Stdlib only, no network. Blast radius: writes only under <suite-dir>.
"""
import copy
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pit_beacon import canon, facts, rehash  # noqa: E402

ENTRY_SEQ = 0
ROUND_TIME = 1797811200  # drand default chain round 6746006, 2026-12-21T00:00:00Z


def cases(day):
    honest = day
    edited = copy.deepcopy(day)  # beacon changed after hashing: nothing re-hashed
    edited[0]["beacon"]["round"] -= 1
    edited[0]["beacon"]["round_time"] -= 30
    forged = copy.deepcopy(day)  # randomness not derived from the signature, chain re-hashed so only the beacon fails
    forged[0]["beacon"]["randomness"] = "0" * 64
    forged = rehash(forged)
    moved = copy.deepcopy(day)  # round time moved an hour earlier, chain re-hashed
    moved[0]["beacon"]["round_time"] -= 3600
    moved = rehash(moved)
    before, after = ROUND_TIME - 60, ROUND_TIME + 60
    return [
        ("beacon-T-before-round", honest, before,
         "Honest day. T is 60 s before the beacon round, so the entry provably was not held at T."),
        ("beacon-T-after-round", honest, after,
         "Honest day. T is after the round: the beacon gives no answer; held at T needs not-after evidence, absent here."),
        ("beacon-edited-after-hashing", edited, before,
         "The beacon names the previous round after the root was computed: the root no longer matches, no bound."),
        ("beacon-randomness-not-from-signature", forged, before,
         "Chain re-hashed and self-consistent, but randomness is not SHA-256(signature): beacon refused, no bound."),
        ("beacon-round-time-moved-earlier", moved, before,
         "Chain re-hashed and self-consistent, but round_time is an hour before the round's scheduled time: refused, no bound."),
    ]


def main(suite):
    with open(os.path.join(suite, "source", "octa-sample-v2-day.jsonl"), encoding="utf-8") as f:
        day = [json.loads(l) for l in f if l.strip()]
    manifest = {"version": "v1", "stability": "append-only", "entry_seq": ENTRY_SEQ,
                "generator": "generate.py (stdlib only); deterministic, see README.md", "vectors": []}
    for cid, recs, T, desc in cases(day):
        d = os.path.join(suite, "v1", cid)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "day.jsonl"), "w", encoding="utf-8") as f:
            f.write("".join(canon(r) + "\n" for r in recs))
        query = {"entry_seq": ENTRY_SEQ, "T": T, "tolerance": 0}
        with open(os.path.join(d, "query.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps(query, indent=2, sort_keys=True) + "\n")
        exp = {"description": desc, **facts(recs, ENTRY_SEQ, T)}
        with open(os.path.join(d, "expected.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps(exp, indent=2, sort_keys=True) + "\n")
        manifest["vectors"].append({"id": cid, "dir": f"v1/{cid}", "query": query, "expected": exp})
    with open(os.path.join(suite, "manifest.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    files = ["manifest.json", "generate.py", "check.py", "pit_beacon.py", "source/octa-sample-v2-day.jsonl"]
    for cid, *_ in cases(day):
        files += [f"v1/{cid}/{n}" for n in ("day.jsonl", "query.json", "expected.json")]
    lines = []
    for rel in sorted(files):
        with open(os.path.join(suite, rel), "rb") as f:
            lines.append(f"{hashlib.sha256(f.read()).hexdigest()}  {rel}\n")
    with open(os.path.join(suite, "SHA256SUMS"), "w", encoding="utf-8") as f:
        f.write("".join(lines))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
