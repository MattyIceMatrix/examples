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

# Cases that pass every check in check.py and are refused only by the drand BLS signature. facts() cannot see that,
# so the expected answer is stated here.
BLS_REFUSES = {
    "beacon_valid": False, "beacon_problem": "BLS signature does not verify",
    "not_before": None, "not_held_at_T": False,
    "stdlib_checks_pass": True, "bls_required": True,
}
NEEDS_BLS = {"beacon-made-up-signature": BLS_REFUSES, "beacon-signature-from-another-round": BLS_REFUSES,
             "beacon-signature-from-another-round-before-started-at": BLS_REFUSES}
# drand default chain, round 6746005: its previous_signature (round 6746004's signature). Its own signature is the
# previous_signature already in the source day. Contributed by Konrad Gruszka (b7n0de) with the paired case.
PREV_SIG_6746005 = ("b1a87ed464d06cd3b36cb520db2104e00da1444765b56d660aa9e226cc9a9ce1f0d0656306384af8c1d9ba5c9580dd260"
                    "fd3aec812f69f47142658ff060290a095c3ca1fe0d9a624644910adb1950df6f69449638a06b206c5c0a5e904ec3500")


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
    madeup = copy.deepcopy(day)  # a round one day later that drand never signed, chain re-hashed
    b = madeup[0]["beacon"]
    b["round"] += 2880
    b["round_time"] += 2880 * 30
    sig = hashlib.sha256(b"made up 1").digest() * 3  # 96 arbitrary bytes
    b["signature"] = sig.hex()
    b["randomness"] = hashlib.sha256(sig).hexdigest()
    b["previous_signature"] = (hashlib.sha256(b"made up 2").digest() * 3).hex()
    madeup = rehash(madeup)
    replayed = copy.deepcopy(day)  # same later round, but the genuine signature of round 6746006 is kept
    replayed[0]["beacon"]["round"] += 2880
    replayed[0]["beacon"]["round_time"] += 2880 * 30
    replayed = rehash(replayed)
    paired = copy.deepcopy(day)  # the same decisions chained from the previous round, 6746005 (genuine values)
    pb = paired[0]["beacon"]
    pb["signature"], pb["previous_signature"] = pb["previous_signature"], PREV_SIG_6746005
    pb["randomness"] = hashlib.sha256(bytes.fromhex(pb["signature"])).hexdigest()
    pb["round"] -= 1
    pb["round_time"] -= 30
    paired = rehash(paired)
    near = copy.deepcopy(day)  # round 6746008, before started_at, with the genuine signature of round 6746006
    near[0]["beacon"]["round"] += 2
    near[0]["beacon"]["round_time"] += 60
    near = rehash(near)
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
        ("beacon-made-up-signature", madeup, after,
         "Round one day later with 96 made-up signature bytes: every check in check.py passes, only the BLS signature check refuses it, no bound."),
        ("beacon-signature-from-another-round", replayed, after,
         "Round one day later with the genuine signature of round 6746006: well formed, but signed for another round, no bound."),
        ("beacon-same-decision-earlier-round", paired, ROUND_TIME - 15,
         "The same decision in a second version of the day whose beacon is round 6746005, chain re-hashed. At this T the bound of this version is already past, so there is no answer; the version with round 6746006 gives not held at T. The bound belongs to the chained entry, not to the decision content."),
        ("beacon-signature-from-another-round-before-started-at", near, ROUND_TIME + 30,
         "Round 6746008 with the genuine signature of round 6746006, chain re-hashed. The round is earlier than started_at, so a started_at check passes too; only the BLS signature check refuses it, no bound."),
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
        exp = {"description": desc, **facts(recs, ENTRY_SEQ, T), **NEEDS_BLS.get(cid, {})}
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
