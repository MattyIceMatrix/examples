# SPDX-License-Identifier: CC0-1.0
"""Shared rules for the point-in-time beacon vectors: chain hashing and the beacon check. Stdlib only, no network."""
import hashlib
import json

DRAND = {"chain_hash": "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce",
         "genesis_time": 1595431050, "period": 30}
CHAIN_V2 = "octa-chain.v2"
HEX = set("0123456789abcdef")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def body(r):
    return {k: v for k, v in r.items() if k != "hash"}


def root_hash(first):
    """v2 root: SHA-256 over the whole first record without "hash", so a beacon in it is covered."""
    return sha(canon(body(first)))


def link_hash(prev, r):
    return sha(prev + canon(body(r)))


def rehash(recs):
    """Recompute every hash in order (used only to build tampered-but-self-consistent cases)."""
    out = [dict(r) for r in recs]
    out[0]["hash"] = root_hash(out[0])
    for i in range(1, len(out)):
        if out[i].get("class") == "END":
            out[i]["head"] = out[i - 1]["hash"]
        out[i]["hash"] = link_hash(out[i - 1]["hash"], out[i])
    return out


def chain_valid(recs):
    if not recs or recs[0].get("class") != "EPOCH_START" or recs[0].get("chain") != CHAIN_V2:
        return False
    if root_hash(recs[0]) != recs[0].get("hash"):
        return False
    for i in range(1, len(recs)):
        if link_hash(recs[i - 1]["hash"], recs[i]) != recs[i].get("hash"):
            return False
    return True


def _hex(s, n):
    return isinstance(s, str) and len(s) == n and set(s) <= HEX


def beacon_problem(b):
    """"" if the beacon passes every check this suite makes; otherwise why not. The BLS signature is NOT checked."""
    if not isinstance(b, dict):
        return "no beacon"
    if b.get("chain_hash") != DRAND["chain_hash"]:
        return "not the drand default chain"
    r = b.get("round")
    if not isinstance(r, int) or isinstance(r, bool) or r < 1:
        return "bad round"
    if not _hex(b.get("signature"), 192):
        return "bad signature"
    if hashlib.sha256(bytes.fromhex(b["signature"])).hexdigest() != b.get("randomness"):
        return "randomness is not SHA-256(signature)"
    if b.get("round_time") != DRAND["genesis_time"] + (r - 1) * DRAND["period"]:
        return "round_time does not match the chain's schedule"
    if b.get("v") == "octa.beacon.drand.v2":
        if not _hex(b.get("previous_signature"), 192) or b["previous_signature"] == b["signature"]:
            return "bad previous_signature"
    return ""


def started_at_problem(recs):
    """"" if the beacon round is at most one period after the first record's own started_at; otherwise why not.

    The producer of the source day stamps started_at, then asks the drand relay, and refuses a round more than
    one period (30 s) ahead of that stamp. So an honest record can carry a round published while the relay was
    being asked: up to one period after started_at, and nothing later. A round beyond that is a record the
    producer would not have written, and can be refused without the BLS signature. started_at is self-declared,
    so this narrows what a forger can claim and never replaces the signature.
    This rule is reported beside facts(), not inside it, so the expected.json of the earlier vectors keep
    their bytes.
    """
    first = recs[0] if recs else {}
    b, s = first.get("beacon"), first.get("started_at")
    if not isinstance(b, dict) or not isinstance(s, int) or isinstance(s, bool):
        return ""
    rt = b.get("round_time")
    if isinstance(rt, int) and rt > s + DRAND["period"]:
        return "beacon round is more than one period after the record's own started_at"
    return ""


def facts(recs, entry_seq, T):
    """Everything expected.json records, derived from the day file and the query alone."""
    ok = chain_valid(recs)
    entry = next((r for r in recs if r.get("class") == "decision" and r.get("seq") == entry_seq), None)
    b = recs[0].get("beacon") if recs else None
    why = beacon_problem(b)
    floor = None
    if ok and not why:
        floor = {"time": b["round_time"], "basis": "independent: public beacon round inside the hashed first record",
                 "beacon": {"chain_hash": b["chain_hash"], "round": b["round"]}}
    return {
        "chain_valid": ok,
        "beacon_valid": not why,
        "beacon_problem": why or None,
        "entry": None if entry is None else {"seq": entry_seq, "hash": entry["hash"], "in_chain": ok},
        "not_before": floor,
        "not_after": None,
        "not_held_at_T": bool(floor) and entry is not None and T < floor["time"],
        "held_at_T": None,
    }
