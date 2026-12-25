<!-- SPDX-License-Identifier: CC0-1.0 -->
# Point-in-time test vectors: a not-before bound from a public beacon (v1)

Seven small cases for the design team on point-in-time verification (issue #9), next to the vectors in
`test-vectors/point-in-time` (#10). Those cases have no independent not-before evidence, so none of them can answer
"not held at T". These cases supply that one kind of evidence and nothing else: a public randomness beacon round
(drand, default chain) placed inside the record that the log's root hashes.

If the log's first record carries the beacon and the root is SHA-256 over that whole record, every later entry is
chained from a value nobody could know before the round's publication time. That gives each entry a not-before bound
with an independent basis, which a verifier recomputes from the log alone. No new structure is proposed; the cases
only show how such a bound is checked, and when it must be refused.

## The log

The source day (`source/octa-sample-v2-day.jsonl`) is a sample day written by the OCTA gateway's own chain code
(VLC-1 repository, `examples/beacon-sample-v2`, commit `cf008bf`). It is a sample, not a live day: the three
decisions in it are made up. It is a hash chain, not a Merkle tree:

| | |
|---|---|
| Root | the first record (`EPOCH_START`, `"chain": "octa-chain.v2"`) has `hash = SHA-256(canon(record without "hash"))` |
| Links | every later record has `hash = SHA-256(previous hash hex \|\| canon(record without "hash"))` |
| canon | JSON, keys sorted, no whitespace, integers only |
| Beacon | in `EPOCH_START.beacon`: drand default chain `8990e7a9…`, round 6746006, `round_time` 1797811200 (2026-12-21T00:00:00Z), `randomness`, `signature`, `previous_signature` (round 6746005's signature) |
| Queried entry | the decision with `seq` 0 |

## The cases

| id | T | chain valid | beacon valid | not before | not held at T |
|---|---|---|---|---|---|
| `beacon-T-before-round` | round time − 60 s | yes | yes | round time, independent | **true** |
| `beacon-T-after-round` | round time + 60 s | yes | yes | round time, independent | false |
| `beacon-edited-after-hashing` | round time − 60 s | no | (yes) | none | false |
| `beacon-randomness-not-from-signature` | round time − 60 s | yes | no | none | false |
| `beacon-round-time-moved-earlier` | round time − 60 s | yes | no | none | false |
| `beacon-made-up-signature` | round time + 60 s | yes | no (BLS only) | none | false |
| `beacon-signature-from-another-round` | round time + 60 s | yes | no (BLS only) | none | false |

In the last four cases the whole chain is re-hashed after the change, so the chain itself verifies and only the
beacon check can catch it. In `beacon-edited-after-hashing` nothing is re-hashed; the beacon on its own still
passes, but the root no longer matches, so it bounds nothing.

The last two cases name round 6748886, one day later, and differ only in the signature data. Both pass every check
`pit_beacon.py` makes, so a verifier that skips the BLS signature reports a not-before of 2026-12-22T00:00:00Z and
"not held at T", both wrong. "Round time" in the table is that of the genuine round 6746006.

- `beacon-made-up-signature` has 96 made-up bytes as the signature and `randomness` set to their SHA-256. The bytes are
  not a valid curve point, so checking the signature's format is enough to refuse it.
- `beacon-signature-from-another-round` keeps the genuine signature data of round 6746006. The signature is well
  formed, so only verifying it against the round number refuses it.

## Fields of `expected.json`

| field | meaning |
|---|---|
| `chain_valid` | the root and every link recompute |
| `beacon_valid`, `beacon_problem` | the beacon names the drand default chain; `randomness` is SHA-256 of `signature`; `round_time` is `genesis + (round − 1) × period` (1595431050, 30 s); a v2 beacon also carries a well-formed `previous_signature` |
| `entry` | the queried entry and its hash |
| `not_before` | the round time, with basis "independent: public beacon round inside the hashed first record", only when both checks pass; otherwise `null` |
| `not_after` | `null`: this set carries no anchored checkpoint, so it says nothing about "held at T" |
| `not_held_at_T` | a not-before bound exists and T is before it |
| `held_at_T` | `null`, for the reason above |
| `stdlib_checks_pass`, `bls_required` | only in the last two cases: the checks above pass, and the BLS signature has to be verified to refuse the beacon |

The tolerance is 0. A beacon round's value cannot be known before its publication, so its scheduled time is the
bound; how much lag to allow for publication is a policy choice, as for the other anchor types in #9.

## Not checked here

The drand BLS signature. `check.py` uses only the standard library; checking the signature needs a BLS12-381
library and the chain's public key. With `previous_signature` in the record, it can be checked offline: the signed
message is SHA-256(previous_signature || round as 8 bytes, big-endian).

`check.py` therefore reports the last two cases as undecided and exits 1: a verifier without the BLS check does not
agree on all seven cases.

## Layout

```
README.md           this file
manifest.json       index of the vectors, with the expected answers inline
SHA256SUMS          digest of every file except this README and itself
pit_beacon.py       the hashing rules and the beacon check, shared by the two scripts
generate.py         rebuilds v1/, manifest.json and SHA256SUMS from source/ (deterministic)
check.py            recomputes every expected.json from day.jsonl and query.json
source/octa-sample-v2-day.jsonl
v1/<id>/
  day.jsonl         the day as a verifier receives it
  query.json        entry_seq, T, tolerance
  expected.json     the expected facts and answers
```

## Verify

Run these from this directory. No network, no third-party package.

```
shasum -a 256 -c SHA256SUMS
python3 check.py .
```

`generate.py <dir>` rebuilds the same bytes. A second, separate reader gives the same bounds:
`tools/beacon_floor.py` in the VLC-1 repository (https://github.com/MattyIceMatrix/vlc-1) prints the floor
2026-12-21T00:00:00Z for the two honest cases and refuses the three others.

Drafted with AI assistance; the checks above were run on our side.
