# Postfiatd Validator Trust and Key-Rotation Evidence Pack

Source-referenced assessment of postfiatd validator manifests,
ephemeral/master keys, sequencing and revocation, UNL loading and
publisher verification, quorum inputs, and peer propagation, pinned
to postfiatd commit `0085a1ff885d6a446369cf73a4430f75af22be55`,
with a script-extracted inventory and a deterministic verification
harness using real Ed25519 signatures and byte-exact canonical
STObject manifest serialization.

**Measured totals.** 7 manifest template fields, 6 manifest
dispositions, 9 validator-list dispositions, 4 publisher statuses,
11 validator config sections, 19 function anchors. Harness: 148
deterministic cases, 0 failures, covering valid acceptance,
sequence rollback, revocation, wrong-master and wrong-ephemeral
signatures, tampered fields, malformed/missing fields, domain form,
publisher blob acceptance/expiry/pending/stale/same/known
dispositions, blob-format versions, list-threshold defaults, and
quorum computation (this fork: 67% effective, 60% floor). Every
case prints a full SHA-256 over case-id + case-name + inputs +
result; all 148 digests are distinct, asserted in the harness.

## Contents

- `trust-report.md` — assessment, claims T1-T24, implemented vs
  assumed, open questions.
- `validator-trust-inventory.md` — generated inventory (manifest
  fields, enums, constants, config sections, function anchors).
- `claim-evidence-index.md` — every claim mapped to a runnable
  check or pinned source permalink.
- `PERMALINKS.md` — pinned source permalinks and pack-file templates.
- `fresh-clone-repro.md` — clean-checkout reproduction.
- `scripts/extract_inventory.py` — inventory extractor (stdlib only).
- `scripts/trust_harness.py` — trust/key-rotation model + cases.
- `scripts/run_all.sh` — suite driver with digest verification and
  tamper negative tests.
- `scripts/outputs/` — unedited logs, `inventories.json`, `SHA256SUMS`.
- `.github/workflows/ci.yml` — assess + pages jobs.

## Reproduce

```sh
cd scripts
sh run_all.sh --verify-digests
```

Expected: exit 0, final line `run_all: ALL HARNESSES PASSED`.
Committed deterministic outputs are verified against `SHA256SUMS`
before any regeneration; the pinned postfiatd commit is cloned
shallow by SHA (or taken from `$POSTFIATD_SOURCE`), the inventory
is regenerated from the pinned git objects and must diff empty
against the committed file, and tampered outputs are proven to
fail verification.

## Boundary

The harness models rules extracted from the pinned source; it does
not run postfiatd. Manifest serialization and Ed25519 are real;
secp256k1 signatures are not modelled (type check only). See
`trust-report.md` T3 and T24.
