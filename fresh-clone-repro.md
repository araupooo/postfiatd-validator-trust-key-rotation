# Fresh-Clone Reproduction

```sh
git clone <pack-repo-url> pack && cd pack/scripts
sh run_all.sh --verify-digests
```

Expected final line: `run_all: ALL HARNESSES PASSED` (exit 0).

What the suite does, in order:

1. Verifies the committed deterministic outputs
   (`extract_inventory.log`, `trust_harness.log`,
   `inventories.json`, `../../validator-trust-inventory.md`)
   against `scripts/outputs/SHA256SUMS` before regenerating
   anything; the manifest must list exactly those four files.
2. Resolves the pinned postfiatd commit
   `0085a1ff885d6a446369cf73a4430f75af22be55` from
   `$POSTFIATD_SOURCE`, an existing `scripts/vendor/postfiatd`, or a
   shallow clone by SHA from https://github.com/postfiatorg/postfiatd.git;
   verifies HEAD equals the pin and the tracked tree is clean.
3. Extracts the inventory input files from the pinned git objects
   (`git archive`), regenerates the inventory into a temp tree, and
   requires an empty diff against the committed inventory and
   `inventories.json`.
4. Runs the 148-case trust harness (real Ed25519, byte-exact
   canonical manifest serialization; every case digest distinct).
5. Re-verifies all digests, then proves the negative tests: a
   tampered harness log and a shrunk `SHA256SUMS` both fail.

Offline variant: `POSTFIATD_OFFLINE=1 sh run_all.sh --verify-digests`
skips extractor regeneration (loud warning) and verifies committed
digests plus the harness only. CI never sets this.
