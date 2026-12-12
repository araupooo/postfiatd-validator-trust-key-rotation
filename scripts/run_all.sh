#!/bin/sh
# run_all.sh - validator-trust / key-rotation evidence suite.
#
# Usage:
#   sh run_all.sh                  regenerate deterministic outputs,
#                                  verify against checked-in SHA256SUMS
#   sh run_all.sh --verify-digests FIRST verify COMMITTED bytes against
#                                  SHA256SUMS (before regeneration),
#                                  then regenerate and verify again,
#                                  plus tamper negative test
#   sh run_all.sh --update-digests regenerate SHA256SUMS (explicit only)
#
# Pinned source: postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
# Source resolution order: $POSTFIATD_SOURCE, scripts/vendor/postfiatd
# (cloned shallow by SHA if absent), else fail. With
# POSTFIATD_OFFLINE=1 and no source, extractor regeneration is skipped
# and committed inventories are verified by digest only (loud warning;
# CI never sets this).
# SPDX-License-Identifier: MIT
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PACK_DIR=$(dirname "$SCRIPT_DIR")
OUT="$SCRIPT_DIR/outputs"
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
VERIFY=0; UPDATE=0
[ "${1:-}" = "--verify-digests" ] && VERIFY=1
[ "${1:-}" = "--update-digests" ] && UPDATE=1
fail() { echo "run_all: FAIL: $*" >&2; exit 1; }
mkdir -p "$OUT"
DETERMINISTIC="extract_inventory.log trust_harness.log inventories.json ../../validator-trust-inventory.md"

check_manifest() {
    # Manifest must list exactly the four deterministic outputs, once
    # each, with 64-hex digests; a shrunk manifest must not pass.
    [ -f "$OUT/SHA256SUMS" ] || fail "SHA256SUMS missing"
    python3 - "$OUT/SHA256SUMS" <<'PYEOF'
import re, sys
expected = ["extract_inventory.log", "trust_harness.log",
            "inventories.json", "../../validator-trust-inventory.md"]
seen = []
for ln in open(sys.argv[1]):
    ln = ln.rstrip("\n")
    m = re.fullmatch(r"([0-9a-f]{64})  (.+)", ln)
    if not m:
        sys.exit(f"run_all: malformed SHA256SUMS line: {ln!r}")
    seen.append(m.group(2))
if sorted(seen) != sorted(expected) or len(seen) != len(expected):
    sys.exit(f"run_all: SHA256SUMS entries {seen} != expected {expected}")
PYEOF
}
if [ "$UPDATE" != 1 ]; then
    check_manifest
    echo "run_all: verifying COMMITTED bytes against manifest (before regeneration)"
    (cd "$OUT" && sha256sum -c SHA256SUMS)
    echo "run_all: committed digests OK"
fi

# Resolve pinned source.
SRC="${POSTFIATD_SOURCE:-}"
if [ -z "$SRC" ] && [ -d "$SCRIPT_DIR/vendor/postfiatd/.git" ]; then
    SRC="$SCRIPT_DIR/vendor/postfiatd"
fi
if [ -z "$SRC" ] && [ "${POSTFIATD_OFFLINE:-0}" != 1 ]; then
    echo "run_all: cloning pinned postfiatd $PIN (shallow, by SHA)"
    mkdir -p "$SCRIPT_DIR/vendor/postfiatd"
    cd "$SCRIPT_DIR/vendor/postfiatd"
    git init -q
    git remote add origin https://github.com/postfiatorg/postfiatd.git 2>/dev/null || true
    git fetch -q --depth 1 origin "$PIN"
    git checkout -q FETCH_HEAD
    SRC="$SCRIPT_DIR/vendor/postfiatd"
    cd "$SCRIPT_DIR"
fi
if [ -n "$SRC" ]; then
    HEAD=$(git -C "$SRC" rev-parse HEAD)
    [ "$HEAD" = "$PIN" ] || fail "source HEAD $HEAD != pinned $PIN"
    if ! git -C "$SRC" diff --quiet || ! git -C "$SRC" diff --cached --quiet; then
        fail "source working tree has tracked modifications; refusing to extract from unpinned bytes"
    fi
    echo "run_all: pinned source verified $HEAD (clean tracked tree)"
    # Extract the exact extractor input files from pinned Git objects
    # (not the working tree), so index-hidden modifications such as
    # assume-unchanged cannot substitute unpinned bytes.
    TMPD=$(mktemp -d)
    trap 'rm -rf "$TMPD"' EXIT INT TERM
    mkdir -p "$TMPD/scripts/outputs" "$TMPD/pinned-src"
    git -C "$SRC" archive "$PIN" \
        src/xrpld/app/misc/Manifest.h \
        src/xrpld/app/misc/detail/Manifest.cpp \
        src/xrpld/app/misc/ValidatorList.h \
        src/xrpld/app/misc/detail/ValidatorList.cpp \
        src/xrpld/app/misc/ValidatorSite.h \
        src/xrpld/app/misc/detail/ValidatorSite.cpp \
        src/xrpld/overlay/detail/ManifestMessages.h \
        src/xrpld/overlay/detail/OverlayImpl.cpp \
        src/xrpld/overlay/detail/PeerImp.cpp \
        src/xrpld/core/ConfigSections.h \
        include/xrpl/protocol/detail/sfields.macro \
        include/xrpl/protocol/HashPrefix.h \
        include/xrpl/protocol/KeyType.h \
        src/libxrpl/protocol/PublicKey.cpp \
        src/libxrpl/protocol/Sign.cpp | tar -x -C "$TMPD/pinned-src"
    echo "run_all: extractor inputs taken from pinned git objects"
    # Regenerate inventories into a temp pack root; diff vs committed
    # must be empty (completeness is checked, not trusted).
    python3 "$SCRIPT_DIR/extract_inventory.py" --source "$TMPD/pinned-src" \
        --out "$TMPD" > "$OUT/extract_inventory.log"
    for f in validator-trust-inventory.md; do
        diff -u "$PACK_DIR/$f" "$TMPD/$f" > /dev/null || \
            fail "regenerated $f differs from committed"
    done
    diff -u "$OUT/inventories.json" "$TMPD/scripts/outputs/inventories.json" \
        > /dev/null || fail "regenerated inventories.json differs"
    echo "run_all: inventory regeneration diff empty"
elif [ "${POSTFIATD_OFFLINE:-0}" = 1 ]; then
    echo "run_all: WARNING POSTFIATD_OFFLINE=1; extractor regeneration SKIPPED, digest verification only"
else
    fail "no pinned source available"
fi

echo "run_all: trust harness"
python3 "$SCRIPT_DIR/trust_harness.py" > "$OUT/trust_harness.log"
grep -q "trust_harness: ALL CHECKS PASSED" "$OUT/trust_harness.log" || \
    fail "trust harness did not pass"
grep -q "extract_inventory: ALL CHECKS PASSED" \
    "$OUT/extract_inventory.log" || fail "extractor log has no PASS marker"

cd "$OUT"
if [ "$UPDATE" = 1 ]; then
    echo "run_all: regenerating SHA256SUMS (explicit --update-digests)"
    # shellcheck disable=SC2086
    sha256sum $DETERMINISTIC > SHA256SUMS
fi
[ -f SHA256SUMS ] || fail "SHA256SUMS missing; run --update-digests"
echo "run_all: verifying deterministic digests"
sha256sum -c SHA256SUMS || fail "digest verification failed"
echo "run_all: digests OK"

if [ "$VERIFY" = 1 ]; then
    echo "run_all: negative digest test (tampered output must fail)"
    NEGD=$(mktemp -d)
    mkdir -p "$NEGD/scripts/outputs"
    cp extract_inventory.log trust_harness.log inventories.json \
        SHA256SUMS "$NEGD/scripts/outputs/"
    cp "$PACK_DIR/validator-trust-inventory.md" "$NEGD/"
    printf 'tampered\n' >> "$NEGD/scripts/outputs/trust_harness.log"
    if (cd "$NEGD/scripts/outputs" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
        fail "negative digest test: tampered log passed verification"
    fi
    # Missing-entry negative test: shrunk manifest must be rejected
    # by the completeness check, not silently pass sha256sum -c.
    head -n 1 SHA256SUMS > "$NEGD/SHA256SUMS.shrunk"
    if python3 - "$NEGD/SHA256SUMS.shrunk" <<'PYEOF' 2>/dev/null
import re, sys
expected = ["extract_inventory.log", "trust_harness.log",
            "inventories.json", "../../validator-trust-inventory.md"]
seen = [re.fullmatch(r"([0-9a-f]{64})  (.+)", ln.rstrip("\n")).group(2)
        for ln in open(sys.argv[1])]
sys.exit(0 if sorted(seen) == sorted(expected) else 1)
PYEOF
    then
        fail "negative manifest test: shrunk manifest accepted"
    fi
    rm -rf "$NEGD"
    echo "run_all: negative digest test OK (tampered log + shrunk manifest rejected)"
fi
echo "run_all: ALL HARNESSES PASSED"
