#!/usr/bin/env python3
"""Extract validator-trust inventory from a pinned postfiatd tree.

Stdlib only. Reads the manifest / validator-list / overlay / config
sources listed in FILES and writes validator-trust-inventory.md plus
scripts/outputs/inventories.json under --out (pack root). Every row
carries a pinned permalink with exact line numbers taken from the
extracted bytes. The extractor fails loudly if an expected anchor is
absent, so a changed tree cannot silently shrink the inventory.
Output is deterministic: stable order, no timestamps, no hostnames.
SPDX-License-Identifier: MIT
"""
import argparse
import json
import re
import sys
from pathlib import Path

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
BASE = f"https://github.com/postfiatorg/postfiatd/blob/{PIN}"

FILES = [
    "src/xrpld/app/misc/Manifest.h",
    "src/xrpld/app/misc/detail/Manifest.cpp",
    "src/xrpld/app/misc/ValidatorList.h",
    "src/xrpld/app/misc/detail/ValidatorList.cpp",
    "src/xrpld/app/misc/ValidatorSite.h",
    "src/xrpld/app/misc/detail/ValidatorSite.cpp",
    "src/xrpld/overlay/detail/ManifestMessages.h",
    "src/xrpld/overlay/detail/OverlayImpl.cpp",
    "src/xrpld/overlay/detail/PeerImp.cpp",
    "src/xrpld/core/ConfigSections.h",
    "include/xrpl/protocol/detail/sfields.macro",
    "include/xrpl/protocol/HashPrefix.h",
    "include/xrpl/protocol/KeyType.h",
    "src/libxrpl/protocol/PublicKey.cpp",
    "src/libxrpl/protocol/Sign.cpp",
]


def read(src, rel):
    p = src / rel
    if not p.is_file():
        sys.exit(f"extract: missing source file {rel}")
    return p.read_text()


def find(texts, rel, pattern, what):
    m = re.search(pattern, texts[rel], re.M | re.S)
    if not m:
        sys.exit(f"extract: anchor not found: {what} in {rel}")
    line = texts[rel].count("\n", 0, m.start()) + 1
    return m, line


def link(rel, line, end=None):
    frag = f"L{line}" + (f"-L{end}" if end else "")
    return f"[{rel} {frag}]({BASE}/{rel}#{frag})"


def enum_members(texts, rel, enum_name):
    m, start = find(texts, rel, rf"enum class {enum_name}(?:\s*:\s*[\w:]+)? \{{(.*?)\n\}};",
                    enum_name)
    members = []
    body = m.group(1)
    for mm in re.finditer(r"^\s{4}(\w+)(?:\s*=\s*(\d+))?,?\s*$", body, re.M):
        line = texts[rel].count(
            "\n", 0, m.start(1) + mm.start()) + 1
        members.append({"name": mm.group(1),
                        "explicit_value": mm.group(2), "line": line})
    if not members:
        sys.exit(f"extract: enum {enum_name} parsed empty")
    return members, start


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    src = Path(args.source)
    out = Path(args.out)
    texts = {rel: read(src, rel) for rel in FILES}

    inv = {"pin": PIN}

    # Manifest template fields (Manifest.cpp manifestFormat)
    rel = "src/xrpld/app/misc/detail/Manifest.cpp"
    m, tline = find(texts, rel,
                    r"SOTemplate const manifestFormat\{(.*?)\n    \};",
                    "manifestFormat")
    template = []
    for mm in re.finditer(r"\{(sf\w+),\s*(soe\w+)\}", m.group(1)):
        line = texts[rel].count("\n", 0, m.start(1) + mm.start()) + 1
        template.append({"field": mm.group(1), "style": mm.group(2),
                         "line": line})
    if len(template) != 7:
        sys.exit(f"extract: manifestFormat has {len(template)} fields, want 7")
    inv["manifest_template"] = template
    inv["manifest_template_line"] = tline

    # SField type/field codes for the seven fields
    srel = "include/xrpl/protocol/detail/sfields.macro"
    sfields = {}
    for entry in template:
        name = entry["field"]
        mm, line = find(
            texts, srel,
            rf"TYPED_SFIELD\({name},\s+(\w+),\s+(\d+)([^)]*)\)",
            name)
        sfields[name] = {"type": mm.group(1), "code": int(mm.group(2)),
                         "extra": mm.group(3).strip(), "line": line}
    inv["sfields"] = sfields

    # Disposition enums
    for enum_name, rel_e, key in [
            ("ManifestDisposition", "src/xrpld/app/misc/Manifest.h",
             "manifest_dispositions"),
            ("ListDisposition", "src/xrpld/app/misc/ValidatorList.h",
             "list_dispositions"),
            ("PublisherStatus", "src/xrpld/app/misc/ValidatorList.h",
             "publisher_statuses"),
            ("ManifestRateLimitCapPolicy", "src/xrpld/app/misc/Manifest.h",
             "rate_limit_policies")]:
        members, start = enum_members(texts, rel_e, enum_name)
        inv[key] = {"file": rel_e, "line": start, "members": members}

    # Constants
    constants = []
    for rel_c, pattern, name in [
            ("src/xrpld/app/misc/Manifest.h",
             r"defaultMaxUntrustedManifests = (\d+)", "defaultMaxUntrustedManifests"),
            ("src/xrpld/overlay/detail/ManifestMessages.h",
             r"maxManifestBatchCount = (\d+)", "maxManifestBatchCount"),
            ("src/xrpld/overlay/detail/ManifestMessages.h",
             r"maxManifestBatchBytes = ([0-9 *]+);", "maxManifestBatchBytes"),
            ("src/xrpld/overlay/detail/ManifestMessages.h",
             r"maxManifestBytes = (\d+)", "maxManifestBytes"),
            ("src/xrpld/app/misc/ValidatorList.h",
             r"supportedListVersions\[\]\{([0-9, ]+)\}", "supportedListVersions"),
            ("src/xrpld/app/misc/ValidatorList.h",
             r"maxSupportedBlobs = (\d+)", "maxSupportedBlobs")]:
        mm, line = find(texts, rel_c, pattern, name)
        constants.append({"name": name, "value": mm.group(1).strip(),
                          "file": rel_c, "line": line})
    inv["constants"] = constants

    # Quorum formula anchors
    vrel = "src/xrpld/app/misc/detail/ValidatorList.cpp"
    _, qline = find(texts, vrel, r"std::ceil\(effectiveUnlSize \* 0\.67f\)",
                    "quorum 0.67")
    _, qline2 = find(texts, vrel, r"std::ceil\(unlSize \* 0\.6f\)",
                     "quorum 0.6 floor")
    _, tline2 = find(texts, vrel,
                     r"listThreshold_ = \(publisherLists_\.size\(\) < 3\)",
                     "listThreshold default")
    inv["quorum"] = {"effective_factor": "0.67", "floor_factor": "0.6",
                     "file": vrel, "line": qline, "floor_line": qline2,
                     "threshold_default_line": tline2}

    # Config sections
    crel = "src/xrpld/core/ConfigSections.h"
    sections = []
    for mm in re.finditer(
            r'#define (SECTION_\w*(?:VALIDATOR|VALIDATORS)\w*) "([^"]+)"',
            texts[crel]):
        line = texts[crel].count("\n", 0, mm.start()) + 1
        sections.append({"macro": mm.group(1), "section": mm.group(2),
                         "line": line})
    if len(sections) < 8:
        sys.exit(f"extract: only {len(sections)} validator config sections")
    inv["config_sections"] = sections

    # Key types + hash prefix
    _, kline = find(texts, "include/xrpl/protocol/KeyType.h",
                    r"secp256k1 = 0,\s*\n\s*ed25519 = 1", "KeyType")
    _, hline = find(texts, "include/xrpl/protocol/HashPrefix.h",
                    r"manifest = detail::make_hash_prefix\('M', 'A', 'N'\)",
                    "HashPrefix::manifest")
    inv["key_types"] = {"file": "include/xrpl/protocol/KeyType.h",
                        "line": kline, "types": ["secp256k1", "ed25519"]}
    inv["hash_prefix_manifest"] = {
        "file": "include/xrpl/protocol/HashPrefix.h", "line": hline,
        "value": "MAN\\0"}

    # Function anchors (name -> file/line), all must exist
    anchors = []
    for rel_a, pattern, name in [
            (rel, r"^deserializeManifest\(Slice", "deserializeManifest"),
            (rel, r"^Manifest::verify\(\)", "Manifest::verify"),
            (rel, r"^Manifest::revoked\(std::uint32_t", "Manifest::revoked(seq)"),
            (rel, r"^ManifestCache::applyManifest\(", "ManifestCache::applyManifest"),
            (rel, r"^ManifestCache::getSigningKey", "ManifestCache::getSigningKey"),
            (rel, r"^loadValidatorToken", "loadValidatorToken"),
            (vrel, r"^ValidatorList::load\(", "ValidatorList::load"),
            (vrel, r"^ValidatorList::parseBlobs\(std::uint32_t", "parseBlobs(json)"),
            (vrel, r"^ValidatorList::applyLists\(", "ValidatorList::applyLists"),
            (vrel, r"^ValidatorList::applyList\(", "ValidatorList::applyList"),
            (vrel, r"^ValidatorList::verify\(", "ValidatorList::verify"),
            (vrel, r"^ValidatorList::calculateQuorum\(", "calculateQuorum"),
            (vrel, r"^ValidatorList::updateTrusted\(", "updateTrusted"),
            (vrel, r"^ValidatorList::updatePublisherList\(", "updatePublisherList"),
            ("src/xrpld/app/misc/detail/ValidatorSite.cpp",
             r"applyListsAndBroadcast", "ValidatorSite -> applyListsAndBroadcast"),
            ("src/xrpld/overlay/detail/OverlayImpl.cpp",
             r"^OverlayImpl::onManifests\(", "OverlayImpl::onManifests"),
            ("src/xrpld/overlay/detail/PeerImp.cpp",
             r"^PeerImp::onValidatorListMessage\(", "PeerImp::onValidatorListMessage"),
            ("src/libxrpl/protocol/PublicKey.cpp",
             r"^publicKeyType\(Slice", "publicKeyType"),
            ("src/libxrpl/protocol/Sign.cpp",
             r"^verify\(\n    STObject", "verify(STObject)"),
            ]:
        _, line = find(texts, rel_a, pattern, name)
        anchors.append({"name": name, "file": rel_a, "line": line})
    inv["function_anchors"] = anchors

    # ---- render markdown ----
    L = []
    L.append("# Validator Trust and Key-Rotation Inventory")
    L.append("")
    L.append(f"Generated by `scripts/extract_inventory.py` from postfiatd "
             f"commit `{PIN}`. Do not edit by hand; CI regenerates this "
             f"file from the pinned git objects and requires an empty diff.")
    L.append("")
    L.append("## Manifest format (SOTemplate)")
    L.append("")
    L.append(f"Template: {link(rel, tline)}. Field codes: "
             f"{link(srel, min(v['line'] for v in sfields.values()))}.")
    L.append("")
    L.append("| Field | Style | Type | Field code | Signing | Source |")
    L.append("|---|---|---|---|---|---|")
    for entry in template:
        sf = sfields[entry["field"]]
        signing = "notSigning" if "notSigning" in sf["extra"] else "signing"
        L.append(f"| {entry['field']} | {entry['style']} | {sf['type']} "
                 f"| {sf['code']} | {signing} | "
                 f"{link(rel, entry['line'])} {link(srel, sf['line'])} |")
    L.append("")
    for title, key in [("Manifest dispositions", "manifest_dispositions"),
                       ("Validator-list dispositions", "list_dispositions"),
                       ("Publisher statuses", "publisher_statuses"),
                       ("Manifest rate-limit policies",
                        "rate_limit_policies")]:
        e = inv[key]
        L.append(f"## {title}")
        L.append("")
        L.append(f"Enum: {link(e['file'], e['line'])}. Members in "
                 f"declaration order (lower = more desirable where the "
                 f"source says so):")
        L.append("")
        for i, mem in enumerate(e["members"]):
            val = mem["explicit_value"] if mem["explicit_value"] else str(i)
            L.append(f"- `{mem['name']}` (value {val}) — "
                     f"{link(e['file'], mem['line'])}")
        L.append("")
    L.append("## Constants")
    L.append("")
    L.append("| Constant | Value | Source |")
    L.append("|---|---|---|")
    for c in constants:
        L.append(f"| {c['name']} | {c['value']} | "
                 f"{link(c['file'], c['line'])} |")
    L.append("")
    L.append("## Quorum inputs")
    L.append("")
    L.append(f"- Effective factor 0.67: {link(vrel, qline)}")
    L.append(f"- Absolute floor factor 0.6 of UNL size: "
             f"{link(vrel, qline2)}")
    L.append(f"- Default list threshold (1 below 3 publishers, else "
             f"floor(N/2)+1): {link(vrel, tline2)}")
    L.append("")
    L.append("## Config sections")
    L.append("")
    L.append("| Macro | Section | Source |")
    L.append("|---|---|---|")
    for s_ in sections:
        L.append(f"| {s_['macro']} | [{s_['section']}] | "
                 f"{link(crel, s_['line'])} |")
    L.append("")
    L.append("## Key types and signing prefix")
    L.append("")
    L.append(f"- KeyType secp256k1=0, ed25519=1: "
             f"{link(inv['key_types']['file'], kline)}")
    L.append(f"- HashPrefix::manifest = 'MAN' + NUL byte: "
             f"{link(inv['hash_prefix_manifest']['file'], hline)}")
    L.append("")
    L.append("## Function anchors")
    L.append("")
    L.append("| Function | Source |")
    L.append("|---|---|")
    for a in anchors:
        L.append(f"| {a['name']} | {link(a['file'], a['line'])} |")
    L.append("")
    md = "\n".join(L)

    (out / "validator-trust-inventory.md").write_text(md)
    outputs = out / "scripts" / "outputs"
    outputs.mkdir(parents=True, exist_ok=True)
    (outputs / "inventories.json").write_text(
        json.dumps(inv, indent=2, sort_keys=True) + "\n")
    print(f"extract_inventory pinned={PIN}")
    print(f"manifest_template_fields {len(template)}")
    print(f"manifest_dispositions {len(inv['manifest_dispositions']['members'])}")
    print(f"list_dispositions {len(inv['list_dispositions']['members'])}")
    print(f"publisher_statuses {len(inv['publisher_statuses']['members'])}")
    print(f"constants {len(constants)}")
    print(f"config_sections {len(sections)}")
    print(f"function_anchors {len(anchors)}")
    print("extract_inventory: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
