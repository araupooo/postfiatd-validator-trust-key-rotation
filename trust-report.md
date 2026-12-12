# Postfiatd Validator Trust and Key-Rotation Assessment

Pinned source: postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`
(https://github.com/postfiatorg/postfiatd/tree/0085a1ff885d6a446369cf73a4430f75af22be55).
All line citations are to that commit and were taken from a local
checkout verified at that HEAD; the generated
`validator-trust-inventory.md` carries the mechanical inventory
(manifest template, disposition enums, constants, config sections,
function anchors) and CI regenerates it from the pinned git objects
with an empty-diff requirement. The deterministic harness
(`scripts/trust_harness.py`, 148 cases, 0 failures, every case digest
distinct) models the rules below with real Ed25519 signatures and
byte-exact canonical STObject serialization of the manifest fields.
Claims are numbered T1-T24 and mapped to evidence in
`claim-evidence-index.md`.

## 1. Manifests: master key, ephemeral key, sequence, revocation

**T1. Two-key indirection.** A validator's long-lived master key
signs a manifest vouching for a short-lived ephemeral (signing) key;
validations and proposals are signed by the ephemeral secret, so a
compromised ephemeral key is rotated by publishing a manifest with a
higher sequence number, and a compromised master key is revoked by a
manifest with sequence `0xFFFFFFFF`, after which no manifest for
that master can ever supersede it — provided the revocation entry
is retained: a capped (unlisted) revocation can be evicted under
flood pressure, losing the tombstone, after which an old signed
regular manifest is accepted again (case
`cache_capped_revocation_eviction_loses_tombstone`); unpersisted
entries likewise do not survive restart. Listed validator
revocations are uncapped and persisted (persistence predicate:
`validators().listed()`); publisher revocations persist under a
separate predicate (`publisherConfigured()`, revoked included).
A configured `[validator_key_revocation]` for an otherwise
unlisted key is loaded uncapped and reloaded from config at each
startup, but is not guaranteed wallet persistence. The design statement is in the
header comment of `src/xrpld/app/misc/Manifest.h` L37-L79; revocation
is exactly `sequence == numeric_limits<uint32_t>::max()`
(`src/xrpld/app/misc/detail/Manifest.cpp` L240).

**T2. Manifest wire format.** The serialized manifest is an STObject
with a seven-field template: `sfPublicKey` (master, REQUIRED),
`sfMasterSignature` (REQUIRED), `sfSequence` (REQUIRED),
`sfVersion` (DEFAULT), `sfDomain` (OPTIONAL), `sfSigningPubKey`
(ephemeral, OPTIONAL in the template but required by the rules
below), `sfSignature` (OPTIONAL in the template, likewise required
in practice) — `Manifest.cpp` L59-L82, inventoried with type/field
codes in `validator-trust-inventory.md`. Both signature fields are
`notSigning`, so both signatures cover the same bytes:
`HashPrefix::manifest` (`"MAN\0"`) followed by the canonical
serialization without signing fields (`src/libxrpl/protocol/Sign.cpp`
L43-L63, `Manifest::verify` in `Manifest.cpp` L196-L214). The
harness reproduces this serialization byte-exactly for these field
types (field-ID and VL-length encoding, sort by
`fieldCode = type<<16|index`) and signs/verifies real Ed25519 over
it; a typical manifest with domain serializes to 221 bytes
(case `manifest_serialized_size`).

**T3. Key types.** `publicKeyType` accepts exactly two 33-byte
forms: `0xED`-prefixed ed25519 and `0x02`/`0x03`-prefixed
secp256k1 (`src/libxrpl/protocol/PublicKey.cpp` L224-L236).
Ed25519 verification strips the prefix, requires a 64-byte
signature with S below the subgroup order (`ed25519Canonical`,
L172-L189), and verifies over the message directly; secp256k1
verifies over `sha512Half(message)` with DER canonicality checks
(L289-L316). The harness models ed25519 only; secp256k1-shaped keys
pass its deserialize type check (case
`deserialize_secp256k1_shaped_master_passes_type_check`) but their
signatures are not modelled. That is a stated harness limit, not a
property of the pinned code.

**T4. Deserialize rules (no signature check at this stage).**
`deserializeManifest` (`Manifest.cpp` L52-L163) rejects: empty input;
missing required fields; unknown/extra fields (template leftover
check); duplicate fields; a present `sfVersion` of any value —
explicit 0 is rejected by `applyTemplate` as an explicitly-set
default (`src/libxrpl/protocol/STObject.cpp` L196-L202) and nonzero
by the version check, so the field is effectively forbidden on the
wire; bad master/ephemeral key types; a malformed domain (4-128
chars, TOML-domain regex, `Manifest.cpp` L113); a revocation
carrying an ephemeral key or its signature; a regular manifest
missing either; and ephemeral key equal to master key (L148).
Signature validity is deliberately not checked here; callers must
call `Manifest::verify()`.

**T5. Non-canonical field order is accepted.** Manifest parsing
constructs `STObject(SerialIter, sfGeneric)`, which defaults
`requireCanonicalOrder=false`, so a shuffled-but-validly-signed
manifest deserializes and verifies (verification re-serializes
canonically). Duplicate fields still throw. Harness cases
`deserialize_out_of_order_fields_accepted`,
`verify_out_of_order_manifest`,
`deserialize_duplicate_field_rejected`. Consequence: the same
logical manifest has many valid byte representations; relays forward
the received bytes, and hash-based deduplication of manifests (none
exists on the manifest path, see T17) would not collapse them.
Sequence-based staleness is what makes this harmless while the
newer entry is retained (see the eviction boundary in T1).

**T6. Domain is a claim, not an attestation check.** `sfDomain` is
form-checked at deserialize and exposed via
`ManifestCache::getDomain` / validator-info RPC, but nothing in the
pinned manifest or validator-list code fetches or verifies a domain
attestation file (e.g. an `xrp-ledger.toml`) before trusting the
key. Trust comes from list membership (section 3), not from the
domain string. Operators should not treat a manifest domain as
verified identity.

## 2. ManifestCache: sequencing, disposition order, flood bound

**T7. Disposition order: stale before signature.** `applyManifest`
(`Manifest.cpp` L393-L594) decides in this order: `stale`
(sequence <= stored sequence for that master, L411) — decided
*before* signature verification, so a stale manifest with a forged
signature reports `stale`, not `invalid` (case
`cache_stale_before_signature_check`); then `invalid` (either
signature fails, L427); then `badMasterKey` (master key already in
use as another manifest's ephemeral key, L455); then
`badEphemeralKey` (ephemeral key already used as ephemeral or
master elsewhere, L479/L488); then `untrustedCapacity` (capped
policy with a zero bound and a new master key, L546); else
`accepted`, replacing the stored manifest and remapping
ephemeral->master. Equal sequence is stale: rotation requires a
strictly greater sequence, and there is no same-sequence
re-keying. Rotation must also change the ephemeral key: a
higher-sequence manifest reusing its own currently mapped
ephemeral key is `badEphemeralKey` (case
`cache_rotation_same_ephemeral_bad_ephemeral`).

**T8. Revocation is terminal and quiet.** An accepted revocation
removes the ephemeral mapping and stores the revocation; every
later manifest for that master is `stale`, including a second
revocation (cases `cache_accept_revocation`,
`cache_post_revocation_stale`, `cache_second_revocation_stale`).
Two accessor quirks matter for callers: `getManifest` hides revoked
entries while `getManifestIncludingRevoked` returns them (the
latter exists so new peers learn listed-key revocations), and
`getSigningKey` for a revoked (or unknown) master falls back to
returning the master key itself (`Manifest.cpp` L311-L320; case
`cache_revoked_signing_key_fallback_is_master`). Any caller that
uses `getSigningKey` without also checking `revoked()` will treat
the master key as the signing key. For validators, `updateTrusted` excludes revoked masters from
the trusted set, so the fallback does not resurrect a revoked
validator. For publishers it does bite (T12): `verify` checks only
whether the *incoming* manifest is revoked, so after a publisher
revocation, resubmitting the old regular manifest (disposition
`stale`, not `invalid`) plus a blob signed with the publisher
*master* secret verifies, because `getSigningKey` falls back to
the master key (cases
`vl_revoked_publisher_master_signed_blob_accepted`,
`vl_revoked_publisher_ephemeral_signed_blob_invalid`). This
requires the master secret — exactly the key whose compromise
revocation is meant to answer — so publisher revocation stops
ephemeral-key abuse but not a master-key holder. That is the
sharpest finding in this pack.

**T9. Untrusted-manifest flood bound.** Manifests from master keys
on no validator list are admitted under a `capped` policy bounded
by `defaultMaxUntrustedManifests = 1000` (configurable via
`[overlay] max_untrusted_count`); overflow evicts oldest-first,
listed/configured/database manifests are `uncapped`, and becoming
listed frees the slot via `promoteToTrusted` (never reversed on
de-listing). Cases `cache_capped_accepts_then_evicts_oldest`,
`cache_promoted_key_not_evicted`, `cache_capped_zero_capacity`.
Persistence predicates differ by cache
(`Application.cpp` L1675-L1686): validator manifests persist only
if `listed()`, publisher manifests if `publisherConfigured()`
(revoked included), so unlisted gossip does not survive restart.

**T10. Local validator identity.** `[validator_token]` carries a
base64 JSON blob with the manifest and the 32-byte
`validation_secret_key` (`loadValidatorToken`, `Manifest.cpp`
L264-L295); `[validator_key_revocation]` carries a revocation
manifest applied at startup; a configured manifest that is
malformed, or whose disposition is `invalid`, is fatal at startup
(a stale configured manifest bypasses signature verification and
need not be), and a configured revocation that is not actually a
revocation is likewise fatal (`ManifestCache::load`, `Manifest.cpp`
L646-L711, wired in `src/xrpld/app/main/Application.cpp`
L1390-L1432). For token-configured validators the master secret is
never needed by the running node: only the ephemeral secret from
the token signs validations/proposals. Seed-configured validators
(`[validation_seed]`) instead sign with the master key itself, with
no manifest indirection.

## 3. Validator lists (UNL): publishers, blobs, expiry, quorum

**T11. Trust roots are config, not the network.** The trusted set is
built from `[validators]` (local keys, never expire),
`[validator_list_keys]` (publisher master keys), and
`[validator_list_sites]` (URIs fetched periodically; `file`, `http`,
and `https` schemes are all accepted —
`src/xrpld/app/misc/detail/ValidatorSite.cpp` L45-L83 — so transport
authenticity is not required because the blob signature is the
authenticity check, T12). Sites without publisher keys are a config
error. A validator is trusted when its listing count reaches
`listThreshold` (default 1 below 3 publishers, else
floor(N/2)+1; `ValidatorList.cpp` L197-L216) and its master key is
not revoked. The count is occurrences, not distinct publishers:
list entries are sorted but never deduplicated
(`ValidatorList.cpp` L1270-L1297) and the merge walk increments
per occurrence (L1088-L1097), so one configured publisher listing
the same validator twice satisfies a threshold of 2 by itself
(cases `vl_duplicate_entry_counts_twice_toward_threshold`,
`vl_duplicate_entry_removal_decrements_twice`). Threshold
enforcement therefore assumes publisher lists are duplicate-free;
nothing in the pinned code enforces that. the local validator and config-listed keys are seeded
at the threshold so they are not ignored.

**T12. Publisher verification chain.** For each blob,
`ValidatorList::verify` (`ValidatorList.cpp` L1375-L1460) requires:
the publisher manifest's master key is a configured publisher
(else `untrusted`); the publisher manifest applies cleanly to the
publisher manifest cache — a revoked publisher manifest removes the
publisher's list, clears pending lists, and makes further
ephemeral-signed lists fail, with the master-signed exception
documented in T8; the blob signature verifies under the publisher's
current ephemeral key over the raw (base64-decoded) blob bytes
(else `invalid`); and the blob JSON has integer `sequence` and
`expiration`, optional integer `effective`, and a `validators`
array. Publisher key rotation therefore invalidates blobs signed by
the old ephemeral key (cases
`vl_old_ephemeral_after_rotation_invalid`,
`vl_new_ephemeral_after_rotation_accepted`,
`vl_revoked_publisher_untrusted`). Validator manifests embedded in
a list are applied only if their master key is in the global
`keyListings_` set (listed by some publisher or config, not
necessarily by that list) (`updatePublisherList`, L1122-L1141).

**T13. List disposition order.** After the checks in T12, exactly
one disposition is returned, in this pinned order
(`ValidatorList.cpp` L1425-L1458): `invalid` if
`validUntil <= validFrom`; `stale` if sequence < current;
`same_sequence` if equal; `expired` if `validUntil <= now`;
`pending`/`known_sequence` if `validFrom > now`; else `accepted`.
Sequence checks precede expiry checks, so a stale-and-expired list
reports `stale` (case `vl_stale_precedes_expired`), while an
expired list with a higher sequence is still recorded as current
with publisher status `expired` — deliberately, so older lists
cannot reactivate. Future lists are held in `remaining` and rotated
in by `updateTrusted` when effective; if the rotated-in list is
already expired its validators are cleared and the UNL is blocked.

**T14. Blob format versions.** Supported versions are 1 and 2
(`supportedListVersions{1,2}`); `applyLists` rejects other versions
as `unsupported_version` even though `parseBlobs` treats unknown
versions like v2. V1 is a single `blob`+`signature` and must not
carry `blobs_v2`; v2 is a `blobs_v2` array of at most
`maxSupportedBlobs = 5` entries, each with `blob`, `signature`, and
optional per-blob `manifest`, and must not carry v1 fields. Any
malformed entry rejects the whole set. Cases `parseblobs_*`.

**T15. Quorum is 67%/60% in this fork.** `calculateQuorum`
(`ValidatorList.cpp` L1844-L1936) returns
`max(ceil(0.67 * effectiveUnlSize), ceil(0.6 * unlSize))`, where
effective size excludes negative-UNL validators. The source comment
states this explicitly: upstream XRPL uses 80%, this fork uses 67%
for devnet/testnet and "for mainnet, this should be reverted to
80%". Two overrides sit above the formula: a configured
`minimumQuorum` (command line) replaces it entirely with a warning
log, and if unavailable publishers reach
`min(listThreshold, N - listThreshold + 1)` quorum is disabled by
returning `SIZE_MAX`, so no ledger can validate until enough
publishers are available. The pinned expression uses float
literals (`0.67f`/`0.6f`), so the arithmetic is binary32 and
differs from binary64 at boundaries — UNL=50/effective=0 gives 31,
not 30; UNL=1500 gives 1005, not 1006 — and the harness models the
binary32 rounding exactly (cases `quorum_unl50_eff0`,
`quorum_unl100_eff0`, `quorum_unl1500_eff1500`, plus `quorum_*`,
`list_threshold_default_*`). Any safety argument imported from
upstream XRPL's 80% quorum does not transfer to this tree without
re-derivation.

**T16. Trusted signing keys can lag a rotation.** `updateTrusted`
rebuilds `trustedSigningKeys_` only when the trusted *master* set
changes (`ValidatorList.cpp` L2067-L2083). A manifest rotation that
changes a trusted validator's ephemeral key without changing master
membership therefore does not refresh the set returned by
`getQuorumKeys()` until some master is added or removed, while
`trusted(identity)` resolves ephemeral->master dynamically and sees
the new key immediately. The two views of "trusted signing key" can
disagree after a pure rotation. This is read directly from the
pinned code (no harness case: the harness models the cache and
quorum, not `updateTrusted`'s rebuild condition); it is the
clearest implemented-vs-assumed gap in this pack and deserves a
targeted upstream-style test before mainnet reliance.

## 4. Propagation

**T17. Manifest gossip.** Peers exchange `TMManifests` batches
bounded at 500 manifests / 512 KiB per batch and 512 bytes per
manifest (`src/xrpld/overlay/detail/ManifestMessages.h` L19-L24;
the 512-byte cap is above the largest legitimate manifest the
format can carry, ~487 bytes by the source's own accounting).
`OverlayImpl::onManifests` processes every listed manifest but at
most `maxUntrusted` unlisted ones per message, relays only
`accepted` manifests to all peers, persists only listed ones, and
charges the sender `feeModerateBurdenPeer` for unlisted manifests
and `feeInvalidData` for invalid/excess ones. Initial sync sends
every listed key's manifest including revocations, plus a random
sample of at most `maxUntrusted` unlisted live manifests; unlisted
revocations are never sent. There is no hash-suppression on the
manifest path: duplicates are absorbed by the `stale` disposition
and not re-relayed.

**T18. Validator-list gossip.** `TMValidatorList` (v1) and
`TMValidatorListCollection` (v2) propagation is feature-gated
(`ValidatorListPropagation` / `ValidatorList2Propagation`), hash-
suppressed per peer (`PeerImp::onValidatorListMessage`,
`src/xrpld/overlay/detail/PeerImp.cpp` L2148-L2366), and charged by
worst disposition: duplicates `feeUselessData`, stale
`feeInvalidData`, invalid `feeInvalidSignature`. Rebroadcast by
`applyListsAndBroadcast` requires best disposition at most
`known_sequence`, publisher status at most `expired`, and a known
publisher/maxSequence (`ValidatorList.cpp` L976-L994); within that,
expiry is broadcast too, so peers learn a list died rather than
keeping it alive. Connect-time delivery is narrower: only inbound
peers supporting propagation are sent lists, and only from
publishers whose status is `available` (`PeerImp.cpp` L879-L903,
`for_each_available` L1797-L1809).

**T19. What propagation does not do.** Neither path authenticates
the *sender* as entitled to speak for a validator or publisher:
authenticity is entirely in the manifest/blob signatures and in
config-pinned publisher master keys. A peer can relay, delay, or
withhold, but cannot forge a rotation, a revocation, or a list.
Site fetching (T11) and initial-sync
manifest exchange (T17) are alternate dissemination opportunities,
not a delivery bound: unlisted manifests are sampled randomly and
capped, unlisted revocations are excluded, and fetch endpoints may
be unavailable. No peer accountability mechanism in this code
bounds withholding.

## 5. Edge cases and honest absences

**T20. Pending-list `remaining.at(maxSequence)` is invariant-
dependent.** In the future-dated branch, when the incoming
sequence is not greater than `maxSequence` and not already in
`remaining`, the pinned code evaluates
`remaining.at(*maxSequence)` (`ValidatorList.cpp` L1445-L1452),
which throws `std::out_of_range` if `remaining` has no such entry.
Reaching that line requires
`current.sequence < incoming.sequence <= maxSequence`, so
`maxSequence` cannot be the current list there; whether a state
with `maxSequence` absent from `remaining` is reachable through
`applyLists` cleanup and `updateTrusted` rotation was not
established here. The harness case
`vl_pending_remaining_at_gap_invariant_probe` injects that state
directly and is an invariant probe, not evidence of a reachable
defect. Flagged for a targeted state-machine test.

**T21. Negative JSON integers throw.** Blob field checks use
`isInt()`, true only for `intValue`, and `Json::Int` is plain 32-bit `int`
in this tree (booleans and above-INT32_MAX values fail the shape
check; cases `vl_malformed_sequence_bool`,
`vl_malformed_sequence_above_int32`),
then read with `asUInt()`, whose `JSON_ASSERT_MESSAGE` macro throws
`Json::error` on negative values
(`include/xrpl/json/detail/json_assert.h` L26-L28) — it is not a
build-dependent assert and does not wrap. A publisher-signed blob
with `"sequence": -1` therefore throws out of `verify` (case
`vl_negative_sequence_throws_json_error`); peer-path callers catch
exceptions per message. Only a trusted publisher can sign such a
blob, so this is a robustness footgun for publisher tooling, not
an attacker vector; the same applies to `expiration`/`effective`.

**T22. No manifest expiry.** Manifests have no validity window:
sequence is the only freshness mechanism, and a manifest remains
authoritative until superseded or revoked, however old. Expiry
exists only at the validator-list layer (`expiration`/`effective`,
T13) and for publisher status. Likewise there is no key-usage
separation beyond the two signature fields: the ephemeral key that
signs the manifest also signs validations, proposals, and (for
publishers) list blobs.

**T23. Negative UNL is an input, not a trust root.**
`setNegativeUNL` reduces the effective UNL
size in the quorum formula (T15) and filter validations, but they
cannot add a validator to the trusted set; membership still comes
only from T11. (The separate validator-exclusion machinery —
account/transaction restrictions by UNL consensus — is a different
subsystem and is not assessed here.) The 60% floor in T15 is the guard that keeps
negative-UNL shrinkage from lowering quorum below 60% of the full
trusted set.

**T24. Implemented vs assumed, summary.** Implemented and
harness-verified: manifest format/serialization/signing (T2, T4,
T5), disposition orders (T7, T13), rotation/rollback/revocation
(T1, T8), flood bound (T9), publisher chain (T12), blob versions
(T14), quorum arithmetic and threshold defaults (T15). Implemented
and source-cited but not harness-modelled: site fetching and
refresh (T11), gossip charging/relay (T17, T18), startup config
fatality (T10), trusted-signing-key rebuild condition (T16).
Absent in the pinned tree: domain attestation verification (T6),
manifest expiry (T22), sender authentication for gossip (T19),
secp256k1 signature modelling in this harness (T3). Open questions
for a follow-up test: T16 rotation lag, T20 pending-list invariant
reachability. Parser acceptance is modelled including overlong
field-ID rejection and the object-end marker (cases
`deserialize_overlong_field_id_rejected`,
`deserialize_object_end_marker_ignores_trailing`); Ed25519
verification rejects non-canonical R encodings like the pinned
donna implementation, which byte-compares R only and imposes no
canonical-encoding restriction on the public key (case
`ed25519_noncanonical_r_rejected`).

## 6. Reproduction

```sh
cd scripts
sh run_all.sh --verify-digests
```

Expected: exit 0, final line `run_all: ALL HARNESSES PASSED`. The
suite verifies committed outputs against `SHA256SUMS` before
regenerating anything, clones the pinned postfiatd commit shallow
by SHA (or uses `$POSTFIATD_SOURCE`), extracts inventory inputs from
the pinned git objects, requires an empty regeneration diff, runs
the 148-case harness, re-verifies digests, and proves a tampered
output and a shrunk digest manifest both fail verification. See
`fresh-clone-repro.md`.
