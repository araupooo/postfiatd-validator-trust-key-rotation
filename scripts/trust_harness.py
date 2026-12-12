#!/usr/bin/env python3
"""Deterministic validator-trust / key-rotation harness (stdlib only).

Models, from the pinned postfiatd source
(0085a1ff885d6a446369cf73a4430f75af22be55):

  * Canonical STObject serialization of the seven manifest fields
    (field type/field codes from include/xrpl/protocol/detail/
    sfields.macro; sort by fieldCode = type<<16|index, STObject.cpp
    getSortedFields; field-ID and VL length encoding, Serializer.cpp
    addFieldID/addEncoded). This is byte-exact for these field types,
    not an abstract tuple.
  * Manifest signing data: HashPrefix::manifest ("MAN\\0") followed by
    the canonical serialization WITHOUT notSigning fields
    (sfSignature, sfMasterSignature), per Sign.cpp verify() and
    Manifest::verify(). Both signatures cover the same bytes.
  * Real Ed25519 (RFC 8032, pure Python below) with the XRPL 0xED
    public-key prefix; verify() strips the prefix and checks the
    64-byte signature with S < subgroup order (ed25519Canonical).
    secp256k1 keys are also accepted by the pinned code
    (publicKeyType: 0x02/0x03, digest = sha512Half) but are NOT
    modelled here; every key in this harness is ed25519. That limit
    is stated, not hidden.
  * deserializeManifest acceptance rules (Manifest.cpp): required /
    optional / default fields, version must be 0 if present, master
    and ephemeral key types, domain form (4-128 chars, TOML-domain
    regex), revocation (sequence == 0xFFFFFFFF) must carry no
    ephemeral key/signature, regular manifests must carry both, and
    ephemeral != master.
  * ManifestCache::applyManifest dispositions and order: stale
    (sequence <= stored) is decided BEFORE signature verification;
    then invalid, badMasterKey, badEphemeralKey; capped untrusted
    bound with oldest-first eviction; revocation supersedes and can
    never be superseded.
  * ValidatorList::verify disposition order for a publisher blob:
    untrusted publisher, revoked/invalid publisher manifest, blob
    signature (publisher ephemeral key over the raw blob bytes),
    JSON field shape, validUntil <= validFrom invalid, stale,
    same_sequence, expired, pending / known_sequence, accepted.
    Note the pinned order: sequence checks precede expiry checks.
  * parseBlobs version 1 / 2 shape rules (maxSupportedBlobs = 5).
  * calculateQuorum: minimumQuorum override; unavailable-publisher
    error threshold min(listThreshold, N-listThreshold+1) disables
    quorum (SIZE_MAX); otherwise max(ceil(0.67*effective),
    ceil(0.6*unl)) -- this fork's 67%/60%, not upstream 80%.
  * Default listThreshold: 1 if fewer than 3 publishers, else
    floor(N/2)+1.
  * Manifest gossip bounds: 512-byte manifest cap, 500-manifest /
    512-KiB batch caps (ManifestMessages.h).

It does not run postfiatd. Every case prints a full 64-char SHA-256
over case-id + case-name + canonical inputs + result, so digests are
unique per case by construction; the harness also asserts pairwise
distinctness of all case digests (case digest_uniqueness_all_cases).
Output is deterministic: fixed seeds, no timestamps, no hostnames.
SPDX-License-Identifier: MIT
"""
import base64
import hashlib
import json
import math
import re
import struct
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
UINT32_MAX = 0xFFFFFFFF
SIZE_MAX = (1 << 64) - 1  # std::size_t on the 64-bit CI platform

# ---------------------------------------------------------------- Ed25519
# RFC 8032 reference mathematics, pure Python (slow but deterministic;
# the case count keeps runtime to a few seconds).
_b = 256
_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * pow(5, _q - 2, _q)) % _q
_B = (_xrecover(_By), _By)


def _to_ext(P):
    x, y = P
    return (x, y, 1, x * y % _q)


def _from_ext(P):
    x, y, z, _t = P
    zi = pow(z, _q - 2, _q)
    return (x * zi % _q, y * zi % _q)


def _ext_add(P, Q):
    # Hisil et al. extended coordinates, a = -1 (RFC 8032 curve).
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    A = (y1 - x1) * (y2 - x2) % _q
    B = (y1 + x1) * (y2 + x2) % _q
    C = 2 * _d * t1 * t2 % _q
    D = 2 * z1 * z2 % _q
    E = (B - A) % _q
    F = (D - C) % _q
    G = (D + C) % _q
    H = (B + A) % _q
    return (E * F % _q, G * H % _q, F * G % _q, E * H % _q)


def _ext_double(P):
    x1, y1, z1, _t1 = P
    A = x1 * x1 % _q
    B = y1 * y1 % _q
    C = 2 * z1 * z1 % _q
    D = (-A) % _q
    E = ((x1 + y1) ** 2 - A - B) % _q
    G = (D + B) % _q
    F = (G - C) % _q
    H = (D - B) % _q
    return (E * F % _q, G * H % _q, F * G % _q, E * H % _q)


def _edwards(P, Q):
    return _from_ext(_ext_add(_to_ext(P), _to_ext(Q)))


def _scalarmult(P, e):
    Q = (0, 1, 1, 0)
    N = _to_ext(P)
    while e:
        if e & 1:
            Q = _ext_add(Q, N)
        N = _ext_double(N)
        e >>= 1
    return _from_ext(Q)


def _encodeint(y):
    return y.to_bytes(32, "little")


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    y = sum(2 ** i * ((s[i // 8] >> (i % 8)) & 1) for i in range(255))
    x = _xrecover(y)
    if x & 1 != ((s[31] >> 7) & 1):
        x = _q - x
    return (x, y)


def _Hint(m):
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, "little")


def ed25519_keypair(seed32):
    h = hashlib.sha512(seed32).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    pk = _encodepoint(_scalarmult(_B, a))
    return pk, (seed32, pk, a, h[32:])


def ed25519_sign(msg, secret):
    seed32, pk, a, prefix = secret
    r = _Hint(prefix + msg) % _l
    R = _encodepoint(_scalarmult(_B, r))
    S = (r + _Hint(R + pk + msg) * a) % _l
    return R + _encodeint(S)


def ed25519_verify(msg, sig, pk32):
    # Mirrors pinned verify(): ed25519Canonical (64 bytes, S < order)
    # then ed25519_sign_open. The equation check is the RFC 8032
    # cofactorless form [S]B = R + [H(R,A,M)]A.
    if len(sig) != 64:
        return False
    S = _decodeint(sig[32:])
    if S >= _l:
        return False
    try:
        R = _decodepoint(sig[:32])
        A = _decodepoint(pk32)
    except Exception:
        return False
    # Pinned ed25519-donna reconstructs the canonical R encoding and
    # compares bytes; non-canonical point encodings are rejected.
    # Donna reconstructs and byte-compares R only; it imposes no
    # canonical-encoding restriction on the public key A.
    if _encodepoint(R) != sig[:32]:
        return False
    y = int.from_bytes(sig[:32], "little") & ((1 << 255) - 1)
    if y >= _q or (R[0] % _q == 0 and sig[31] & 0x80):
        return False
    h = _Hint(sig[:32] + pk32 + msg) % _l
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


def seed(label):
    return hashlib.sha256(("trust-harness:" + label).encode()).digest()


class Key:
    """XRPL ed25519 key: 0xED prefix + 32-byte public key."""

    def __init__(self, label):
        self.label = label
        self.pk32, self.secret = ed25519_keypair(seed(label))
        self.pub = b"\xed" + self.pk32

    def sign(self, msg):
        return ed25519_sign(msg, self.secret)


def public_key_type(pub):
    if len(pub) == 33:
        if pub[0] == 0xED:
            return "ed25519"
        if pub[0] in (0x02, 0x03):
            return "secp256k1"
    return None


def xrpl_verify(pub, msg, sig):
    t = public_key_type(pub)
    if t == "ed25519":
        return ed25519_verify(msg, sig, pub[1:])
    return False  # secp256k1 not modelled (stated in header)


# ------------------------------------------------- canonical serialization
# (name, type_code, field_code, not_signing)
FIELDS = {
    "sfVersion": (1, 16, False),
    "sfSequence": (2, 4, False),
    "sfPublicKey": (7, 1, False),
    "sfSigningPubKey": (7, 3, False),
    "sfSignature": (7, 6, True),
    "sfDomain": (7, 7, False),
    "sfMasterSignature": (7, 18, True),
}


def field_id(type_code, field_code):
    if type_code < 16 and field_code < 16:
        return bytes([(type_code << 4) | field_code])
    if type_code < 16:
        return bytes([type_code << 4, field_code])
    if field_code < 16:
        return bytes([field_code, type_code])
    return bytes([0, type_code, field_code])


def vl_length(n):
    if n <= 192:
        return bytes([n])
    if n <= 12480:
        n -= 193
        return bytes([193 + (n >> 8), n & 0xFF])
    n -= 12481
    return bytes([241 + (n >> 16), (n >> 8) & 0xFF, n & 0xFF])


def serialize_fields(fields, signing_only=False):
    """fields: dict name -> int (UINT16/UINT32) or bytes (VL)."""
    items = []
    for name, value in fields.items():
        tc, fc, not_signing = FIELDS[name]
        if signing_only and not_signing:
            continue
        items.append(((tc << 16) | fc, name, tc, fc, value))
    items.sort(key=lambda t: t[0])
    out = bytearray()
    for _, name, tc, fc, value in items:
        out += field_id(tc, fc)
        if tc == 1:
            out += value.to_bytes(2, "big")
        elif tc == 2:
            out += value.to_bytes(4, "big")
        else:
            out += vl_length(len(value)) + value
    return bytes(out)


def parse_fields(data):
    """Parse manifest fields: any wire order (pinned deserialize does
    not require canonical order), no duplicates, no unknown fields,
    exact consumption. Returns dict or None."""
    by_code = {(tc, fc): name for name, (tc, fc, _) in FIELDS.items()}
    pos = 0
    out = {}
    while pos < len(data):
        b0 = data[pos]
        pos += 1
        hi, lo = b0 >> 4, b0 & 0x0F
        if hi and lo:
            tc, fc = hi, lo
        elif hi:
            if pos >= len(data):
                return None
            tc, fc = hi, data[pos]
            pos += 1
            if fc < 16:
                return None  # overlong: uncommon name out of range
        elif lo:
            if pos >= len(data):
                return None
            fc, tc = lo, data[pos]
            pos += 1
            if tc < 16:
                return None  # overlong: uncommon type out of range
        else:
            if pos + 1 >= len(data):
                return None
            tc, fc = data[pos], data[pos + 1]
            pos += 2
            if tc < 16 or fc < 16:
                return None
        if tc == 14 and fc == 1:
            # Object-end marker: STObject::set stops here and
            # deserializeManifest does not require the iterator to
            # be exhausted, so trailing bytes are ignored.
            return out
        if tc == 15 and fc == 1:
            return None  # illegal end-of-array marker
        name = by_code.get((tc, fc))
        if name is None:
            return None  # unknown/extra field: template rejects it
        if name in out:
            return None  # duplicate field (STObject::set throws)
        # NOTE: canonical order is NOT required on this path:
        # STObject(SerialIter, sfGeneric) defaults
        # requireCanonicalOrder=false.
        if tc == 1:
            if pos + 2 > len(data):
                return None
            out[name] = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2
        elif tc == 2:
            if pos + 4 > len(data):
                return None
            out[name] = int.from_bytes(data[pos:pos + 4], "big")
            pos += 4
        elif tc == 7:
            if pos >= len(data):
                return None
            b = data[pos]
            pos += 1
            if b <= 192:
                n = b
            elif b <= 240:
                if pos >= len(data):
                    return None
                n = 193 + ((b - 193) << 8) + data[pos]
                pos += 1
            else:
                if pos + 1 >= len(data):
                    return None
                n = 12481 + ((b - 241) << 16) + (data[pos] << 8) + data[pos + 1]
                pos += 2
            if pos + n > len(data):
                return None
            out[name] = data[pos:pos + n]
            pos += n
        else:
            return None
    return out


DOMAIN_RE = re.compile(
    r"^((?!-)[a-zA-Z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$")


def properly_formed_domain(domain):
    return 4 <= len(domain) <= 128 and bool(DOMAIN_RE.match(domain))


MANIFEST_PREFIX = b"MAN\x00"


def signing_data(fields):
    return MANIFEST_PREFIX + serialize_fields(fields, signing_only=True)


def build_manifest(master, ephemeral, sequence, domain=None, version=None,
                   master_signer=None, ephemeral_signer=None,
                   omit=(), extra_fields=None):
    """Build serialized manifest bytes, signed like the pinned code:
    both signatures over MAN\\0 + canonical non-signing fields."""
    fields = {"sfPublicKey": master.pub, "sfSequence": sequence}
    if version is not None:
        fields["sfVersion"] = version
    if domain is not None:
        fields["sfDomain"] = domain.encode()
    revoked = sequence == UINT32_MAX
    if not revoked:
        fields["sfSigningPubKey"] = ephemeral.pub
    data = signing_data(fields)
    if not revoked:
        fields["sfSignature"] = (ephemeral_signer or ephemeral).sign(data)
    fields["sfMasterSignature"] = (master_signer or master).sign(data)
    for name in omit:
        fields.pop(name, None)
    if extra_fields:
        fields.update(extra_fields)
    return serialize_fields(fields), fields


def deserialize_manifest(data):
    """Model of deserializeManifest: returns dict or None.
    Does NOT verify signatures (pinned code defers to verify())."""
    if not data:
        return None
    fields = parse_fields(data)
    if fields is None:
        return None
    for required in ("sfPublicKey", "sfMasterSignature", "sfSequence"):
        if required not in fields:
            return None
    if "sfVersion" in fields:
        # sfVersion is soeDEFAULT: explicit 0 is rejected by
        # applyTemplate ("may not be explicitly set to default");
        # nonzero is rejected by deserializeManifest's version check.
        # Either way, any present sfVersion fails.
        return None
    if public_key_type(fields["sfPublicKey"]) is None:
        return None
    seq = fields["sfSequence"]
    domain = ""
    if "sfDomain" in fields:
        try:
            domain = fields["sfDomain"].decode()
        except UnicodeDecodeError:
            return None
        if not properly_formed_domain(domain):
            return None
    has_eph = "sfSigningPubKey" in fields
    has_sig = "sfSignature" in fields
    signing_key = None
    if seq == UINT32_MAX:
        if has_eph or has_sig:
            return None
    else:
        if not has_eph or not has_sig:
            return None
        if public_key_type(fields["sfSigningPubKey"]) is None:
            return None
        signing_key = fields["sfSigningPubKey"]
        if signing_key == fields["sfPublicKey"]:
            return None
    return {
        "serialized": data, "fields": fields,
        "masterKey": fields["sfPublicKey"], "signingKey": signing_key,
        "sequence": seq, "domain": domain,
        "revoked": seq == UINT32_MAX,
    }


def manifest_verify(m):
    if not m["revoked"] and not m["signingKey"]:
        return False
    data = signing_data(m["fields"])
    if not m["revoked"]:
        if not xrpl_verify(m["signingKey"], data, m["fields"]["sfSignature"]):
            return False
    return xrpl_verify(
        m["masterKey"], data, m["fields"]["sfMasterSignature"])


class ManifestCache:
    """Model of ManifestCache::applyManifest + accessors."""

    def __init__(self, max_untrusted=1000):
        self.map = {}
        self.signing_to_master = {}
        self.untrusted = []  # admission order, oldest first
        self.max_untrusted = max_untrusted
        self.seq_counter = 0

    def apply(self, m, capped):
        stored = self.map.get(m["masterKey"])
        # prewriteCheck order: stale, invalid, badMasterKey,
        # badEphemeralKey (signature skipped for stale).
        if stored is not None and m["sequence"] <= stored["sequence"]:
            if not capped and m["masterKey"] in self.untrusted:
                self.untrusted.remove(m["masterKey"])  # promotesStale
            return "stale"
        if not manifest_verify(m):
            return "invalid"
        if m["masterKey"] in self.signing_to_master:
            return "badMasterKey"
        if not m["revoked"]:
            if not m["signingKey"]:
                return "invalid"
            if m["signingKey"] in self.signing_to_master:
                return "badEphemeralKey"
            if m["signingKey"] in self.map:
                return "badEphemeralKey"
        if not capped and m["masterKey"] in self.untrusted:
            self.untrusted.remove(m["masterKey"])
        if stored is None:
            if capped and self.max_untrusted == 0:
                return "untrustedCapacity"
            if not m["revoked"]:
                self.signing_to_master[m["signingKey"]] = m["masterKey"]
            if capped:
                self.untrusted.append(m["masterKey"])
            self.map[m["masterKey"]] = m
            if capped:
                self._evict()
        else:
            if stored["signingKey"]:
                self.signing_to_master.pop(stored["signingKey"], None)
            if not m["revoked"]:
                self.signing_to_master[m["signingKey"]] = m["masterKey"]
            self.map[m["masterKey"]] = m
        self.seq_counter += 1
        return "accepted"

    def _evict(self):
        while len(self.untrusted) > self.max_untrusted and self.untrusted:
            key = self.untrusted.pop(0)
            it = self.map.pop(key, None)
            if it is not None and not it["revoked"] and it["signingKey"]:
                self.signing_to_master.pop(it["signingKey"], None)
            self.seq_counter += 1

    def get_signing_key(self, pk):
        it = self.map.get(pk)
        if it is not None and not it["revoked"]:
            return it["signingKey"]
        return pk  # pinned fallback, incl. revoked (see report)

    def get_master_key(self, pk):
        return self.signing_to_master.get(pk, pk)

    def revoked(self, pk):
        it = self.map.get(pk)
        return bool(it and it["revoked"])

    def promote(self, pk):
        if pk in self.untrusted:
            self.untrusted.remove(pk)


# ------------------------------------------------------- validator lists
def parse_blobs(version, body):
    """Model of ValidatorList::parseBlobs(version, Json body)."""
    if version == 1:
        if not isinstance(body.get("blob"), str) \
                or not isinstance(body.get("signature"), str) \
                or "blobs_v2" in body:
            return []
        return [{"blob": body["blob"], "signature": body["signature"],
                 "manifest": None}]
    # version 2 and default (unknown treated as latest in parseBlobs;
    # applyLists separately rejects unsupported versions)
    blobs = body.get("blobs_v2")
    if not isinstance(blobs, list) or len(blobs) > 5 \
            or "blob" in body or "signature" in body:
        return []
    out = []
    for info in blobs:
        if not isinstance(info, dict) \
                or not isinstance(info.get("signature"), str) \
                or not isinstance(info.get("blob"), str):
            return []
        entry = {"blob": info["blob"], "signature": info["signature"],
                 "manifest": None}
        if "manifest" in info:
            if not isinstance(info["manifest"], str):
                return []
            entry["manifest"] = info["manifest"]
        out.append(entry)
    return out


SUPPORTED_VERSIONS = (1, 2)


def vl_blob_bytes(sequence, expiration, validators, effective=None):
    obj = {"sequence": sequence, "expiration": expiration,
           "validators": validators}
    if effective is not None:
        obj["effective"] = effective
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class PublisherState:
    def __init__(self):
        self.current_sequence = 0
        self.max_sequence = None
        self.remaining = {}  # sequence -> validFrom
        self.status = "unavailable"


def vl_verify(publisher_master_pub, manifest_bytes, blob_b64, sig_hex,
              publishers, publisher_cache, now):
    """Model of ValidatorList::applyList+verify disposition for one
    blob. publishers: dict master_pub -> PublisherState (configured).
    Returns (disposition, parsed_list_or_None)."""
    m = deserialize_manifest(base64.b64decode(manifest_bytes)) \
        if manifest_bytes else None
    if m is None:
        return "invalid", None
    if m["masterKey"] not in publishers:
        return "untrusted", None
    state = publishers[m["masterKey"]]
    revoked = m["revoked"]
    result = publisher_cache.apply(m, capped=False)
    if revoked and result == "accepted":
        state.status = "revoked"
        state.remaining.clear()
    signing_key = publisher_cache.get_signing_key(m["masterKey"])
    # pinned: getSigningKey falls back to master key; revoked check
    # above is what actually blocks a revoked publisher.
    if revoked or not signing_key or result == "invalid":
        return "untrusted", None
    try:
        sig = bytes.fromhex(sig_hex)
        data = base64.b64decode(blob_b64)
    except Exception:
        return "invalid", None
    if not xrpl_verify(signing_key, data, sig):
        return "invalid", None
    try:
        lst = json.loads(data)
    except Exception:
        return "invalid", None
    def is_json_int(v):
        # Json::Int is plain int (32-bit here); isInt() is true
        # only for intValue. Booleans / above-INT32_MAX differ.
        return isinstance(v, int) and not isinstance(v, bool) \
            and -(2 ** 31) <= v <= 2 ** 31 - 1
    if not (isinstance(lst, dict)
            and is_json_int(lst.get("sequence"))
            and is_json_int(lst.get("expiration"))
            and ("effective" not in lst
                 or is_json_int(lst.get("effective")))
            and isinstance(lst.get("validators"), list)):
        return "invalid", None
    if lst["sequence"] < 0 or lst["expiration"] < 0 \
            or lst.get("effective", 0) < 0:
        # asUInt() on a negative intValue throws Json::error via
        # JSON_ASSERT_MESSAGE (not an assert, not a wrap).
        return "throws_json_error", None
    sequence = lst["sequence"]
    valid_from = lst.get("effective", 0)
    valid_until = lst["expiration"]
    if valid_until <= valid_from:
        return "invalid", None
    if sequence < state.current_sequence:
        return "stale", None
    if sequence == state.current_sequence:
        return "same_sequence", None
    if valid_until <= now:
        return "expired", lst
    if valid_from > now:
        if state.max_sequence is None or sequence > state.max_sequence:
            return "pending", lst
        if sequence not in state.remaining:
            # pinned code dereferences remaining.at(maxSequence);
            # if maxSequence is the current list, that throws.
            if state.max_sequence not in state.remaining:
                return "pending_at_max_throws", lst
            if valid_from < state.remaining[state.max_sequence]:
                return "pending", lst
        return "known_sequence", None
    return "accepted", lst


def default_list_threshold(n_publishers):
    return 1 if n_publishers < 3 else n_publishers // 2 + 1


def calculate_quorum(unl, effective, n_publishers, unavailable,
                     list_threshold, minimum_quorum=None):
    if minimum_quorum:
        return minimum_quorum
    if n_publishers:
        error_threshold = min(list_threshold,
                              n_publishers - list_threshold + 1)
        if unavailable >= error_threshold:
            return SIZE_MAX
    # Pinned expression uses float literals (0.67f / 0.6f): the
    # size_t operand converts to binary32 and the product is
    # binary32. Model that rounding exactly; binary64 differs at
    # boundaries (e.g. UNL=50, effective=0 -> 31, not 30).
    def f32(x):
        return struct.unpack("f", struct.pack("f", x))[0]
    return max(math.ceil(f32(f32(effective) * f32(0.67))),
               math.ceil(f32(f32(unl) * f32(0.6))))


# ------------------------------------------------------------------ cases
CASES = []
DIGESTS = []


def case(name, inputs, result, expected):
    cid = len(CASES) + 1
    payload = json.dumps(
        {"case": cid, "name": name, "inputs": inputs, "result": result},
        sort_keys=True, default=str)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    ok = result == expected
    CASES.append((cid, name, result, expected, ok, digest))
    DIGESTS.append(digest)
    print(f"case {cid:03d} {name} result={result} "
          f"expected={expected} {'PASS' if ok else 'FAIL'} "
          f"sha256={digest}")
    return ok


def main():
    print(f"trust_harness pinned={PIN}")
    master = Key("master-A")
    eph1 = Key("ephemeral-A1")
    eph2 = Key("ephemeral-A2")
    other_master = Key("master-B")
    other_eph = Key("ephemeral-B1")
    attacker = Key("attacker")
    pub_master = Key("publisher-master")
    pub_eph = Key("publisher-ephemeral")
    pub_eph2 = Key("publisher-ephemeral-2")

    # --- Ed25519 primitive self-check (RFC 8032 TEST 1 shape) ---
    pk, secret = ed25519_keypair(seed("rfc-shape"))
    sig = ed25519_sign(b"", secret)
    case("ed25519_sign_verify_empty", {"pk": pk.hex()},
         ed25519_verify(b"", sig, pk), True)
    case("ed25519_verify_wrong_msg", {"pk": pk.hex()},
         ed25519_verify(b"x", sig, pk), False)
    bad_s = sig[:32] + _l.to_bytes(32, "little")
    case("ed25519_s_not_less_than_order_rejected", {"s": "order"},
         ed25519_verify(b"", bad_s, pk), False)
    case("ed25519_short_sig_rejected", {"len": 63},
         ed25519_verify(b"", sig[:63], pk), False)

    # --- canonical serialization ---
    raw, fields = build_manifest(master, eph1, 1, domain="example.com")
    case("manifest_serialized_size", {"seq": 1, "domain": "example.com"},
         len(raw), 5 + 35 + 35 + 66 + 13 + 67)  # = 221
    case("manifest_roundtrip_parse", {"hex": raw.hex()},
         parse_fields(raw) == fields, True)
    case("signing_data_prefix", {"prefix": signing_data(fields)[:4].hex()},
         signing_data(fields)[:4], b"MAN\x00")
    sd = signing_data(fields)
    case("signing_data_excludes_both_sigs",
         {"len": len(sd)},
         fields["sfSignature"] not in sd
         and fields["sfMasterSignature"] not in sd, True)
    # field order in canonical bytes: Version, Sequence, PublicKey,
    # SigningPubKey, Signature, Domain, MasterSignature
    raw_v, _ = build_manifest(master, eph1, 1, domain="example.com",
                              version=0)
    case("canonical_field_order_first_bytes",
         {"hex": raw_v[:8].hex()},
         raw_v[:2], bytes([0x10 | 16 - 16, 16]))  # type1 name16 -> 0x10,0x10
    shuffled = serialize_fields(dict(reversed(list(fields.items()))))
    case("serialization_input_order_irrelevant", {"seq": 1},
         shuffled == raw, True)
    case("vl_length_192", {"n": 192}, vl_length(192), bytes([192]))
    case("vl_length_193", {"n": 193}, vl_length(193), bytes([193, 0]))
    case("vl_length_12480", {"n": 12480},
         vl_length(12480), bytes([240, 255]))
    case("vl_length_12481", {"n": 12481},
         vl_length(12481), bytes([241, 0, 0]))

    # --- deserialize rules ---
    m1 = deserialize_manifest(raw)
    case("deserialize_valid", {"seq": 1},
         (m1["sequence"], m1["domain"], m1["revoked"]),
         (1, "example.com", False))
    case("verify_valid_manifest", {"seq": 1}, manifest_verify(m1), True)
    case("deserialize_empty", {"len": 0}, deserialize_manifest(b""), None)
    raw_no_master_sig, _ = build_manifest(master, eph1, 1,
                                          omit=("sfMasterSignature",))
    case("deserialize_missing_master_sig", {"omit": "sfMasterSignature"},
         deserialize_manifest(raw_no_master_sig), None)
    raw_no_seq, _ = build_manifest(master, eph1, 1, omit=("sfSequence",))
    case("deserialize_missing_sequence", {"omit": "sfSequence"},
         deserialize_manifest(raw_no_seq), None)
    raw_no_pub, _ = build_manifest(master, eph1, 1, omit=("sfPublicKey",))
    case("deserialize_missing_public_key", {"omit": "sfPublicKey"},
         deserialize_manifest(raw_no_pub), None)
    raw_no_eph, _ = build_manifest(master, eph1, 1,
                                   omit=("sfSigningPubKey",))
    case("deserialize_missing_ephemeral", {"omit": "sfSigningPubKey"},
         deserialize_manifest(raw_no_eph), None)
    raw_no_eph_sig, _ = build_manifest(master, eph1, 1,
                                       omit=("sfSignature",))
    case("deserialize_missing_ephemeral_sig", {"omit": "sfSignature"},
         deserialize_manifest(raw_no_eph_sig), None)
    raw_v1, _ = build_manifest(master, eph1, 1, version=1)
    case("deserialize_version_1_rejected", {"version": 1},
         deserialize_manifest(raw_v1), None)
    raw_v0, _ = build_manifest(master, eph1, 1, version=0)
    case("deserialize_version_0_explicit_rejected", {"version": 0},
         deserialize_manifest(raw_v0), None)
    for dom, exp in [("example.com", True), ("a.b.co", True),
                     ("-bad.com", False), ("bad-.com", False),
                     ("nodot", False), ("x.c", False),
                     ("a" * 63 + "." + "b" * 60 + ".com", True),
                     ("a" * 63 + "." + "b" * 61 + ".com", False),
                     ("a" * 64 + ".com", False),
                     ("under_score.com", False)]:
        r, _ = build_manifest(master, eph1, 1, domain=dom)
        case(f"domain_{dom[:20]}_{len(dom)}", {"domain": dom},
             deserialize_manifest(r) is not None, exp)
    # ephemeral == master
    same_fields = {"sfPublicKey": master.pub, "sfSequence": 1,
                   "sfSigningPubKey": master.pub}
    d = signing_data(same_fields)
    same_fields["sfSignature"] = master.sign(d)
    same_fields["sfMasterSignature"] = master.sign(d)
    case("deserialize_ephemeral_equals_master", {"seq": 1},
         deserialize_manifest(serialize_fields(same_fields)), None)
    # bad key type byte
    badkey_fields = dict(fields)
    badkey_fields["sfPublicKey"] = b"\x04" + master.pk32
    case("deserialize_bad_master_key_type", {"first": 4},
         deserialize_manifest(serialize_fields(badkey_fields)), None)
    badkey2 = dict(fields)
    badkey2["sfSigningPubKey"] = b"\x04" + eph1.pk32
    case("deserialize_bad_ephemeral_key_type", {"first": 4},
         deserialize_manifest(serialize_fields(badkey2)), None)
    # secp256k1-shaped key passes deserialize (type check only)
    secp_fields = dict(fields)
    secp_fields["sfPublicKey"] = b"\x02" + master.pk32
    case("deserialize_secp256k1_shaped_master_passes_type_check",
         {"first": 2},
         deserialize_manifest(serialize_fields(secp_fields)) is not None,
         True)
    # trailing garbage / truncation
    case("deserialize_trailing_byte", {"extra": 1},
         deserialize_manifest(raw + b"\x00"), None)
    case("deserialize_truncated", {"cut": 10},
         deserialize_manifest(raw[:-10]), None)
    # out-of-order fields on the wire: pinned deserialize does not
    # require canonical order, and verify() re-serializes canonically,
    # so a shuffled-but-validly-signed manifest is accepted.
    order = ["sfPublicKey", "sfMasterSignature", "sfSequence",
             "sfDomain", "sfSignature", "sfSigningPubKey"]
    ooo = b"".join(serialize_fields({k: fields[k]}) for k in order)
    m_ooo = deserialize_manifest(ooo)
    case("deserialize_out_of_order_fields_accepted",
         {"order": ",".join(order)}, m_ooo is not None, True)
    case("verify_out_of_order_manifest", {"order": "shuffled"},
         manifest_verify(m_ooo), True)
    dup = raw + serialize_fields({"sfSequence": 1})
    case("deserialize_duplicate_field_rejected", {"dup": "sfSequence"},
         deserialize_manifest(dup), None)
    # --- signature failures (deserialize ok, verify fails) ---
    raw_wrong_master, _ = build_manifest(master, eph1, 2,
                                         master_signer=attacker)
    mw = deserialize_manifest(raw_wrong_master)
    case("wrong_master_signature_deserializes", {"seq": 2},
         mw is not None, True)
    case("wrong_master_signature_verify_fails", {"seq": 2},
         manifest_verify(mw), False)
    raw_wrong_eph, _ = build_manifest(master, eph1, 2,
                                      ephemeral_signer=attacker)
    case("wrong_ephemeral_signature_verify_fails", {"seq": 2},
         manifest_verify(deserialize_manifest(raw_wrong_eph)), False)
    # tampered ephemeral key after signing (swap in eph2 pub, keep sigs)
    tampered = dict(fields)
    tampered["sfSigningPubKey"] = eph2.pub
    mt = deserialize_manifest(serialize_fields(tampered))
    case("tampered_ephemeral_key_verify_fails", {"swap": "eph2"},
         manifest_verify(mt), False)
    tampered_seq = dict(fields)
    tampered_seq["sfSequence"] = 99
    case("tampered_sequence_verify_fails", {"seq": 99},
         manifest_verify(deserialize_manifest(
             serialize_fields(tampered_seq))), False)
    tampered_dom = dict(fields)
    tampered_dom["sfDomain"] = b"evil.example.com"
    case("tampered_domain_verify_fails", {"domain": "evil.example.com"},
         manifest_verify(deserialize_manifest(
             serialize_fields(tampered_dom))), False)

    # --- revocation shape ---
    raw_rev, _ = build_manifest(master, None, UINT32_MAX)
    mrev = deserialize_manifest(raw_rev)
    case("revocation_deserializes", {"seq": UINT32_MAX},
         (mrev["revoked"], mrev["signingKey"]), (True, None))
    case("revocation_verify_master_only", {"seq": UINT32_MAX},
         manifest_verify(mrev), True)
    rev_with_eph = {"sfPublicKey": master.pub, "sfSequence": UINT32_MAX,
                    "sfSigningPubKey": eph1.pub}
    d = signing_data(rev_with_eph)
    rev_with_eph["sfSignature"] = eph1.sign(d)
    rev_with_eph["sfMasterSignature"] = master.sign(d)
    case("revocation_with_ephemeral_rejected", {"seq": UINT32_MAX},
         deserialize_manifest(serialize_fields(rev_with_eph)), None)
    raw_rev_wrong, _ = build_manifest(master, None, UINT32_MAX,
                                      master_signer=attacker)
    case("revocation_wrong_master_verify_fails", {"seq": UINT32_MAX},
         manifest_verify(deserialize_manifest(raw_rev_wrong)), False)

    # --- ManifestCache apply / rotation / rollback ---
    cache = ManifestCache()
    case("cache_accept_first", {"seq": 1},
         cache.apply(deserialize_manifest(raw), capped=False), "accepted")
    case("cache_get_signing_key", {"master": "A"},
         cache.get_signing_key(master.pub), eph1.pub)
    case("cache_get_master_key_from_ephemeral", {"eph": "A1"},
         cache.get_master_key(eph1.pub), master.pub)
    raw2, _ = build_manifest(master, eph2, 2, domain="example.com")
    case("cache_accept_higher_sequence_rotation", {"seq": 2},
         cache.apply(deserialize_manifest(raw2), capped=False), "accepted")
    case("cache_signing_key_rotated", {"seq": 2},
         cache.get_signing_key(master.pub), eph2.pub)
    case("cache_old_ephemeral_unmapped", {"eph": "A1"},
         cache.get_master_key(eph1.pub), eph1.pub)
    case("cache_equal_sequence_stale", {"seq": 2},
         cache.apply(deserialize_manifest(raw2), capped=False), "stale")
    case("cache_lower_sequence_rollback_stale", {"seq": 1},
         cache.apply(deserialize_manifest(raw), capped=False), "stale")
    # stale decided before signature check: stale + bad sig = stale
    raw_stale_bad, _ = build_manifest(master, eph1, 1,
                                      master_signer=attacker)
    case("cache_stale_before_signature_check", {"seq": 1, "bad_sig": True},
         cache.apply(deserialize_manifest(raw_stale_bad), capped=False),
         "stale")
    raw3_bad, _ = build_manifest(master, eph1, 3, master_signer=attacker)
    case("cache_higher_seq_bad_sig_invalid", {"seq": 3},
         cache.apply(deserialize_manifest(raw3_bad), capped=False),
         "invalid")
    case("cache_invalid_does_not_replace", {"seq": 2},
         cache.get_signing_key(master.pub), eph2.pub)
    # revocation supersedes, then nothing supersedes revocation
    case("cache_accept_revocation", {"seq": UINT32_MAX},
         cache.apply(deserialize_manifest(raw_rev), capped=False),
         "accepted")
    case("cache_revoked_flag", {"master": "A"},
         cache.revoked(master.pub), True)
    case("cache_revoked_signing_key_fallback_is_master",
         {"master": "A"}, cache.get_signing_key(master.pub), master.pub)
    raw_after_rev, _ = build_manifest(master, eph1, UINT32_MAX - 1)
    case("cache_post_revocation_stale", {"seq": UINT32_MAX - 1},
         cache.apply(deserialize_manifest(raw_after_rev), capped=False),
         "stale")
    case("cache_second_revocation_stale", {"seq": UINT32_MAX},
         cache.apply(deserialize_manifest(raw_rev), capped=False), "stale")

    # badMasterKey / badEphemeralKey cross-use
    cache2 = ManifestCache()
    cache2.apply(deserialize_manifest(raw), capped=False)
    # eph1 as master of its own manifest (master key already ephemeral)
    raw_cross, _ = build_manifest(eph1, other_eph, 1)
    case("cache_bad_master_key_cross_use", {"master": "eph1"},
         cache2.apply(deserialize_manifest(raw_cross), capped=False),
         "badMasterKey")
    # other master reusing eph1 as ephemeral
    raw_cross2, _ = build_manifest(other_master, eph1, 1)
    case("cache_bad_ephemeral_key_reuse", {"eph": "eph1"},
         cache2.apply(deserialize_manifest(raw_cross2), capped=False),
         "badEphemeralKey")
    # ephemeral equal to an existing master
    raw_cross3, _ = build_manifest(other_master, master, 1)
    case("cache_bad_ephemeral_is_existing_master", {"eph": "masterA"},
         cache2.apply(deserialize_manifest(raw_cross3), capped=False),
         "badEphemeralKey")

    # capped untrusted bound + eviction + promotion
    cache3 = ManifestCache(max_untrusted=2)
    keys = [Key(f"untrusted-{i}") for i in range(4)]
    ephs = [Key(f"untrusted-eph-{i}") for i in range(4)]
    results = []
    for i in range(3):
        r, _ = build_manifest(keys[i], ephs[i], 1)
        results.append(cache3.apply(deserialize_manifest(r), capped=True))
    case("cache_capped_accepts_then_evicts_oldest",
         {"max_untrusted": 2, "applied": 3},
         (results, keys[0].pub in cache3.map, len(cache3.untrusted)),
         (["accepted"] * 3, False, 2))
    cache3.promote(keys[1].pub)
    r, _ = build_manifest(keys[3], ephs[3], 1)
    cache3.apply(deserialize_manifest(r), capped=True)
    case("cache_promoted_key_not_evicted", {"promoted": 1},
         keys[1].pub in cache3.map and keys[2].pub in cache3.map,
         True)
    cache0 = ManifestCache(max_untrusted=0)
    r, _ = build_manifest(keys[0], ephs[0], 1)
    case("cache_capped_zero_capacity", {"max_untrusted": 0},
         cache0.apply(deserialize_manifest(r), capped=True),
         "untrustedCapacity")
    case("cache_uncapped_zero_capacity_accepts", {"max_untrusted": 0},
         cache0.apply(deserialize_manifest(r), capped=False), "accepted")

    # gossip bounds (constants from ManifestMessages.h)
    case("gossip_manifest_cap_bytes", {"cap": 512},
         len(raw) <= 512, True)
    big_domain_raw, _ = build_manifest(
        master, eph1, 1, domain="a" * 120 + ".example.com")
    case("gossip_oversized_domain_manifest_still_bounded",
         {"len": len(big_domain_raw)}, len(big_domain_raw) <= 512, True)

    # --- parseBlobs shapes ---
    case("parseblobs_v1_ok", {"version": 1},
         len(parse_blobs(1, {"blob": "b", "signature": "s"})), 1)
    case("parseblobs_v1_with_blobs_v2_rejected", {"version": 1},
         parse_blobs(1, {"blob": "b", "signature": "s", "blobs_v2": []}),
         [])
    case("parseblobs_v2_ok", {"version": 2, "n": 2},
         len(parse_blobs(2, {"blobs_v2": [
             {"blob": "b", "signature": "s"},
             {"blob": "b2", "signature": "s2", "manifest": "m"}]})), 2)
    case("parseblobs_v2_six_blobs_rejected", {"version": 2, "n": 6},
         parse_blobs(2, {"blobs_v2": [
             {"blob": "b", "signature": "s"}] * 6}), [])
    case("parseblobs_v2_five_blobs_ok", {"version": 2, "n": 5},
         len(parse_blobs(2, {"blobs_v2": [
             {"blob": "b", "signature": "s"}] * 5})), 5)
    case("parseblobs_v2_with_v1_fields_rejected", {"version": 2},
         parse_blobs(2, {"blobs_v2": [], "blob": "b"}), [])
    case("parseblobs_v2_nonstring_manifest_rejected", {"version": 2},
         parse_blobs(2, {"blobs_v2": [
             {"blob": "b", "signature": "s", "manifest": 7}]}), [])
    case("supported_versions", {"versions": [1, 2]},
         SUPPORTED_VERSIONS, (1, 2))

    # --- VL verify dispositions ---
    now = 1_000_000
    pub_manifest_raw, _ = build_manifest(pub_master, pub_eph, 1)
    pub_manifest_b64 = base64.b64encode(pub_manifest_raw).decode()

    def fresh_publishers(current=0, max_seq=None, remaining=None):
        st = PublisherState()
        st.current_sequence = current
        st.max_sequence = max_seq
        st.remaining = remaining or {}
        return {pub_master.pub: st}, ManifestCache()

    def signed_blob(seq, exp, eff=None, signer=None, validators=None):
        blob = vl_blob_bytes(seq, exp, validators or [], eff)
        sig = (signer or pub_eph).sign(blob)
        return base64.b64encode(blob).decode(), sig.hex()

    pubs, pcache = fresh_publishers()
    blob, sig = signed_blob(1, now + 1000)
    case("vl_accepted", {"seq": 1, "exp": now + 1000},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "accepted")
    pubs, pcache = fresh_publishers(current=5, max_seq=5)
    blob, sig = signed_blob(5, now + 1000)
    case("vl_same_sequence", {"seq": 5, "current": 5},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "same_sequence")
    blob, sig = signed_blob(4, now + 1000)
    case("vl_stale_sequence", {"seq": 4, "current": 5},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "stale")
    # sequence checks precede expiry: stale+expired reports stale
    blob, sig = signed_blob(4, now - 10)
    case("vl_stale_precedes_expired", {"seq": 4, "exp": now - 10},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "stale")
    pubs, pcache = fresh_publishers(current=5, max_seq=5)
    blob, sig = signed_blob(6, now - 10)
    case("vl_expired_higher_sequence", {"seq": 6, "exp": now - 10},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "expired")
    blob, sig = signed_blob(6, now, eff=now)
    case("vl_validuntil_equals_validfrom_invalid",
         {"eff": now, "exp": now},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "invalid")
    blob, sig = signed_blob(6, now + 2000, eff=now + 1000)
    case("vl_pending_future_effective", {"seq": 6, "eff": now + 1000},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "pending")
    pubs, pcache = fresh_publishers(current=5, max_seq=7,
                                    remaining={7: now + 500})
    blob, sig = signed_blob(6, now + 2000, eff=now + 1000)
    case("vl_known_sequence_future", {"seq": 6, "max": 7},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "known_sequence")
    blob, sig = signed_blob(6, now + 2000, eff=now + 100)
    case("vl_pending_out_of_order_earlier_effective",
         {"seq": 6, "eff": now + 100, "max_eff": now + 500},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "pending")
    # pending where maxSequence is current (remaining.at would throw)
    pubs, pcache = fresh_publishers(current=5, max_seq=5, remaining={})
    blob, sig = signed_blob(5, now + 2000, eff=now + 1000)
    # seq == current hits same_sequence first; use seq<max via max=6
    pubs, pcache = fresh_publishers(current=5, max_seq=6, remaining={})
    case("vl_pending_at_maxsequence_gap", {"seq": 5, "max": 6},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "same_sequence")
    blob6, sig6 = signed_blob(6, now + 2000, eff=now + 1000)
    pubs, pcache = fresh_publishers(current=5, max_seq=7, remaining={})
    case("vl_pending_remaining_at_gap_invariant_probe",
         {"seq": 6, "max": 7, "remaining": "empty"},
         vl_verify(pub_master.pub, pub_manifest_b64, blob6, sig6,
                   pubs, pcache, now)[0], "pending_at_max_throws")
    # wrong publisher signing key
    pubs, pcache = fresh_publishers()
    blob, sig = signed_blob(1, now + 1000, signer=attacker)
    case("vl_wrong_publisher_signature_invalid", {"signer": "attacker"},
         vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
                   pubs, pcache, now)[0], "invalid")
    # tampered blob after signing
    blob, sig = signed_blob(1, now + 1000)
    tampered_blob = base64.b64encode(
        vl_blob_bytes(1, now + 9999, [])).decode()
    case("vl_tampered_blob_invalid", {"exp_tampered": now + 9999},
         vl_verify(pub_master.pub, pub_manifest_b64, tampered_blob, sig,
                   pubs, pcache, now)[0], "invalid")
    # untrusted publisher (manifest master not configured)
    stranger_manifest, _ = build_manifest(attacker, other_eph, 1)
    blob, sig = signed_blob(1, now + 1000, signer=other_eph)
    case("vl_untrusted_publisher", {"publisher": "attacker"},
         vl_verify(attacker.pub,
                   base64.b64encode(stranger_manifest).decode(),
                   blob, sig, pubs, pcache, now)[0], "untrusted")
    # publisher manifest with bad master signature
    bad_pub_manifest, _ = build_manifest(pub_master, pub_eph, 1,
                                         master_signer=attacker)
    blob, sig = signed_blob(1, now + 1000)
    pubs, pcache = fresh_publishers()
    case("vl_bad_publisher_manifest_untrusted", {"bad_master_sig": True},
         vl_verify(pub_master.pub,
                   base64.b64encode(bad_pub_manifest).decode(),
                   blob, sig, pubs, pcache, now)[0], "untrusted")
    # publisher rotation: new ephemeral, old-key blob then invalid
    pubs, pcache = fresh_publishers()
    blob, sig = signed_blob(1, now + 1000)
    vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
              pubs, pcache, now)
    pub_manifest2, _ = build_manifest(pub_master, pub_eph2, 2)
    blob2, sig2 = signed_blob(2, now + 1000, signer=pub_eph)
    case("vl_old_ephemeral_after_rotation_invalid", {"manifest_seq": 2},
         vl_verify(pub_master.pub,
                   base64.b64encode(pub_manifest2).decode(),
                   blob2, sig2, pubs, pcache, now)[0], "invalid")
    blob3, sig3 = signed_blob(2, now + 1000, signer=pub_eph2)
    pubs2, pcache2 = fresh_publishers()
    vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
              pubs2, pcache2, now)
    case("vl_new_ephemeral_after_rotation_accepted", {"manifest_seq": 2},
         vl_verify(pub_master.pub,
                   base64.b64encode(pub_manifest2).decode(),
                   blob3, sig3, pubs2, pcache2, now)[0], "accepted")
    # publisher revocation blocks lists
    pub_rev, _ = build_manifest(pub_master, None, UINT32_MAX)
    pubs, pcache = fresh_publishers()
    blob, sig = signed_blob(1, now + 1000)
    case("vl_revoked_publisher_untrusted", {"revoked": True},
         vl_verify(pub_master.pub, base64.b64encode(pub_rev).decode(),
                   blob, sig, pubs, pcache, now)[0], "untrusted")
    case("vl_revoked_publisher_status", {"revoked": True},
         pubs[pub_master.pub].status, "revoked")
    # malformed blob JSON shapes (validly signed)
    for label, obj in [
            ("missing_sequence", {"expiration": now + 1, "validators": []}),
            ("missing_expiration", {"sequence": 1, "validators": []}),
            ("validators_not_array",
             {"sequence": 1, "expiration": now + 1, "validators": {}}),
            ("sequence_string",
             {"sequence": "1", "expiration": now + 1, "validators": []}),
            ("effective_string",
             {"sequence": 1, "expiration": now + 1, "effective": "x",
              "validators": []})]:
        data = json.dumps(obj, sort_keys=True).encode()
        pubs, pcache = fresh_publishers()
        case(f"vl_malformed_{label}", {"shape": label},
             vl_verify(pub_master.pub, pub_manifest_b64,
                       base64.b64encode(data).decode(),
                       pub_eph.sign(data).hex(),
                       pubs, pcache, now)[0], "invalid")
    # negative sequence: asUInt throws Json::error
    data = json.dumps({"sequence": -1, "expiration": now + 1000,
                       "validators": []}, sort_keys=True).encode()
    pubs, pcache = fresh_publishers(current=5, max_seq=5)
    case("vl_negative_sequence_throws_json_error", {"sequence": -1},
         vl_verify(pub_master.pub, pub_manifest_b64,
                   base64.b64encode(data).decode(),
                   pub_eph.sign(data).hex(), pubs, pcache, now)[0],
         "throws_json_error")
    # boolean / oversized JSON integers are not isInt()
    for label, obj in [
            ("sequence_bool", {"sequence": True,
                               "expiration": now + 1000,
                               "validators": []}),
            ("sequence_above_int32", {"sequence": 2 ** 31,
                                      "expiration": now + 1000,
                                      "validators": []})]:
        data = json.dumps(obj, sort_keys=True).encode()
        pubs, pcache = fresh_publishers()
        case(f"vl_malformed_{label}", {"shape": label},
             vl_verify(pub_master.pub, pub_manifest_b64,
                       base64.b64encode(data).decode(),
                       pub_eph.sign(data).hex(),
                       pubs, pcache, now)[0], "invalid")

    # publisher revocation: ephemeral-signed lists blocked, but a
    # stale regular manifest + master-signed blob still verifies
    # (getSigningKey falls back to master; only the incoming
    # manifest's revoked flag is checked)
    pubs, pcache = fresh_publishers()
    blob, sig = signed_blob(1, now + 1000)
    vl_verify(pub_master.pub, pub_manifest_b64, blob, sig,
              pubs, pcache, now)
    vl_verify(pub_master.pub, base64.b64encode(pub_rev).decode(),
              blob, sig, pubs, pcache, now)
    blob_m, sig_m = signed_blob(2, now + 1000, signer=pub_master)
    case("vl_revoked_publisher_master_signed_blob_accepted",
         {"after_revocation": True, "signer": "publisher-master"},
         vl_verify(pub_master.pub, pub_manifest_b64, blob_m, sig_m,
                   pubs, pcache, now)[0], "accepted")
    blob_e, sig_e = signed_blob(2, now + 1000, signer=pub_eph)
    case("vl_revoked_publisher_ephemeral_signed_blob_invalid",
         {"after_revocation": True, "signer": "publisher-ephemeral"},
         vl_verify(pub_master.pub, pub_manifest_b64, blob_e, sig_e,
                   pubs, pcache, now)[0], "invalid")
    # capped revocation evicted -> tombstone lost, old manifest back
    cache4 = ManifestCache(max_untrusted=1)
    r_rev, _ = build_manifest(keys[0], None, UINT32_MAX)
    cache4.apply(deserialize_manifest(r_rev), capped=True)
    r_other, _ = build_manifest(keys[1], ephs[1], 1)
    cache4.apply(deserialize_manifest(r_other), capped=True)
    r_old, _ = build_manifest(keys[0], ephs[0], 1)
    case("cache_capped_revocation_eviction_loses_tombstone",
         {"max_untrusted": 1},
         cache4.apply(deserialize_manifest(r_old), capped=True),
         "accepted")
    # rotation reusing the same ephemeral key is rejected
    cache5 = ManifestCache()
    cache5.apply(deserialize_manifest(raw), capped=False)
    raw_same_eph, _ = build_manifest(master, eph1, 2)
    case("cache_rotation_same_ephemeral_bad_ephemeral",
         {"seq": 2, "eph": "same"},
         cache5.apply(deserialize_manifest(raw_same_eph), capped=False),
         "badEphemeralKey")
    # overlong field-ID encoding rejected; object-end marker stops parse
    seq_part = serialize_fields({"sfSequence": fields["sfSequence"]})
    overlong = raw.replace(seq_part, bytes([0x20, 0x04])
                           + fields["sfSequence"].to_bytes(4, "big"), 1)
    case("deserialize_overlong_field_id_rejected",
         {"header": "0x20 0x04"},
         deserialize_manifest(overlong), None)
    case("deserialize_object_end_marker_ignores_trailing",
         {"marker": "0xE1"},
         deserialize_manifest(raw + b"\xe1trailing") is not None, True)
    # non-canonical R encoding rejected (identity point, y=1 with
    # sign bit set is a non-canonical encoding of the same point)
    ident_pk = _encodepoint((0, 1))
    noncanon_R = bytearray(ident_pk)
    noncanon_R[31] |= 0x80
    case("ed25519_noncanonical_r_rejected", {"R": "identity+signbit"},
         ed25519_verify(b"", bytes(noncanon_R) + bytes(32), ident_pk),
         False)

    # duplicate entries in one publisher list count multiple times
    # toward listThreshold (no dedup after sort; merge walk counts
    # occurrences) -- model of updatePublisherList counting
    def listings_after(old, new, counts=None):
        counts = dict(counts or {})
        i = j = 0
        old, new = sorted(old), sorted(new)
        while j < len(new) or i < len(old):
            if i == len(old) or (j < len(new) and new[j] < old[i]):
                counts[new[j]] = counts.get(new[j], 0) + 1
                j += 1
            elif j == len(new) or (i < len(old) and old[i] < new[j]):
                if counts.get(old[i], 0) <= 1:
                    counts.pop(old[i], None)
                else:
                    counts[old[i]] -= 1
                i += 1
            else:
                i += 1
                j += 1
        return counts
    case("vl_duplicate_entry_counts_twice_toward_threshold",
         {"publishers": 1, "occurrences": 2, "threshold": 2},
         listings_after([], ["A", "A"]).get("A", 0), 2)
    case("vl_duplicate_entry_removal_decrements_twice",
         {"old": ["A", "A"], "new": []},
         listings_after(["A", "A"], [], {"A": 2}).get("A", 0), 0)
    case("vl_single_entry_counts_once",
         {"occurrences": 1},
         listings_after([], ["A"]).get("A", 0), 1)

    # --- quorum / threshold ---
    for n, exp in [(0, 1), (1, 1), (2, 1), (3, 2), (4, 3), (5, 3),
                   (6, 4), (35, 18)]:
        case(f"list_threshold_default_n{n}", {"publishers": n},
             default_list_threshold(n), exp)
    for unl, eff, exp in [(1, 1, 1), (3, 3, 3), (10, 10, 7),
                          (35, 35, 24), (100, 100, 67),
                          (35, 20, 21), (35, 0, 21), (10, 5, 6),
                          (50, 0, 31), (100, 0, 61),
                          (1500, 1500, 1005)]:
        case(f"quorum_unl{unl}_eff{eff}", {"unl": unl, "effective": eff},
             calculate_quorum(unl, eff, 1, 0, 1), exp)
    case("quorum_minimum_override", {"minimum": 3},
         calculate_quorum(35, 35, 5, 5, 3, minimum_quorum=3), 3)
    case("quorum_disabled_unavailable_at_threshold",
         {"n": 5, "threshold": 3, "unavailable": 3},
         calculate_quorum(35, 35, 5, 3, 3), SIZE_MAX)
    case("quorum_enabled_unavailable_below_threshold",
         {"n": 5, "threshold": 3, "unavailable": 2},
         calculate_quorum(35, 35, 5, 2, 3), 24)
    case("quorum_disabled_single_publisher_unavailable",
         {"n": 1, "threshold": 1, "unavailable": 1},
         calculate_quorum(10, 10, 1, 1, 1), SIZE_MAX)
    case("quorum_no_publishers_local_only", {"n": 0},
         calculate_quorum(4, 4, 0, 0, 1), 3)

    # --- digest uniqueness (meta-case; digest over prior digests) ---
    prior = list(DIGESTS)
    case("digest_uniqueness_all_cases",
         {"prior_cases": len(prior),
          "prior_digest_set_sha256": hashlib.sha256(
              "".join(sorted(prior)).encode()).hexdigest()},
         len(set(prior)), len(prior))
    all_digests = list(DIGESTS)
    uniq_ok = len(set(all_digests)) == len(all_digests)
    print(f"digest_uniqueness: {len(all_digests)} cases, "
          f"{len(set(all_digests))} distinct digests, "
          f"{'OK' if uniq_ok else 'DUPLICATE DIGESTS'}")
    failures = [c for c in CASES if not c[4]]
    print(f"trust_harness: {len(CASES)} cases, {len(failures)} failures")
    if failures or not uniq_ok:
        print("trust_harness: FAILURES PRESENT")
        return 1
    print("trust_harness: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
