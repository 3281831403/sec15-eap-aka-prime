"""EAP-AKA' authentication pipeline: request parsing, vector derivation and verification."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid aka request"
STAGES = ("request", "identity", "vector", "verify", "verdict")
POLICIES = ("strict", "permissive")
DEFAULT_POLICY = "strict"
IDENTITY_TYPES = ("imsi", "suci")
SCHEMES = ("0", "1")
HEX = "0123456789abcdef"
DIGITS = "0123456789"
MAX_REPLAY = 8
SQN_WINDOW = 4
AMF = "8000"
CARRIERS = ("home", "roaming")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, size):
    text = _text(value, size)
    if len(text) != size or any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return text


def _imsi(value):
    text = _text(value, 20)
    if not 6 <= len(text) <= 15:
        raise ValueError(ERROR)
    if any(char not in DIGITS for char in text):
        raise ValueError(ERROR)
    if not "2" <= text[0] <= "7":
        raise ValueError(ERROR)
    return text


def _suci(value):
    text = _text(value, 32)
    scheme = text[:1]
    if scheme not in SCHEMES:
        raise ValueError(ERROR)
    rest = text[1:]
    if scheme == "0":
        return {"scheme": "0", "imsi": _imsi(rest), "routing": ""}
    imsi, sep, routing = rest.partition("-")
    if not sep:
        raise ValueError(ERROR)
    imsi = _imsi(imsi)
    if (
        len(routing) != 2
        or routing == "00"
        or any(char not in HEX for char in routing)
    ):
        raise ValueError(ERROR)
    return {"scheme": "1", "imsi": imsi, "routing": routing}


def parse_identity(value):
    """Validate one subscriber identity and return its normalized parts."""
    if not isinstance(value, dict) or set(value) != {"type", "value"}:
        raise ValueError(ERROR)
    kind = _text(value["type"], 8)
    if kind not in IDENTITY_TYPES:
        raise ValueError(ERROR)
    if kind == "imsi":
        return {"type": "imsi", "value": _imsi(value["value"])}
    text = _text(value["value"], 32)
    parts = _suci(text)
    return {
        "type": "suci",
        "value": text,
        "scheme": parts["scheme"],
        "imsi": parts["imsi"],
        "routing": parts["routing"],
    }


def parse_autn(value):
    """Split a 16 byte authentication token into sequence, domain and mac."""
    text = _hex(value, 32)
    parts = {"sqn": text[:12], "amf": text[12:16], "mac": text[16:]}
    if parts["amf"] != AMF:
        raise ValueError(ERROR)
    return parts


def _replay(value):
    if not isinstance(value, list) or len(value) > MAX_REPLAY:
        raise ValueError(ERROR)
    out = []
    for item in value:
        text = _hex(item, 12)
        if text in out:
            raise ValueError(ERROR)
        out.append(text)
    return sorted(out, key=lambda item: int(item, 16))


def canonical_request(raw):
    """Serialize a submission into comparable canonical bytes."""
    return json.dumps(
        raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")


def request_digest(raw):
    """Return the lowercase digest of the canonical submission."""
    return hashlib.sha256(canonical_request(raw)).hexdigest()


def vector_digest(vector):
    """Return the lowercase digest of a derived vector."""
    return hashlib.sha256(
        json.dumps(
            vector, sort_keys=True, ensure_ascii=True, separators=(",", ":")
        ).encode("ascii")
    ).hexdigest()


def derive_vector(secret, rand, sqn):
    """Derive the authentication vector for one subscriber and sequence."""
    key = bytes.fromhex(_hex(secret, 32))
    rand_bytes = bytes.fromhex(_hex(rand, 32))
    sqn_bytes = bytes.fromhex(_hex(sqn, 12))
    material = hmac.new(
        key, b"aka-prime" + rand_bytes + sqn_bytes + b"\x00\x00", hashlib.sha256
    ).digest()
    ck = hmac.new(material, b"ck", hashlib.sha256).hexdigest()
    ik = hmac.new(material, b"ik", hashlib.sha256).hexdigest()
    xres = hmac.new(material, b"res", hashlib.sha256).hexdigest()[:16]
    ak = hmac.new(material, b"ak", hashlib.sha256).hexdigest()[:12]
    mac_a = hmac.new(
        material, b"mac" + sqn_bytes + bytes.fromhex(AMF), hashlib.sha256
    ).hexdigest()[:16]
    kseaf = hmac.new(material, b"kseaf" + sqn_bytes, hashlib.sha256).hexdigest()
    return {
        "sqn": sqn,
        "rand": rand,
        "amf": AMF,
        "mac": mac_a,
        "autn": sqn + AMF + mac_a,
        "xres": xres,
        "ck": ck,
        "ik": ik,
        "ak": ak,
        "kseaf": kseaf,
    }


def aka_profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stages and the replay window."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "default_policy": DEFAULT_POLICY,
        "carriers": list(CARRIERS),
        "stages": list(STAGES),
        "identity_types": list(IDENTITY_TYPES),
        "schemes": list(SCHEMES),
        "max_replay": MAX_REPLAY,
        "sqn_window": SQN_WINDOW,
        "amf": AMF,
    }


def parse_request(raw):
    """Check the envelope, the key material, the token and the replay list."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"identity", "k", "rand", "autn", "res", "replay"}:
        raise ValueError(ERROR)
    return {
        "state": "request",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "source": raw,
        "identity": {},
        "k": _hex(raw["k"], 32),
        "rand": _hex(raw["rand"], 32),
        "autn": _hex(raw["autn"], 32),
        "res": _hex(raw["res"], 16),
        "replay": _replay(raw["replay"]),
        "vector": {},
        "parts": {},
        "resync": False,
    }


def check_identity(state):
    """Normalize the identity carried by a parsed request."""
    if state.get("state") != "request":
        return state
    out = dict(state)
    out["identity"] = parse_identity(state["source"]["identity"])
    out["state"] = "identity"
    out["stage"] = "identity"
    out["stages"] = list(STAGES[:2])
    return out


def build_vector(state):
    """Derive the expected vector using the sequence carried by the token."""
    if state.get("state") != "identity":
        return state
    parts = parse_autn(state["autn"])
    vector = derive_vector(state["k"], state["rand"], parts["sqn"])
    out = dict(state)
    out["parts"] = parts
    out["vector"] = vector
    out["state"] = "vectored"
    out["stage"] = "vector"
    out["stages"] = list(STAGES[:3])
    return out


def verify_response(state, policy=DEFAULT_POLICY):
    """Check the token, the response, freshness and the resync window."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "vectored":
        return state
    vector = state["vector"]
    if state["autn"] != vector["autn"]:
        raise ValueError(ERROR)
    if state["res"] != vector["xres"]:
        raise ValueError(ERROR)
    sqn_value = int(state["parts"]["sqn"], 16)
    replay = state["replay"]
    highest = max((int(item, 16) for item in replay), default=0)
    # The sequence number must be strictly newer than the replay high-water mark.
    if replay and sqn_value <= highest:
        raise ValueError(ERROR)
    # Advancing more than SQN_WINDOW steps past the maximum is out of sync.
    resync = sqn_value > highest + SQN_WINDOW
    if resync and policy == "strict":
        raise ValueError(ERROR)
    out = dict(state)
    if resync:
        # A resync accepted under the permissive policy clears the replay list.
        out["replay"] = []
    out["resync"] = resync
    out["state"] = "verified"
    out["stage"] = "verify"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: index + 1]),
        "identity": {},
        "res": "",
        "ck": "",
        "ik": "",
        "kseaf": "",
        "autn": "",
        "resync": False,
        "digest": "",
    }


def run_aka(raw, policy=DEFAULT_POLICY):
    """Walk request, identity, vector, verify and verdict with rollback."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("request", "malformed_request")
    try:
        parsed = parse_request(raw)
    except ValueError:
        return _reject("request", "malformed_request")
    try:
        identified = check_identity(parsed)
    except ValueError:
        return _reject("identity", "identity_refused")
    try:
        vectored = build_vector(identified)
    except ValueError:
        return _reject("vector", "vector_refused")
    try:
        verified = verify_response(vectored, policy)
    except ValueError:
        return _reject("verify", "verification_failed")
    vector = verified["vector"]
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "identity": verified["identity"],
        "res": verified["res"],
        "ck": vector["ck"],
        "ik": vector["ik"],
        "kseaf": vector["kseaf"],
        "autn": vector["autn"],
        "resync": verified["resync"],
        "digest": request_digest(raw),
    }