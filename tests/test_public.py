"""Public smoke tests for the EAP-AKA' authentication pipeline."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from eapaka import (
    STAGES,
    aka_profile,
    build_vector,
    canonical_request,
    check_identity,
    derive_vector,
    parse_autn,
    parse_identity,
    parse_request,
    request_digest,
    run_aka,
    vector_digest,
)

K = "0f" * 16
RAND = "3b" * 16
BASE_SQN = "000000000001"
IMSI = "310150123456789"


def expected(secret, rand, sqn):
    key = bytes.fromhex(secret)
    rand_bytes = bytes.fromhex(rand)
    sqn_bytes = bytes.fromhex(sqn)
    material = hmac.new(
        key, b"aka-prime" + rand_bytes + sqn_bytes + b"\x00\x00", hashlib.sha256
    ).digest()
    return {
        "ck": hmac.new(material, b"ck", hashlib.sha256).hexdigest(),
        "ik": hmac.new(material, b"ik", hashlib.sha256).hexdigest(),
        "xres": hmac.new(material, b"res", hashlib.sha256).hexdigest()[:16],
        "ak": hmac.new(material, b"ak", hashlib.sha256).hexdigest()[:12],
        "mac": hmac.new(
            material, b"mac" + sqn_bytes + bytes.fromhex("8000"), hashlib.sha256
        ).hexdigest()[:16],
        "kseaf": hmac.new(material, b"kseaf" + sqn_bytes, hashlib.sha256).hexdigest(),
    }


def make(sqn=BASE_SQN, replay=(), identity=None, k=K, rand=RAND, autn=None, res=None):
    vector = derive_vector(k, rand, sqn)
    return {
        "identity": {"type": "imsi", "value": IMSI} if identity is None else dict(identity),
        "k": k,
        "rand": rand,
        "autn": vector["autn"] if autn is None else autn,
        "res": vector["xres"] if res is None else res,
        "replay": list(replay),
    }


def test_profile_reports_stages_window_and_default_policy():
    front = aka_profile()
    assert front["policy"] == "strict"
    assert front["default_policy"] == "strict"
    assert front["stages"] == list(STAGES)
    assert front["identity_types"] == ["imsi", "suci"]
    assert front["max_replay"] == 8 and front["sqn_window"] == 4
    assert front["amf"] == "8000"
    with pytest.raises(ValueError):
        aka_profile("loose")


def test_envelope_hex_widths_and_canonical_bytes():
    raw = make()
    assert parse_request(raw)["state"] == "request"
    for bad in (dict(raw, extra=1), dict(raw, k="0f" * 15), dict(raw, rand="3b" * 15),
                dict(raw, res="aa" * 7), dict(raw, autn="aa" * 15),
                dict(raw, replay=["00" * 6, "00" * 6])):
        with pytest.raises(ValueError):
            parse_request(bad)
    assert canonical_request({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    assert request_digest(raw) == hashlib.sha256(canonical_request(raw)).hexdigest()


def test_identity_forms_and_rejections():
    assert parse_identity({"type": "imsi", "value": IMSI})["value"] == IMSI
    assert parse_identity({"type": "imsi", "value": "262011234567"})["value"] == "262011234567"
    null = parse_identity({"type": "suci", "value": "0" + IMSI})
    assert null["imsi"] == IMSI and null["routing"] == ""
    routed = parse_identity({"type": "suci", "value": "1" + IMSI + "-1a"})
    assert routed["scheme"] == "1" and routed["routing"] == "1a"
    for bad in (
        {"type": "imsi", "value": "1234567890123456"},
        {"type": "imsi", "value": "110150123456789"},
        {"type": "imsi", "value": "31015012345678a"},
        {"type": "suci", "value": "0" + "1" * 16},
        {"type": "suci", "value": "1" + IMSI + "-00"},
        {"type": "suci", "value": "1" + IMSI + "-0g"},
        {"type": "suci", "value": "1" + IMSI},
        {"type": "badge", "value": "310150123456789"},
    ):
        with pytest.raises(ValueError):
            parse_identity(bad)


def test_vector_derivation_layout_and_labels():
    vector = derive_vector(K, RAND, BASE_SQN)
    expect = expected(K, RAND, BASE_SQN)
    assert vector["autn"] == BASE_SQN + "8000" + expect["mac"]
    assert vector["mac"] == expect["mac"]
    assert vector["xres"] == expect["xres"] and len(vector["xres"]) == 16
    assert vector["ck"] == expect["ck"] and vector["ik"] == expect["ik"]
    assert vector["ak"] == expect["ak"] and len(vector["ak"]) == 12
    assert vector["kseaf"] == expect["kseaf"]
    assert parse_autn(vector["autn"]) == {
        "sqn": BASE_SQN, "amf": "8000", "mac": expect["mac"]
    }
    assert vector == derive_vector(K, RAND, BASE_SQN)
    assert vector_digest(vector) == vector_digest(derive_vector(K, RAND, BASE_SQN))
    with pytest.raises(ValueError):
        parse_autn(BASE_SQN + "8001" + expect["mac"])


def test_happy_path_publishes_vector_and_digest():
    out = run_aka(make())
    assert out["state"] == "published" and out["stage"] == "verdict"
    assert out["stages"] == list(STAGES)
    assert out["resync"] is False
    assert out["res"] == expected(K, RAND, BASE_SQN)["xres"]
    assert out["ck"] == expected(K, RAND, BASE_SQN)["ck"]
    assert out["digest"] == request_digest(make())
    assert check_identity(parse_request(make()))["stage"] == "identity"
    assert build_vector(check_identity(parse_request(make())))["stage"] == "vector"