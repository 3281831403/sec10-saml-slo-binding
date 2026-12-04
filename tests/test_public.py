"""Public smoke tests for SAML single logout binding and settlement."""

from __future__ import annotations

import base64
import hashlib

import pytest

from slobind import (
    PARAMS,
    SIG_ALG,
    STAGES,
    STATUS_OK,
    STATUS_PARTIAL,
    begin,
    binding_profile,
    pack_request,
    run_logout,
    unpack_request,
)

KEY = b"logout-key-32-bytes-long-padding"
SINK = {
    "sp": "sp.example",
    "idp": "idp.example",
    "key": KEY,
    "expires": 200,
    "sessions": ["_a", "_b", "_c"],
}


def request(indices=("_c", "_a", "_c"), issued=100):
    return {
        "id": "req-1",
        "sp": "sp.example",
        "idp": "idp.example",
        "issued": issued,
        "sessions": list(indices),
        "relay": "r1",
        "key": KEY,
    }


def text_for(payload, relay="r1"):
    token = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    values = {"SAMLRequest": token, "RelayState": relay, "SigAlg": SIG_ALG}
    canonical = "&".join("%s=%s" % (name, values[name]) for name in PARAMS[:3])
    digest = hashlib.sha256(KEY + b"&" + canonical.encode("ascii")).hexdigest()[:32]
    return "&".join(
        [
            "SAMLRequest=" + token,
            "RelayState=" + relay,
            "SigAlg=" + SIG_ALG,
            "Signature=" + digest,
        ]
    )


def answer(indices=("_c", "_a"), status=STATUS_OK, issuer="idp.example"):
    canonical = "|".join(["req-1", issuer, status, ",".join(sorted(set(indices)))])
    digest = hashlib.sha256(KEY + b"&" + canonical.encode("ascii")).hexdigest()[:32]
    return {
        "request_id": "req-1",
        "issuer": issuer,
        "status": status,
        "sessions": list(indices),
        "signature": digest,
    }


def test_binding_profile_reports_each_binding_budget() -> None:
    front = binding_profile()
    assert front["binding"] == "redirect"
    assert (front["max_sessions"], front["max_bytes"], front["padded"]) == (8, 512, False)
    assert front["hex_len"] == 32
    back = binding_profile("post")
    assert back["binding"] == "post"
    assert (back["max_sessions"], back["max_bytes"], back["padded"]) == (4, 1024, True)
    with pytest.raises(ValueError):
        binding_profile("artifact")


def test_request_round_trip_keeps_canonical_parameter_order() -> None:
    packed = pack_request(request())
    names = [part.split("=", 1)[0] for part in packed.split("&")]
    assert names == list(PARAMS)
    assert "=" not in packed.split("&")[0].split("=", 1)[1]
    packet = unpack_request(packed)
    assert packet["id"] == "req-1"
    assert packet["sessions"] == ["_a", "_c"]
    shuffled = "&".join(sorted(packed.split("&")))
    with pytest.raises(ValueError):
        unpack_request(shuffled)


def test_session_indices_are_sorted_and_unique() -> None:
    packet = unpack_request(pack_request(request(("_c", "_a", "_c"))))
    assert packet["sessions"] == ["_a", "_c"]
    with pytest.raises(ValueError):
        unpack_request(text_for(b"req-1|sp.example|idp.example|100|_c,_a"))
    with pytest.raises(ValueError):
        unpack_request(text_for(b"req-1|sp.example|idp.example|100|_a,_a"))


def test_expiry_instant_is_inclusive_and_unknown_index_stops_at_bind() -> None:
    packet = unpack_request(pack_request(request(issued=200)))
    state = begin(SINK, packet)
    assert state["state"] == "open"
    assert state["stages"] == ["parse", "bind"]
    late = begin(SINK, unpack_request(pack_request(request(issued=201))))
    assert late["state"] == "rejected"
    assert late["reason"] == "expired"
    missing = begin(SINK, unpack_request(pack_request(request(("_a", "_z")))))
    assert missing["state"] == "rejected"
    assert missing["reason"] == "unknown_session"
    assert missing["stages"] == ["parse", "bind"]


def test_full_logout_walks_every_stage_and_settles_what_was_acknowledged() -> None:
    packed = pack_request(request())
    done = run_logout(SINK, packed, answer())
    assert done["state"] == "accepted"
    assert done["stage"] == "settle"
    assert done["stages"] == list(STAGES)
    assert done["closed"] == ["_a", "_c"]
    assert done["count"] == 2
    partial = run_logout(SINK, packed, answer(("_a",), STATUS_PARTIAL), policy="relaxed")
    assert partial["state"] == "accepted"
    assert partial["closed"] == ["_a"]
    assert partial["count"] == 1
    strict = run_logout(SINK, packed, answer(("_a",), STATUS_PARTIAL))
    assert strict["state"] == "rejected"
    assert strict["stage"] == "status"
    assert strict["stages"] == ["parse", "bind", "sign", "status"]
    assert strict["closed"] == [] and strict["count"] == 0