"""SAML single logout binding profiles and staged settlement.

A logout request travels in one of two bindings: redirect carries an unpadded
url safe payload and allows up to eight session indices, post carries padded
standard base64 and allows up to four.  Parameters always appear in the order
SAMLRequest, RelayState, SigAlg, Signature, and the signature covers the first
three joined with ampersands.  A logout walks parse, bind, sign, status and
settle; a stage that refuses keeps the stage list at the stages already walked
and hands back no closed session and no count.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

ERROR = "invalid logout message"
STAGES = ("parse", "bind", "sign", "status", "settle")
PARAMS = ("SAMLRequest", "RelayState", "SigAlg", "Signature")
SIGNED = PARAMS[:3]
SIG_ALG = "sha256"
HEX_LEN = 32
MAX_INDEX = 32
DIGITS = "0123456789abcdef"
URLSAFE_B64 = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
STD_B64 = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
BINDINGS = {
    "redirect": {"max_sessions": 8, "max_bytes": 512, "padded": False},
    "post": {"max_sessions": 4, "max_bytes": 1024, "padded": True},
}
DEFAULT_BINDING = "redirect"
STATUS_OK = "urn:oasis:names:tc:SAML:2.0:status:Success"
STATUS_PARTIAL = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout"
STATUS_PREFIX = "urn:oasis:names:tc:SAML:2.0:status:"
POLICIES = ("relaxed", "strict")
DEFAULT_POLICY = "strict"
MAX_CLOCK = 1 << 31


def _binding(binding):
    if binding not in BINDINGS:
        raise ValueError(ERROR)
    return BINDINGS[binding]


def _text(value, limit, banned):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    if any(char in text for char in banned):
        raise ValueError(ERROR)
    return text


def _sign(key, canonical):
    return hashlib.sha256(bytes(key) + b"&" + canonical.encode("ascii")).hexdigest()[:HEX_LEN]


def _canonical(values):
    return "&".join("%s=%s" % (name, values[name]) for name in SIGNED)


def _encode_token(raw, entry):
    """Encode the five-segment payload with the channel's base64 profile."""
    if entry["padded"]:
        # Form/POST channel: standard alphabet, '=' padding retained.
        return base64.b64encode(raw).decode("ascii")
    # Redirect channel: url-safe alphabet with the '=' padding stripped.
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_token(token, entry):
    """Decode a channel token, refusing the other channel's wire shape."""
    if entry["padded"]:
        if len(token) % 4 != 0:
            raise ValueError(ERROR)
        body = token.rstrip("=")
        pad = token[len(body):]
        if not body or len(pad) > 2 or any(char != "=" for char in pad):
            raise ValueError(ERROR)
        if any(char not in STD_B64 for char in body):
            raise ValueError(ERROR)
        return base64.b64decode(token, validate=True)
    # Redirect: url-safe alphabet and no padding characters at all.
    if "=" in token or len(token) % 4 == 1:
        raise ValueError(ERROR)
    if any(char not in URLSAFE_B64 for char in token):
        raise ValueError(ERROR)
    return base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))


def _payload(request, entry):
    try:
        raw_indices = list(request["sessions"])
    except TypeError as exc:
        raise ValueError(ERROR) from exc
    # Canonical index segment: validate every index, de-duplicate and sort
    # ascending before joining with commas.
    ids = sorted({_text(item, MAX_INDEX, "|,") for item in raw_indices})
    if not 1 <= len(ids) <= entry["max_sessions"]:
        raise ValueError(ERROR)
    head = [
        _text(request["id"], 64, "|,"),
        _text(request["sp"], 64, "|,"),
        _text(request["idp"], 64, "|,"),
        _text(int(request["issued"]), 16, "|,"),
    ]
    return ("|".join(head) + "|" + ",".join(ids)).encode("ascii")


def _parse_payload(raw, entry):
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    fields = text.split("|")
    if len(fields) != 5:
        raise ValueError(ERROR)
    ident = _text(fields[0], 64, "|,")
    sp = _text(fields[1], 64, "|,")
    idp = _text(fields[2], 64, "|,")
    issued = _text(fields[3], 16, "|,")
    if not issued.isdigit():
        raise ValueError(ERROR)
    tail = fields[4]
    if not tail:
        raise ValueError(ERROR)
    ids = [_text(item, MAX_INDEX, "|,") for item in tail.split(",")]
    if ids != sorted(ids) or len(set(ids)) != len(ids):
        raise ValueError(ERROR)
    if not 1 <= len(ids) <= entry["max_sessions"]:
        raise ValueError(ERROR)
    return ident, sp, idp, int(issued), ids


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["closed"] = []
    result["count"] = 0
    return result


def binding_profile(binding=DEFAULT_BINDING):
    """Report the payload budget and signature width a binding uses."""
    entry = _binding(binding)
    return {
        "binding": binding,
        "max_sessions": entry["max_sessions"],
        "max_bytes": entry["max_bytes"],
        "padded": entry["padded"],
        "hex_len": HEX_LEN,
    }


def pack_request(request, binding=DEFAULT_BINDING):
    """Write the canonical query string a logout request travels in."""
    entry = _binding(binding)
    raw = _payload(request, entry)
    if len(raw) > entry["max_bytes"]:
        raise ValueError(ERROR)
    token = _encode_token(raw, entry)
    values = {
        "SAMLRequest": token,
        "RelayState": _text(request["relay"], 64, "&"),
        "SigAlg": SIG_ALG,
    }
    values["Signature"] = _sign(request["key"], _canonical(values))
    # Parameters always travel in the fixed order; the signature covers the
    # first three segments joined by a single ampersand.
    return "&".join("%s=%s" % (name, values[name]) for name in PARAMS)


def unpack_request(text, binding=DEFAULT_BINDING):
    """Read a logout request, refusing order or padding that is not canonical."""
    entry = _binding(binding)
    if not isinstance(text, str) or not text:
        raise ValueError(ERROR)
    names = []
    values = {}
    for part in text.split("&"):
        if "=" not in part:
            raise ValueError(ERROR)
        name, _, value = part.partition("=")
        if not name or not value or name in values:
            # Empty name/value or a repeated parameter is a format error.
            raise ValueError(ERROR)
        names.append(name)
        values[name] = value
    # The four parameters must appear in the fixed order: a shuffle, a
    # duplicate, an extra parameter or a missing one all fail here.
    if names != list(PARAMS):
        raise ValueError(ERROR)
    if values["SigAlg"] != SIG_ALG:
        raise ValueError(ERROR)
    signature = values["Signature"]
    if len(signature) != HEX_LEN or any(char not in DIGITS for char in signature):
        raise ValueError(ERROR)
    token = values["SAMLRequest"]
    try:
        raw = _decode_token(token, entry)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    ident, sp, idp, issued, ids = _parse_payload(raw, entry)
    relay = _text(values["RelayState"], 64, "&")
    return {
        "id": ident,
        "sp": sp,
        "idp": idp,
        "issued": issued,
        "sessions": ids,
        "relay": relay,
        "signature": signature,
        "binding": binding,
    }


def begin(session, packet, policy=DEFAULT_POLICY):
    """Open a logout: the packet has to belong to this pair of parties."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    state = {
        "state": "open",
        "stage": "bind",
        "reason": "",
        "stages": ["parse", "bind"],
        "closed": [],
        "count": 0,
        "policy": policy,
        "key": session["key"],
        "sp": session["sp"],
        "idp": session["idp"],
        "sessions": list(packet["sessions"]),
        "issued": packet["issued"],
    }
    if packet["sp"] != session["sp"] or packet["idp"] != session["idp"]:
        state["state"] = "rejected"
        state["reason"] = "binding_mismatch"
        state["stages"] = ["parse", "bind"]
        return state
    if any(item not in session["sessions"] for item in packet["sessions"]):
        state["state"] = "rejected"
        state["reason"] = "unknown_session"
        state["stages"] = ["parse", "bind"]
        return state
    if packet["issued"] > int(session["expires"]):
        state["state"] = "rejected"
        state["reason"] = "expired"
        state["stages"] = ["parse", "bind"]
        return state
    return state


def verify_response(state, response, policy=DEFAULT_POLICY):
    """Check the signed statement an identity provider sends back."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    state = dict(state)
    state["policy"] = policy
    if not isinstance(response, dict):
        return _reject(state, "sign", "malformed_response")
    for field in ("request_id", "issuer", "status", "sessions", "signature"):
        if field not in response:
            return _reject(state, "sign", "malformed_response")
    try:
        ident = _text(response["request_id"], 64, "|,")
        issuer = _text(response["issuer"], 64, "|,")
        status = _text(response["status"], 128, "|,")
        indices = [_text(item, MAX_INDEX, "|,") for item in response["sessions"]]
        signature = _text(response["signature"], HEX_LEN, "|,")
    except (TypeError, ValueError):
        return _reject(state, "sign", "malformed_response")
    if not indices:
        return _reject(state, "sign", "malformed_response")
    # The digest covers de-duplicated, ascending indices joined by commas;
    # the writing order of the response list therefore cannot change result.
    acknowledged = sorted(set(indices))
    canonical = "|".join([ident, issuer, status, ",".join(acknowledged)])
    if not hmac.compare_digest(_sign(state["key"], canonical), signature):
        return _reject(state, "sign", "signature_mismatch")
    if issuer != state["idp"]:
        return _reject(state, "status", "issuer_mismatch")
    if any(item not in state["sessions"] for item in acknowledged):
        return _reject(state, "status", "unknown_acknowledged")
    # Only the exact Success value is accepted outright; PartialLogout is a
    # distinct status that the relaxed policy may honour, and nothing else
    # (including other statuses sharing the prefix) is recognised.
    if status == STATUS_OK:
        pass
    elif status == STATUS_PARTIAL and policy == "relaxed":
        pass
    else:
        return _reject(state, "status", "status_refused")
    state["status"] = status
    state["acknowledged"] = acknowledged
    state["state"] = "signed"
    state["stage"] = "status"
    state["stages"] = list(STAGES[: STAGES.index("status") + 1])
    return state


def settle(state):
    """Close exactly the indices the verified response acknowledged."""
    state = dict(state)
    if state["state"] != "signed":
        return state
    acknowledged = state.get("acknowledged", state["sessions"])
    state["closed"] = sorted(set(acknowledged))
    state["count"] = len(state["closed"])
    state["state"] = "accepted"
    state["stage"] = "settle"
    state["stages"] = list(STAGES)
    return state


def run_logout(session, text, response, binding=DEFAULT_BINDING, policy=DEFAULT_POLICY):
    """Walk parse, bind, sign, status and settle over one logout exchange."""
    _binding(binding)
    if policy not in POLICIES:
        raise ValueError(ERROR)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "closed": [],
        "count": 0,
        "binding": binding,
        "policy": policy,
        "sessions": [],
    }
    try:
        packet = unpack_request(text, binding)
    except ValueError:
        return _reject(result, "parse", "malformed_request")
    state = begin(session, packet, policy)
    if state["state"] != "open":
        return _reject(result, "bind", state["reason"])
    result["sessions"] = list(state["sessions"])
    # The request signature covers exactly the first three wire segments
    # (SAMLRequest, RelayState, SigAlg) joined by one ampersand.
    request_canonical = "&".join(text.split("&")[: len(SIGNED)])
    if not hmac.compare_digest(
        _sign(state["key"], request_canonical), packet["signature"]
    ):
        return _reject(result, "sign", "signature_mismatch")
    signed = verify_response(state, response, policy)
    if signed["state"] != "signed":
        return _reject(result, signed["stage"], signed["reason"])
    final = settle(signed)
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["closed"] = list(final["closed"])
    result["count"] = final["count"]
    return result