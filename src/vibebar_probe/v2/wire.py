"""Canonical bytes, validation primitives and P-256 constructions."""

import base64
import hashlib
import json
import os
import re

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PREFIX = "vibebar/v2/"
SALT = b"VibeBar Sync Protocol v2\0"
MAX_INT = (1 << 53) - 1
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
COLLECTION_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
SEAL_FIELDS = ("ephemeral", "nonce", "ciphertext")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Rejected(ValueError):
    """A protocol rejection with a stable reason code."""

    @property
    def code(self):
        return str(self)


def require(condition, code):
    if not condition:
        raise Rejected(code)


def shape(obj, required, optional=(), *, open_fields=False):
    require(type(obj) is dict, "object_required")
    if not open_fields:
        require(not (obj.keys() - set(required) - set(optional)), "unknown_field")
    require(not (set(required) - obj.keys()), "missing_field")


def integer(value, minimum=0, maximum=MAX_INT):
    require(type(value) is int and minimum <= value <= maximum, "integer_range")


def string(value):
    require(type(value) is str and bool(value), "invalid_text")
    return utf8(value)


def utf8(value):
    try:
        return value.encode("utf-8")
    except UnicodeError as exc:
        raise Rejected("invalid_unicode") from exc


def uuid(value):
    require(type(value) is str and UUID.fullmatch(value), "invalid_uuid")


def collection(value):
    require(type(value) is str and COLLECTION_NAME.fullmatch(value), "invalid_collection")


def version(obj):
    require(type(obj["v"]) is int and obj["v"] == 2, "protocol_version")


def _quote(value):
    parts = ['"']
    for ch in value:
        if ch in ('"', "\\"):
            parts.append("\\" + ch)
        elif ord(ch) < 32:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(ch)
    return "".join(parts) + '"'


def _json(value):
    if value is None:
        return "null"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        integer(value, -MAX_INT)
        return str(value)
    if type(value) is str:
        return _quote(value)
    if type(value) is list:
        return "[" + ",".join(map(_json, value)) + "]"
    if type(value) is dict:
        require(all(type(key) is str for key in value), "invalid_json_key")
        return "{" + ",".join(
            _quote(key) + ":" + _json(value[key]) for key in sorted(value, key=utf8)
        ) + "}"
    raise Rejected("invalid_json_type")


def canonical(value):
    try:
        return utf8(_json(value))
    except RecursionError as exc:
        raise Rejected("invalid_json") from exc


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_key")
        result[key] = value
    return result


def _noninteger(_):
    raise Rejected("invalid_json_type")


def parse(data, validate=None):
    """Validate canonical bytes, then the fields of the expected wire object."""
    try:
        result = json.loads(
            data.decode("utf-8"), object_pairs_hook=_pairs,
            parse_float=_noninteger, parse_constant=_noninteger,
        )
    except UnicodeError as exc:
        raise Rejected("invalid_unicode") from exc
    except Rejected:
        raise
    except (ValueError, RecursionError) as exc:
        raise Rejected("invalid_json") from exc
    require(canonical(result) == data, "noncanonical_json")
    if validate is not None:
        validate(result)
    return result


def sha(data):
    return hashlib.sha256(data).digest()


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(value, size=None):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]*", value), "invalid_base64")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except ValueError as exc:
        raise Rejected("invalid_base64") from exc
    require(b64(decoded) == value, "invalid_base64")
    require(size is None or len(decoded) == size, "binary_length")
    return decoded


def token_hash(raw):
    """Registration digest; HTTP sends the unpadded base64url of raw instead."""
    require(type(raw) is bytes and len(raw) == 32, "token_length")
    return b64(sha(raw))


def without(obj, *keys):
    return {key: value for key, value in obj.items() if key not in keys}


def M(label, obj):
    return utf8(label) + b"\0" + canonical(without(obj, "signature", "recovery_signature"))


def H(label, obj):
    return sha(M(label, obj))


def fields(*values):
    result = []
    for value in values:
        if type(value) is str:
            value = utf8(value)
        elif type(value) is int:
            integer(value, maximum=(1 << 64) - 1)
            value = value.to_bytes(8, "big")
        require(type(value) is bytes and len(value) < (1 << 32), "invalid_field")
        result.extend((len(value).to_bytes(4, "big"), value))
    return b"".join(result)


def derive(ikm, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=SALT, info=info).derive(ikm)


def private(scalar):
    integer(scalar, 1, ORDER - 1)
    return ec.derive_private_key(scalar, ec.SECP256R1())


def point(key):
    return b64(key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    ))


def public(encoded):
    data = unb64(encoded, 65)
    require(data[0] == 4, "invalid_point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except ValueError as exc:
        raise Rejected("invalid_point") from exc


def sign(key, label, obj):
    r, s = utils.decode_dss_signature(key.sign(M(label, obj), ec.ECDSA(hashes.SHA256())))
    return b64(r.to_bytes(32, "big") + min(s, ORDER - s).to_bytes(32, "big"))


def verify(encoded_point, label, obj, signature):
    raw = unb64(signature, 64)
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    require(0 < r < ORDER and 0 < s < ORDER, "invalid_signature")
    require(s <= ORDER // 2, "high_s")
    try:
        public(encoded_point).verify(
            utils.encode_dss_signature(r, s), M(label, obj), ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise Rejected("invalid_signature") from exc


def validate_sealed(obj):
    shape(obj, SEAL_FIELDS)
    public(obj["ephemeral"])
    unb64(obj["nonce"], 12)
    require(len(unb64(obj["ciphertext"])) >= 16, "binary_length")


def encrypt(key, nonce, aad, plaintext):
    require(len(nonce) == 12, "binary_length")
    return b64(AESGCM(key).encrypt(nonce, plaintext, aad))


def decrypt(key, nonce, aad, ciphertext):
    nonce = unb64(nonce, 12)
    ciphertext = unb64(ciphertext)
    require(len(ciphertext) >= 16, "binary_length")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise Rejected("authentication_failed") from exc


def seal(recipient, info, aad, plaintext, *, ephemeral=None, nonce=None):
    if ephemeral is None:
        ephemeral = ec.generate_private_key(ec.SECP256R1())
    if nonce is None:
        nonce = os.urandom(12)
    key = derive(ephemeral.exchange(ec.ECDH(), public(recipient)), info)
    return {"ephemeral": point(ephemeral), "nonce": b64(nonce),
            "ciphertext": encrypt(key, nonce, aad, plaintext)}


def open_seal(recipient, info, aad, obj):
    validate_sealed(obj)
    key = derive(recipient.exchange(ec.ECDH(), public(obj["ephemeral"])), info)
    return decrypt(key, obj["nonce"], aad, obj["ciphertext"])
