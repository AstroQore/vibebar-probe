"""Pairing slots, acceptance checks, and recovery authentication."""

import hmac
import os
import re
from uuid import UUID

from . import roster
from .keys import crockford_decode, crockford_encode, recovery_keys
from .wire import (
    H, PREFIX, Rejected, b64, canonical, decrypt, derive, encrypt, fields, integer, parse, point,
    public, require, sha, shape, string, unb64, uuid, verify,
)

AUTH = PREFIX + "recovery-auth"
ORIGIN = re.compile(r"https://[a-z0-9.-]+(:[0-9]{1,5})?|http://127\.0\.0\.1:[0-9]{1,5}")


def invite_text(*, workspace, pairing_id, secret, genesis_hash, relay):
    uuid(workspace)
    require(type(pairing_id) is bytes and type(secret) is bytes
            and len(pairing_id) == len(secret) == 16, "pairing_length")
    require(ORIGIN.fullmatch(relay), "invite_address")
    body = b"\x02" + UUID(workspace).bytes + pairing_id + secret + unb64(genesis_hash, 32) + string(relay)
    return "VB2-" + crockford_encode(body + sha(body)[:3])


def parse_invite(text):
    require(type(text) is str and text.startswith("VB2-"), "invite_prefix")
    raw = crockford_decode(text[4:], reason="invite_text")
    require(len(raw) >= 85, "invite_length")
    body, checksum = raw[:-3], raw[-3:]
    require(hmac.compare_digest(sha(body)[:3], checksum), "invite_checksum")
    require(body[0] == 2, "invite_version")
    try:
        relay = body[81:].decode("utf-8")
    except UnicodeError as exc:
        raise Rejected("invalid_unicode") from exc
    require(ORIGIN.fullmatch(relay), "invite_address")
    return {"workspace": str(UUID(bytes=body[1:17])), "pairing_id": body[17:33],
            "secret": body[33:49], "genesis_hash": b64(body[49:81]), "relay": relay}


# What a join may ask for, and the roster kind each becomes (V2.md, 4.1).
JOIN_KINDS = {"full": "full", "source": "source", "viewer": "source"}
ROLE_GRANTS = {
    "source": {"device": "w", "usage": "w"},
    "viewer": {"device": "rw", "request": "rw", "quota": "r", "quota-forecast": "r",
               "usage": "r", "session": "r", "transcript": "r"},
}


def role_grants(kind, collections):
    """Grants an approver gives a limited role, limited to the listed collections."""
    require(kind in ROLE_GRANTS, "device_kind")
    return {name: grant for name, grant in ROLE_GRANTS[kind].items() if name in collections}


def role_of(device):
    """The role a roster entry's grants amount to, or None."""
    if device["kind"] == "full":
        return "full"
    grants = device["grants"]
    if "r" in grants.get("device", "") and "w" not in grants.get("usage", ""):
        return "viewer"
    if "w" in grants.get("usage", "") and not any("r" in grant for grant in grants.values()):
        return "writer"
    return None


def validate_join(obj):
    shape(obj, ("name", "kind", "signing", "agreement", "token"))
    string(obj["name"])
    require(obj["kind"] in JOIN_KINDS, "device_kind")
    public(obj["signing"])
    public(obj["agreement"])
    unb64(obj["token"], 32)


def validate_accept(obj):
    shape(obj, ("device", "roster", "roster_hash", "heads"))
    uuid(obj["device"])
    integer(obj["roster"], 1)
    unb64(obj["roster_hash"], 32)
    require(type(obj["heads"]) is dict, "object_required")
    for owner, heads in obj["heads"].items():
        uuid(owner)
        roster.validate_last(heads)


def slot_context(secret, pairing_id, slot):
    require(len(secret) == 16 and len(pairing_id) == 16, "pairing_length")
    require(slot in ("join", "accept"), "pairing_slot")
    return derive(secret, fields(PREFIX + "pairing", pairing_id, slot))


def seal_slot(secret, pairing_id, slot, obj, *, nonce=None):
    key = slot_context(secret, pairing_id, slot)
    (validate_join if slot == "join" else validate_accept)(obj)
    nonce = os.urandom(12) if nonce is None else nonce
    return {"nonce": b64(nonce), "ciphertext": encrypt(key, nonce, b"", canonical(obj))}


def open_slot(secret, pairing_id, slot, obj):
    shape(obj, ("nonce", "ciphertext"))
    key = slot_context(secret, pairing_id, slot)
    plaintext = decrypt(key, obj["nonce"], b"", obj["ciphertext"])
    return parse(plaintext, validate_join if slot == "join" else validate_accept)


def check_digits(join):
    validate_join(join)
    return f'{int.from_bytes(H(PREFIX + "check", join)[:8], "big") % 1000000:06d}'


def accept_pairing(accept, chain, *, genesis_hash, workspace, join):
    validate_accept(accept)
    validate_join(join)
    pin = roster.RosterPin(genesis_hash)
    for number, candidate in enumerate(chain, 1):
        roster.validate(candidate)
        require(candidate["version"] == number, "broken_chain")
        require(candidate["workspace"] == workspace, "wrong_workspace")
        pin.observe(candidate)
    admission = pin.history.get(accept["roster"])
    require(admission is not None, "truncated_chain")
    require(roster.name(admission) == accept["roster_hash"], "wrong_roster")
    for snapshot in (admission, pin.latest):
        device = roster.devices(snapshot).get(accept["device"])
        require(device is not None and device["status"] == "active"
                and device["kind"] == JOIN_KINDS[join["kind"]]
                and all(device[field] == join[field] for field in ("signing", "agreement")),
                "wrong_device")
    return pin, accept["heads"]


def validate_auth(obj):
    shape(obj, ("workspace", "challenge", "device", "signing", "agreement", "token", "signature"))
    uuid(obj["workspace"])
    uuid(obj["device"])
    unb64(obj["challenge"], 32)
    public(obj["signing"])
    public(obj["agreement"])
    unb64(obj["token"], 32)
    unb64(obj["signature"], 64)


def verify_recovery_auth(obj, signing_key, *, workspace, challenge):
    validate_auth(obj)
    require(obj["workspace"] == workspace, "wrong_workspace")
    require(unb64(obj["challenge"]) == challenge, "wrong_challenge")
    verify(signing_key, AUTH, obj, obj["signature"])


class RecoveryChallenge:
    """One-use challenge with an expiry on the Relay's own time base."""

    def __init__(self, workspace, challenge, issued_at):
        self.workspace = workspace
        self.challenge = challenge
        self.issued_at = issued_at
        self.used = False

    def authenticate(self, obj, signing_key, now):
        require(not self.used, "challenge_used")
        require(self.issued_at <= now < self.issued_at + 300, "challenge_expired")
        verify_recovery_auth(obj, signing_key, workspace=self.workspace, challenge=self.challenge)
        self.used = True


def recovery_history(chain, seed, workspace, *, minimum_version=1, expected_tip=None):
    """Authenticate the chain; a trusted tip or lower bound can detect truncation."""
    require(bool(chain), "truncated_chain")
    keys = {use: point(key) for use, key in recovery_keys(seed).items()}
    first = chain[0]
    roster.verify_roster(first, recovery_signing=keys["signing"])
    require(first["recovery"] == keys, "recovery_key_mismatch")
    pin = roster.RosterPin(roster.name(first))
    for number, candidate in enumerate(chain, 1):
        roster.validate(candidate)
        require(candidate["version"] == number, "broken_chain")
        require(candidate["workspace"] == workspace, "wrong_workspace")
        pin.observe(candidate)
    require(pin.latest["version"] >= minimum_version, "truncated_chain")
    if expected_tip is not None:
        require(roster.name(pin.latest) == expected_tip, "wrong_roster")
    return pin


def verify_takeover(candidate, previous, kept, *, current_heads=None):
    roster.verify_roster(candidate, previous, current_heads=current_heads)
    require(candidate["signer"] == "recovery", "recovery_signer")
    before, after = roster.devices(previous), roster.devices(candidate)
    new_ids = after.keys() - before.keys()
    require(len(new_ids) == 1 and after[next(iter(new_ids))]["kind"] == "full", "recovery_device")
    active = {id_ for id_, device in before.items() if device["status"] == "active"}
    require(kept <= active and all((after[id_]["status"] == "active") == (id_ in kept)
                                     for id_ in active), "recovery_keep_set")
    old, new = roster.generations(previous), roster.generations(candidate)
    require(old.keys() == new.keys()
            and all(len(new[name]) == len(keys) + 1 for name, keys in old.items()), "rotation_required")
    require(all(after[id_] == before[id_] for id_ in kept), "recovery_keep_set")
