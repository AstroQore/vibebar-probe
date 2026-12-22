"""Encrypted records, bucket commitments and per-owner state transitions."""

import hmac
import zlib
from copy import deepcopy

from . import roster, usage
from .wire import (
    H, PREFIX, SEAL_FIELDS, Rejected, b64, canonical, collection, fields, integer,
    open_seal, parse, require, seal, sha, shape, unb64, utf8, uuid, validate_sealed,
    verify, version, without,
)

RECORD_LIMIT = 1 << 20
INFLATED_LIMIT = 8 << 20
COMMIT_LIMIT = 4 << 20
HEAD = PREFIX + "head"
SCOPE_FIELDS = ("workspace", "collection", "owner")
RECORD_FIELDS = ("v", *SCOPE_FIELDS, "generation", "key", "head", "deleted")
HEAD_FIELDS = ("v", *SCOPE_FIELDS, "head", "previous", "base", "complete",
               "count", "digest", "roster", "roster_hash", "signature")


def scope(obj):
    return tuple(obj[key] for key in SCOPE_FIELDS)


def validate_scope(obj):
    version(obj)
    uuid(obj["workspace"])
    collection(obj["collection"])
    uuid(obj["owner"])
    integer(obj["head"], 1)


def record_key(secret, identifier):
    require(len(secret) == 32, "secret_length")
    return b64(hmac.digest(secret, utf8(identifier), "sha256"))


def record_header(obj):
    shape(obj, RECORD_FIELDS)
    validate_scope(obj)
    integer(obj["generation"], 1)
    unb64(obj["key"], 32)
    require(type(obj["deleted"]) is bool, "invalid_boolean")


def validate_record(obj):
    shape(obj, (*RECORD_FIELDS, *SEAL_FIELDS))
    require(len(canonical(obj)) <= RECORD_LIMIT, "record_size")
    record_header(without(obj, *SEAL_FIELDS))
    validate_sealed({key: obj[key] for key in SEAL_FIELDS})


def record_info(header):
    return fields(PREFIX + "record", header["workspace"], header["collection"],
                  header["generation"], header["owner"], header["key"], header["head"])


def validate_payload(header, payload):
    if header["deleted"]:
        shape(payload, ())
        return payload
    if header["collection"] == "device":
        return usage.validate_device(payload)
    if header["collection"] == "usage":
        return usage.validate_payload(payload)
    return None


def make_record(header, recipient, payload, *, compress=False, **randomness):
    record_header(header)
    validate_payload(header, payload)
    raw = canonical(payload)
    require(len(raw) <= INFLATED_LIMIT, "inflated_size")
    plaintext = b"\1" + zlib.compress(raw) if compress else b"\0" + raw
    obj = {**header, **seal(recipient, record_info(header), canonical(header),
                            plaintext, **randomness)}
    validate_record(obj)
    return obj


def open_record(obj, recipient):
    validate_record(obj)
    if obj["collection"] not in ("device", "usage"):
        return None
    header = without(obj, *SEAL_FIELDS)
    sealed = {key: obj[key] for key in SEAL_FIELDS}
    plaintext = open_seal(recipient, record_info(header), canonical(header), sealed)
    mode, body = plaintext[:1], plaintext[1:]
    require(mode in (b"\0", b"\1"), "compression_mode")
    if mode == b"\1":
        inflater = zlib.decompressobj()
        try:
            body = inflater.decompress(body, INFLATED_LIMIT + 1)
        except zlib.error as exc:
            raise Rejected("invalid_zlib") from exc
        require(len(body) <= INFLATED_LIMIT, "inflated_size")
        require(inflater.eof and not inflater.unused_data, "invalid_zlib")
    require(len(body) <= INFLATED_LIMIT, "inflated_size")
    return validate_payload(header, parse(body))


def bucket_digest(records):
    ordered = []
    seen = set()
    for record in records:
        validate_record(record)
        key = unb64(record["key"], 32)
        require(key not in seen, "duplicate_record")
        seen.add(key)
        ordered.append((key, record["head"].to_bytes(8, "big") + sha(canonical(record))))
    buckets = [bytearray() for _ in range(256)]
    for key, suffix in sorted(ordered):
        buckets[key[0]].extend(key + suffix)
    hashes = [sha(bucket) for bucket in buckets]
    return hashes, sha(b"".join(hashes))


def head_hash(head):
    return b64(H(HEAD, head))


def checkpoint(head):
    return {"head": head["head"], "hash": head_hash(head)}


def validate_head(obj):
    shape(obj, HEAD_FIELDS)
    validate_scope(obj)
    if obj["head"] == 1:
        require(obj["previous"] is None, "head_previous")
    else:
        unb64(obj["previous"], 32)
    integer(obj["base"], 0, obj["head"])
    require(type(obj["complete"]) is bool, "invalid_boolean")
    integer(obj["count"])
    integer(obj["roster"], 1)
    unb64(obj["digest"], 32)
    unb64(obj["roster_hash"], 32)
    unb64(obj["signature"], 64)


def verify_head(head, pin, expected_scope):
    validate_head(head)
    require(scope(head) == expected_scope, "wrong_owner_scope")
    used = pin.history.get(head["roster"])
    require(used is not None and roster.name(used) == head["roster_hash"], "unknown_roster")
    require(used["workspace"] == head["workspace"], "wrong_workspace")
    owner = roster.devices(used).get(head["owner"])
    require(owner is not None and roster.has_grant(owner, head["collection"], "w"), "write_grant")
    require(head["collection"] in roster.generations(used), "unknown_collection")
    verify(owner["signing"], HEAD, head, head["signature"])


def verify_state(head, records, pin):
    require(len(records) == head["count"], "count_mismatch")
    keys = roster.generations(pin.latest)[head["collection"]]
    for record in records.values():
        require(scope(record) == scope(head), "wrong_owner_scope")
        require(head["base"] <= record["head"] <= head["head"], "record_head")
        require(record["generation"] <= len(keys), "unknown_generation")
    require(b64(bucket_digest(records.values())[1]) == head["digest"], "digest_mismatch")


class Reader:
    """Retain candidate feed objects and promote only a drained verified state."""

    def __init__(self, pin, workspace, collection_name, owner, *, floor=None):
        self.pin = pin
        self.scope = workspace, collection_name, owner
        if floor is not None:
            roster.validate_last({collection_name: floor})
        self.floor = deepcopy(floor)
        self.latest = None
        self.verified = None
        self.records = {}
        self.visible = {}
        self.visible_head = None

    def page(self, *, records=(), head=None, drained):
        require(type(drained) is bool, "invalid_boolean")
        records = tuple(records)
        for record in records:
            validate_record(record)
            require(scope(record) == self.scope, "wrong_owner_scope")
        for record in records:
            self.records[record["key"]] = deepcopy(record)
        if head is not None:
            self.latest = deepcopy(head)
        if not drained:
            return "pending", None
        try:
            return self._drained(), None
        except Rejected as exc:
            state = "conflict" if exc.code in ("head_rollback", "head_fork", "roster_fork") else "incomplete"
            return state, exc.code

    def _drained(self):
        require(not self.pin.forked, "roster_fork")
        head = self.latest
        require(head is not None, "missing_head")
        verify_head(head, self.pin, self.scope)
        current = checkpoint(head)
        if self.verified is not None:
            require(head["head"] >= self.verified["head"], "head_rollback")
            if head["head"] == self.verified["head"]:
                require(current == checkpoint(self.verified), "head_fork")
            require(head["base"] >= self.verified["base"], "base_rollback")
        if self.floor is not None:
            require(head["head"] >= self.floor["head"], "below_floor")
            if head["head"] == self.floor["head"]:
                require(current == self.floor, "head_fork")
        owner = roster.devices(self.pin.latest)[head["owner"]]
        if owner["status"] == "revoked":
            require(owner["last"].get(head["collection"]) == current, "revoked_last")
        candidate = {key: record for key, record in self.records.items()
                     if record["head"] >= head["base"]}
        verify_state(head, candidate, self.pin)
        self.records = candidate
        self.verified = deepcopy(head)
        if not head["complete"]:
            return "incomplete"
        self.visible = deepcopy(candidate)
        self.visible_head = deepcopy(head)
        return "current"


class CommitState:
    """Pure per-stream commit transaction. The caller supplies the verified roster."""

    def __init__(self, pin, workspace, collection_name, owner):
        self.pin = pin
        self.scope = workspace, collection_name, owner
        self.head = None
        self.records = {}
        self.last_bytes = None

    def apply(self, data):
        if self.last_bytes is not None and data == self.last_bytes:
            return "repeated"
        require(len(data) <= COMMIT_LIMIT, "commit_size")
        obj = parse(data)
        shape(obj, ("head", "records"))
        head = obj["head"]
        verify_head(head, self.pin, self.scope)
        require(not self.pin.forked, "roster_fork")
        number = self.head["head"] + 1 if self.head else 1
        previous = head_hash(self.head) if self.head else None
        require(head["head"] == number and head["previous"] == previous, "head_conflict")
        old_base = self.head["base"] if self.head else 0
        require(head["base"] in (old_base, number), "invalid_base")
        device = roster.devices(self.pin.latest)[head["owner"]]
        require(roster.has_grant(device, head["collection"], "w"), "write_grant")
        generation = len(roster.generations(self.pin.latest)[head["collection"]])
        require(type(obj["records"]) is list, "invalid_records")
        records = {} if head["base"] == number else self.records.copy()
        changes = set()
        for record in obj["records"]:
            validate_record(record)
            require(scope(record) == self.scope, "wrong_owner_scope")
            require(record["head"] == number, "record_head")
            require(record["generation"] == generation, "stale_generation")
            key = record["key"]
            require(key not in changes, "duplicate_record")
            changes.add(key)
            records[key] = record
        verify_state(head, records, self.pin)
        self.head, self.records, self.last_bytes = head, records, data
        return "applied"
