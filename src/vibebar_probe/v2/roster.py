"""Roster shape, transitions, and a reader's verified roster history."""

from copy import deepcopy

from .wire import (
    H, PREFIX, b64, collection, integer, public, require, shape, unb64,
    uuid, verify, version,
)

LABEL = PREFIX + "roster"
REQUIRED = ("v", "workspace", "version", "previous", "recovery", "devices",
            "collections", "signer", "signature")


def name(roster):
    return b64(H(LABEL, roster))


def devices(roster):
    return {device["id"]: device for device in roster["devices"]}


def generations(roster):
    return {item["name"]: [key["public"] for key in item["keys"]]
            for item in roster["collections"]}


def has_grant(device, name, access):
    return device["status"] == "active" and access in device["grants"].get(name, "")


def validate_last(last):
    require(type(last) is dict, "object_required")
    for name, head in last.items():
        collection(name)
        shape(head, ("head", "hash"))
        integer(head["head"], 1)
        unb64(head["hash"], 32)


def validate(roster):
    shape(roster, REQUIRED, ("recovery_signature",))
    version(roster)
    uuid(roster["workspace"])
    integer(roster["version"], 1)
    genesis = roster["version"] == 1
    if genesis:
        require(roster["previous"] is None, "broken_chain")
        require("recovery_signature" in roster, "missing_field")
        unb64(roster["recovery_signature"], 64)
    else:
        unb64(roster["previous"], 32)
        require("recovery_signature" not in roster, "unknown_field")
    unb64(roster["signature"], 64)
    if roster["signer"] != "recovery":
        uuid(roster["signer"])
    shape(roster["recovery"], ("signing", "agreement"))
    public(roster["recovery"]["signing"])
    public(roster["recovery"]["agreement"])

    require(type(roster["collections"]) is list, "invalid_collections")
    collection_names = set()
    collection_points = set()
    for item in roster["collections"]:
        shape(item, ("name", "keys"))
        collection(item["name"])
        require(item["name"] not in collection_names, "duplicate_collection")
        collection_names.add(item["name"])
        require(type(item["keys"]) is list and item["keys"], "invalid_generations")
        for generation, key in enumerate(item["keys"], start=1):
            shape(key, ("generation", "public"))
            integer(key["generation"], 1)
            require(key["generation"] == generation, "generation_sequence")
            public(key["public"])
            require(key["public"] not in collection_points, "generation_key_reuse")
            collection_points.add(key["public"])

    require(type(roster["devices"]) is list and roster["devices"], "invalid_devices")
    ids = set()
    for device in roster["devices"]:
        shape(device, ("id", "kind", "status", "signing", "agreement", "grants"), ("last",))
        uuid(device["id"])
        require(device["id"] not in ids, "duplicate_device")
        ids.add(device["id"])
        require(device["kind"] in ("full", "source"), "device_kind")
        require(device["status"] in ("active", "revoked"), "device_status")
        public(device["signing"])
        public(device["agreement"])
        require(type(device["grants"]) is dict, "invalid_grant")
        for name, grant in device["grants"].items():
            collection(name)
            require(name in collection_names, "unknown_collection")
            require(grant in ("r", "w", "rw"), "invalid_grant")
        if device["status"] == "revoked":
            require("last" in device, "missing_field")
            validate_last(device["last"])
        else:
            require("last" not in device, "unknown_field")
            if device["kind"] == "full":
                require(all(device["grants"].get(name) == "rw" for name in collection_names),
                        "full_grant")


def verify_roster(candidate, previous=None, *, current_heads=None, recovery_signing=None):
    """Verify one successor. Relay supplies an authoritative current_heads map."""
    validate(candidate)
    signer = candidate["signer"]
    recovery = candidate["recovery"]["signing"]
    if previous is None:
        require(candidate["version"] == 1, "broken_chain")
        require(len(candidate["devices"]) == 1 and "device" in generations(candidate), "invalid_genesis")
        first = candidate["devices"][0]
        require(first["kind"] == "full" and first["status"] == "active"
                and signer == first["id"], "invalid_genesis")
        require(all(len(keys) == 1 for keys in generations(candidate).values()),
                "generation_sequence")
        require(recovery_signing is None or recovery == recovery_signing, "recovery_key_mismatch")
        verify(recovery, LABEL, candidate, candidate["recovery_signature"])
        verify(first["signing"], LABEL, candidate, candidate["signature"])
        return

    require(candidate["version"] == previous["version"] + 1
            and candidate["previous"] == name(previous), "broken_chain")
    require(candidate["workspace"] == previous["workspace"], "immutable_workspace")
    require(candidate["recovery"] == previous["recovery"], "immutable_recovery")
    old_devices, new_devices = devices(previous), devices(candidate)
    if signer == "recovery":
        signing = recovery
    else:
        require(signer in old_devices, "self_admission")
        old_signer = old_devices[signer]
        require(old_signer["kind"] == "full" and old_signer["status"] == "active",
                "unauthorized_signer")
        signing = old_signer["signing"]
    verify(signing, LABEL, candidate, candidate["signature"])

    old_keys, new_keys = generations(previous), generations(candidate)
    for name_, keys in old_keys.items():
        updated = new_keys.get(name_, [])
        require(updated[:len(keys)] == keys, "immutable_generation")
        require(len(updated) <= len(keys) + 1, "generation_sequence")
    for name_ in new_keys.keys() - old_keys.keys():
        require(len(new_keys[name_]) == 1, "generation_sequence")

    for id_, old in old_devices.items():
        require(id_ in new_devices, "device_removed")
        new = new_devices[id_]
        if old["status"] == "revoked":
            require(new == old, "immutable_revoked_device")
            continue
        for key in ("kind", "signing", "agreement"):
            require(old[key] == new[key], "immutable_device_" + key)
        revoked = new["status"] == "revoked"
        if revoked:
            require(new["grants"] == old["grants"], "revoked_grants_changed")
        for name_, grant in old["grants"].items():
            if "r" in grant and name_ in old_keys and not has_grant(new, name_, "r"):
                require(len(new_keys[name_]) > len(old_keys[name_]), "rotation_required")
            if not revoked and "w" in grant:
                require(has_grant(new, name_, "w"), "write_grant_removed")
        if revoked and current_heads is not None:
            require(new["last"] == current_heads.get(id_, {}), "stale_last")
    for id_ in new_devices.keys() - old_devices.keys():
        require(new_devices[id_]["status"] == "active", "device_status")


class RosterPin:
    """Retain verified versions for historical grant checks."""

    def __init__(self, genesis_hash):
        unb64(genesis_hash, 32)
        self.genesis_hash = genesis_hash
        self.history = {}
        self.forked = False

    @property
    def latest(self):
        return self.history.get(len(self.history))

    def observe(self, candidate, *, confirmed=True):
        if not confirmed:
            return "unconfirmed"
        require(type(candidate) is dict, "object_required")
        number = candidate.get("version")
        integer(number, 1)
        if self.latest is not None and number < self.latest["version"]:
            return "ignored"
        verify_roster(candidate, self.history.get(number - 1))
        candidate_hash = name(candidate)
        if ((number == 1 and candidate_hash != self.genesis_hash)
                or (number in self.history and candidate_hash != name(self.history[number]))):
            self.forked = True
        require(not self.forked, "roster_fork")
        if number not in self.history:
            self.history[number] = deepcopy(candidate)
        return "pinned"
