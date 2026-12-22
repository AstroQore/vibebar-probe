"""Recovery key text, derived P-256 keys and collection key packets."""

import hmac

from . import roster
from .wire import (
    ORDER, PREFIX, canonical, collection, derive, fields, integer, open_seal, point,
    private, require, seal, sha, shape, unb64, uuid, validate_sealed, version, without,
)

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
PACKET_HEADER = ("v", "workspace", "collection", "generation", "recipient")


def crockford_encode(raw):
    """Encode in byte order, padding the final symbol with zero low bits."""
    padding = (-8 * len(raw)) % 5
    value = int.from_bytes(raw, "big") << padding
    return "".join(ALPHABET[(value >> shift) & 31]
                   for shift in range(len(raw) * 8 + padding - 5, -1, -5))


def crockford_decode(text, *, reason):
    require(type(text) is str and text.isascii(), reason)
    symbols = text.upper().replace("-", "").translate(str.maketrans("OIL", "011"))
    require(bool(symbols) and all(ch in ALPHABET for ch in symbols), reason)
    value = 0
    for ch in symbols:
        value = (value << 5) | ALPHABET.index(ch)
    size, padding = divmod(len(symbols) * 5, 8)
    raw = (value >> padding).to_bytes(size, "big")
    require(crockford_encode(raw) == symbols, reason)
    return raw


def recovery_text(seed):
    require(len(seed) == 32, "seed_length")
    symbols = crockford_encode(seed + sha(seed)[:3])
    return "-".join(symbols[i:i + 4] for i in range(0, len(symbols), 4))


def recovery_seed(text):
    raw = crockford_decode(text, reason="recovery_text")
    require(len(raw) == 35, "recovery_text")
    require(hmac.compare_digest(sha(raw[:32])[:3], raw[32:]), "recovery_checksum")
    return raw[:32]


def recovery_keys(seed):
    require(len(seed) == 32, "seed_length")
    return {
        use: private(int.from_bytes(derive(seed, fields(PREFIX + "recovery-" + use), 48),
                                    "big") % (ORDER - 1) + 1)
        for use in ("signing", "agreement")
    }


def packet_header(obj):
    shape(obj, PACKET_HEADER)
    version(obj)
    uuid(obj["workspace"])
    collection(obj["collection"])
    integer(obj["generation"], 1)
    if obj["recipient"] != "recovery":
        uuid(obj["recipient"])


def validate_packet(obj):
    shape(obj, (*PACKET_HEADER, "sealed"))
    packet_header(without(obj, "sealed"))
    validate_sealed(obj["sealed"])
    unb64(obj["sealed"]["ciphertext"], 48)


def packet_info(header):
    return fields(PREFIX + "keypacket", header["workspace"], header["collection"],
                  header["generation"], header["recipient"])


def make_packet(header, recipient_public, scalar, **randomness):
    packet_header(header)
    private(scalar)
    return {**header, "sealed": seal(recipient_public, packet_info(header), canonical(header),
                                    scalar.to_bytes(32, "big"), **randomness)}


def open_packet(packet, recipient, verified_roster):
    validate_packet(packet)
    header = without(packet, "sealed")
    require(header["workspace"] == verified_roster["workspace"], "wrong_workspace")
    collection_keys = roster.generations(verified_roster).get(header["collection"], [])
    generation = header["generation"]
    require(generation <= len(collection_keys), "unknown_generation")
    recipient_id = header["recipient"]
    if recipient_id == "recovery":
        expected = verified_roster["recovery"]["agreement"]
    else:
        device = roster.devices(verified_roster).get(recipient_id)
        require(device is not None and roster.has_grant(device, header["collection"], "r"),
                "read_grant")
        expected = device["agreement"]
    require(point(recipient) == expected, "wrong_recipient")
    raw = open_seal(recipient, packet_info(header), canonical(header), packet["sealed"])
    require(len(raw) == 32, "binary_length")
    key = private(int.from_bytes(raw, "big"))
    require(point(key) == collection_keys[generation - 1], "wrong_scalar")
    return key


def required_packets(previous, candidate):
    """Return the sorted (collection, generation, recipient) publication set."""
    before_keys = roster.generations(previous) if previous is not None else {}
    before_devices = roster.devices(previous) if previous is not None else {}
    after_devices = roster.devices(candidate)
    required = []
    for name, keys in roster.generations(candidate).items():
        count = len(before_keys.get(name, []))
        for generation in range(count + 1, len(keys) + 1):
            required.append((name, generation, "recovery"))
        for recipient, device in after_devices.items():
            if not roster.has_grant(device, name, "r"):
                continue
            before = before_devices.get(recipient)
            first = count + 1 if before and roster.has_grant(before, name, "r") else 1
            for generation in range(first, len(keys) + 1):
                required.append((name, generation, recipient))
    return sorted(required)


def verify_publication(previous, candidate, packets, *, current_heads=None):
    """Validate the roster and submitted packet headers as one publication.

    The Relay can check coverage and bindings. Only recipients can open
    packets and compare the enclosed scalar with the roster public point.
    """
    roster.verify_roster(candidate, previous, current_heads=current_heads)
    require(type(packets) is list, "invalid_packets")
    seen = set()
    generations = roster.generations(candidate)
    devices = roster.devices(candidate)
    for packet in packets:
        validate_packet(packet)
        require(packet["workspace"] == candidate["workspace"], "wrong_workspace")
        name, generation, recipient = (packet[key] for key in ("collection", "generation", "recipient"))
        require(generation <= len(generations.get(name, [])), "unknown_generation")
        if recipient != "recovery":
            device = devices.get(recipient)
            require(device is not None and roster.has_grant(device, name, "r"), "read_grant")
        index = name, generation, recipient
        require(index not in seen, "duplicate_packet")
        seen.add(index)
    required = set(required_packets(previous, candidate))
    require(seen >= required, "missing_key_packet")
    require(seen <= required, "unexpected_key_packet")
