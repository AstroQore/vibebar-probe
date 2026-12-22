"""Translate allowlisted scanner facts into the v2 usage vocabulary."""

from datetime import datetime, timezone

from . import wire

HARNESSES = {"codex": "codex", "claude": "claudeCode", "grok": "grokBuild",
             "antigravity": "antigravity"}
# Leave room for the encrypted envelope and base64 even with incompressible JSON.
PART_BYTES = 700 * 1024
# The entries used by the probe, from protocol usage-identity.json.
IDENTITIES = {"active": {
    "codex": {"kind": "response", "fields": ["response_id"]},
    "claudeCode": {"kind": "message-request", "fields": ["message_id", "request_id"]},
    "grokBuild": {"kind": "event-model", "fields": ["event_id", "model"]},
}}


def utc_hour(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")


def event(fact):
    return {
        "id": fact.portable_id,
        "t": max(0, int(datetime.fromisoformat(fact.occurred_at.replace("Z", "+00:00")).timestamp())),
        "m": fact.model or "unknown",
        "s": fact.session_pseudonym or fact.source_key,
        "in": fact.input_tokens,
        "out": fact.output_tokens,
        "cr": fact.cache_read_tokens,
        "cw": fact.cache_creation_tokens,
        "cw1h": fact.cache_creation_1h_tokens,
        "tier": fact.service_tier or None,
        "status": fact.request_status,
        "project": None,
    }


def hour_records(harness, hour, rows):
    """Split deterministically and deduplicate portable IDs before splitting."""
    native, anonymous = {}, []
    parser = 1
    for local_key, version, encoded in rows:
        value = wire.parse(encoded)
        parser = max(parser, version)
        if value["id"] is None:
            anonymous.append((value["t"], local_key, encoded))
        else:
            native.setdefault(value["id"], (value["t"], local_key, encoded))

    prefix = f"-/{harness}/{hour[:13]}/"
    base = {"schema": 1, "kind": "usage_hour", "harness": harness,
            "hour": hour, "parser": parser, "via": None}
    events, used, part = [], 1024, 0
    # Retain compact canonical bytes while sorting an hour. Only the
    # current output part needs materialized event dictionaries.
    anonymous.extend(native.values())
    del native
    anonymous.sort()
    for _, _, encoded in anonymous:
        size = len(encoded)
        if events and used + size + 1 > PART_BYTES:
            identifier = prefix + str(part)
            yield identifier, dict(base, id=identifier, events=events)
            events, used, part = [], 1024, part + 1
        events.append(wire.parse(encoded))
        used += size + 1
    if events:
        identifier = prefix + str(part)
        yield identifier, dict(base, id=identifier, events=events)
