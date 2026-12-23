"""Usage payloads, native identity and deterministic selection of reports."""

import re
from datetime import date, datetime, timezone

from .wire import (
    PREFIX, b64, canonical, collection, fields, integer, require, sha, shape, string,
    unb64, uuid,
)

COUNTS = ("in", "out", "cr", "cw", "cw1h")
EVENT_FIELDS = ("id", "t", "m", "s", *COUNTS)
OPTIONAL_EVENT_FIELDS = ("cost", "tier", "status", "project")
ACCOUNT_WIDE = ("cursor", "grokBot")
HOUR_FIELDS = ("schema", "kind", "id", "harness", "hour", "parser", "via", "events")
LEGACY_FIELDS = ("schema", "kind", "id", "harness", "day", "totals")
DEVICE_FIELDS = ("name", "platform", "app_version", "time_zone", "sources",
                 "roster", "sleep", "interval", "heads")


def known_fields(obj, names):
    return {name: obj[name] for name in names if name in obj}


def usage_id(registry, harness, native):
    """Native fields are extracted by the harness parser, before its fallbacks."""
    spec = registry["active"].get(harness)
    if spec is None:
        return None
    values = [native.get(name) for name in spec["fields"]]
    if any(value is None or value == "" for value in values):
        return None
    for value in values:
        string(value)
    return b64(sha((PREFIX + "usage-id").encode() + b"\0"
                   + fields(harness, spec["kind"], *values)))


def component(value):
    string(value)
    require("/" not in value, "invalid_identifier")


def harness_name(value):
    component(value)
    require(re.fullmatch(r"[a-z][A-Za-z0-9]*", value), "invalid_harness")
    require(value not in ACCOUNT_WIDE, "account_wide_usage")


def _schema(obj):
    require(type(obj["schema"]) is int and obj["schema"] == 1, "payload_schema")
    harness_name(obj["harness"])


def _counts(obj):
    for key in COUNTS:
        integer(obj[key])
    require(obj["cw1h"] <= obj["cw"], "cache_write_subset")
    if obj.get("cost") is not None:
        integer(obj["cost"])


def validate_event(event, start):
    shape(event, EVENT_FIELDS, open_fields=True)
    if event["id"] is not None:
        unb64(event["id"], 32)
    integer(event["t"])
    require(start <= event["t"] < start + 3600, "event_hour")
    for key in ("m", "s"):
        string(event[key])
    for key in ("tier", "status", "project"):
        if event.get(key) is not None:
            string(event[key])
    _counts(event)


def hour_start(hour):
    require(type(hour) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:00:00Z", hour),
            "invalid_hour")
    try:
        return int(datetime.strptime(hour, "%Y-%m-%dT%H:%M:%SZ")
                   .replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        require(False, "invalid_hour")


def validate_hour(obj):
    shape(obj, HOUR_FIELDS, open_fields=True)
    _schema(obj)
    require(obj["kind"] == "usage_hour", "payload_kind")
    start = hour_start(obj["hour"])
    integer(obj["parser"], 1)
    via = obj["via"]
    if via is not None:
        component(via)
        require(via != "-", "invalid_identifier")
    prefix = f'{via or "-"}/{obj["harness"]}/{obj["hour"][:13]}/'
    require(type(obj["id"]) is str and obj["id"].startswith(prefix)
            and re.fullmatch(r"0|[1-9][0-9]*", obj["id"][len(prefix):]), "invalid_identifier")
    require(type(obj["events"]) is list, "invalid_events")
    for event in obj["events"]:
        validate_event(event, start)


def validate_legacy(obj):
    shape(obj, LEGACY_FIELDS, open_fields=True)
    _schema(obj)
    require(obj["kind"] == "usage_legacy", "payload_kind")
    day = obj["day"]
    require(type(day) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day), "invalid_day")
    try:
        date.fromisoformat(day)
    except ValueError:
        require(False, "invalid_day")
    require(obj["id"] == f'legacy/{obj["harness"]}/{day}', "invalid_identifier")
    shape(obj["totals"], COUNTS, open_fields=True)
    _counts(obj["totals"])


def validate_payload(obj):
    """Validate known usage kinds and return the fields this reader understands."""
    shape(obj, ("kind",), open_fields=True)
    string(obj["kind"])
    if obj["kind"] == "usage_hour":
        validate_hour(obj)
        return known_fields(obj, HOUR_FIELDS) | {
            "events": [known_fields(event, (*EVENT_FIELDS, *OPTIONAL_EVENT_FIELDS)) for event in obj["events"]]
        }
    if obj["kind"] == "usage_legacy":
        validate_legacy(obj)
        return known_fields(obj, LEGACY_FIELDS) | {"totals": known_fields(obj["totals"], (*COUNTS, "cost"))}
    return None


def validate_device(obj):
    shape(obj, DEVICE_FIELDS, open_fields=True)
    for key in ("name", "platform", "app_version", "time_zone"):
        string(obj[key])
    require(type(obj["sources"]) is dict, "object_required")
    for key, state in obj["sources"].items():
        string(key)
        require(state in ("ok", "absent", "locked", "unsupported", "error"), "source_status")
    integer(obj["roster"], 1)
    require(type(obj["sleep"]) is bool, "invalid_boolean")
    integer(obj["interval"], 1)
    require(type(obj["heads"]) is dict, "object_required")
    for name, head in obj["heads"].items():
        collection(name)
        require(name != "device", "device_self_head")
        integer(head, 1)
    if "replaces" in obj:
        replacement = obj["replaces"]
        shape(replacement, ("via", "hour"), open_fields=True)
        component(replacement["via"])
        require(replacement["via"] != "-", "invalid_identifier")
        hour_start(replacement["hour"])
    result = known_fields(obj, DEVICE_FIELDS)
    if "at" in obj:
        integer(obj["at"], 0)
        require(obj["at"] <= 253_402_300_799, "integer_range")
        result["at"] = obj["at"]
    if "replaces" in obj:
        result["replaces"] = known_fields(obj["replaces"], ("via", "hour"))
    return result


def count_events(reports, *, replacements=None, include_legacy=False):
    """Return chosen event rows and separate per-device legacy rows.

    The caller supplies current verified reports, once per live record, and
    any verified legacy probe cutoffs as a via-to-hour mapping.
    """
    chosen, legacy, unkeyed = {}, [], []
    replacements = replacements or {}
    for report in reports:
        shape(report, ("device", "kind", "payload"))
        device, kind, payload = report["device"], report["kind"], report["payload"]
        uuid(device)
        require(kind in ("full", "source"), "device_kind")
        payload = validate_payload(payload)
        if payload is None:
            continue
        if payload["kind"] == "usage_legacy":
            legacy.append(report | {"payload": payload})
            continue
        via = payload["via"]
        if via in replacements and hour_start(payload["hour"]) >= hour_start(replacements[via]):
            continue
        priority = (2 if via is not None else (0 if kind == "full" else 1),
                    -payload["parser"], device)
        identifier = payload["id"].encode("utf-8")
        # Within one record the last event with an id stands for it.
        last = {event["id"]: index for index, event in enumerate(payload["events"])}
        for index, event in enumerate(payload["events"]):
            if event["id"] is not None and last[event["id"]] != index:
                continue
            row = {"device": device, "harness": payload["harness"], "via": via, "event": event}
            identity = event["id"]
            if identity is None:
                unkeyed.append(row)
                continue
            previous = chosen.get(identity)
            rank = priority, identifier
            if previous is None or priority < previous[0][0] or (
                priority == previous[0][0] and identifier > previous[0][1]
            ):
                chosen[identity] = rank, [row]
            elif rank == previous[0]:
                previous[1].append(row)
    identified = []
    for _, rows in chosen.values():
        require(all(row == rows[0] for row in rows), "usage_ambiguous")
        identified.append(rows[0])
    events = identified + unkeyed
    counted = [row["event"] for row in events]
    if include_legacy:
        counted.extend(row["payload"]["totals"] for row in legacy)
    return {"events": sorted(events, key=canonical), "legacy": sorted(legacy, key=canonical),
            "totals": {key: sum(row[key] for row in counted) for key in COUNTS}}
