"""Read-only consumers of the v2 cross-language fixtures."""

import json
import unittest
from copy import deepcopy
from pathlib import Path

from vibebar_probe.v2 import handshake, keys, records, roster, usage, wire

ROOT = Path(__file__).resolve().parents[0]


def read(name):
    return json.loads((ROOT / "vectors" / "v2" / (name + ".json")).read_text(encoding="utf-8"))


def private(hex_value):
    return wire.private(int(hex_value, 16))


def randomness(vector):
    result = {"nonce": bytes.fromhex(vector["nonce_hex"])}
    if "ephemeral_scalar_hex" in vector:
        result["ephemeral"] = private(vector["ephemeral_scalar_hex"])
    return result


class ConformanceTests(unittest.TestCase):
    def reject(self, reason, call, *args, **kwargs):
        with self.assertRaises(wire.Rejected) as error:
            call(*args, **kwargs)
        self.assertEqual(error.exception.code, reason)

    def test_wire(self):
        vector = read("wire")
        token = vector["token"]
        raw_token = bytes.fromhex(token["raw_hex"])
        self.assertEqual(wire.b64(raw_token), token["bearer"])
        self.assertEqual(wire.token_hash(raw_token), token["digest"])
        self.reject(token["reject"]["reason"], wire.token_hash, bytes.fromhex(token["reject"]["raw_hex"]))
        canonical = vector["json"]
        raw = bytes.fromhex(canonical["hex"])
        self.assertEqual(wire.canonical(canonical["object"]), raw)
        self.assertEqual(wire.parse(raw), canonical["object"])

        def shape(value):
            wire.shape(value, ("a",))

        self.assertEqual(wire.parse(bytes.fromhex(canonical["valid_shape_hex"]), shape), {"a": 1})
        for case in canonical["reject"]:
            with self.subTest(case=case["name"]):
                self.reject(case["reason"], wire.parse, bytes.fromhex(case["hex"]), shape)

        message = vector["message"]
        self.assertEqual(wire.M(message["label"], message["object"]).hex(), message["m_hex"])

        def check_hash(obj):
            wire.require(wire.b64(wire.H(message["label"], obj)) == message["hash"], "hash_mismatch")

        check_hash(message["object"])
        case = message["reject"]
        self.reject(case["reason"], check_hash, case["object"])

        def field_vector(values):
            typed = []
            for value in values:
                if isinstance(value, dict):
                    value = int(value["u64"]) if "u64" in value else bytes.fromhex(value["hex"])
                typed.append(value)
            return wire.fields(*typed)

        f = vector["fields"]
        self.assertEqual(field_vector(f["values"]).hex(), f["hex"])
        self.reject(f["reject"]["reason"], field_vector, f["reject"]["values"])

        sig = vector["signature"]
        verify_args = sig["public"], sig["label"], sig["object"]
        wire.verify(*verify_args, sig["object"]["signature"])
        high = sig["reject"]
        self.reject(high["reason"], wire.verify, *verify_args, high["signature"])
        key = private(sig["input"]["private_scalar_hex"])
        wire.verify(*verify_args, wire.sign(key, sig["label"], sig["object"]))

        sealed = vector["seal"]
        key = private(sealed["recipient_scalar_hex"])
        info, aad, plain = (bytes.fromhex(sealed[name]) for name in ("info_hex", "aad_hex", "plaintext_hex"))
        self.assertEqual(wire.seal(wire.point(key), info, aad, plain, **randomness(sealed["input"])),
                         sealed["sealed"])
        self.assertEqual(wire.open_seal(key, info, aad, sealed["sealed"]), plain)
        bad_aad = sealed["reject"]
        self.reject(bad_aad["reason"], wire.open_seal, key, info, bytes.fromhex(bad_aad["aad_hex"]), sealed["sealed"])

    def test_roster(self):
        vector = read("roster")
        chain = vector["chain"]
        pin = roster.RosterPin(vector["genesis_hash"])
        self.assertEqual(roster.name(chain["genesis"]), vector["genesis_hash"])
        self.assertEqual(pin.observe(chain["genesis"], confirmed=False), "unconfirmed")
        self.assertIsNone(pin.latest)
        for name in ("genesis", "admitted", "rotated", "revoked"):
            with self.subTest(name=name):
                roster.verify_roster(chain[name], pin.latest, current_heads=vector["current_heads"])
                self.assertEqual(pin.observe(chain[name]), "pinned")
        self.assertEqual(pin.observe(chain["admitted"]), "ignored")
        self.assertEqual(pin.observe(chain["revoked"]), "pinned")
        for case in vector["reject"]:
            with self.subTest(case=case["name"]):
                self.reject(case["reason"], roster.verify_roster, case["object"], chain[case["parent"]],
                            current_heads=vector["current_heads"])
        case = vector["missing_genesis_signature"]
        self.reject(case["reason"], roster.verify_roster, case["object"])
        fork = roster.RosterPin(vector["genesis_hash"])
        for name in ("genesis", "admitted", "rotated"):
            fork.observe(chain[name])
        self.reject(vector["fork"]["reason"], fork.observe, vector["fork"]["object"])
        self.assertTrue(fork.forked)
        self.assertEqual(fork.latest, chain["rotated"])

    def test_keys(self):
        vector = read("keys")
        roster.verify_roster(vector["roster"])
        seed = bytes.fromhex(vector["seed_hex"])
        self.assertEqual(keys.recovery_text(seed), vector["text"])
        for text in ("text", "alias_text"):
            self.assertEqual(keys.recovery_seed(vector[text]), seed)
        case = vector["reject_text"]
        self.reject(case["reason"], keys.recovery_seed, case["text"])
        derived = keys.recovery_keys(seed)
        for use, key in derived.items():
            self.assertEqual(key.private_numbers().private_value, int(vector["derived"][use]["scalar_hex"], 16))
            self.assertEqual(wire.point(key), vector["derived"][use]["point"])
        case = vector["packet"]
        agreement = derived["agreement"]
        self.assertEqual(keys.make_packet(wire.without(case["object"], "sealed"), wire.point(agreement),
                                          int(case["scalar_hex"], 16),
                                          **randomness(vector["seal_inputs"]["packet/right"])), case["object"])
        actual = keys.open_packet(case["object"], agreement, vector["roster"])
        self.assertEqual(actual.private_numbers().private_value, int(case["scalar_hex"], 16))
        bad = case["reject"]
        self.assertEqual(keys.make_packet(wire.without(bad["object"], "sealed"), wire.point(agreement),
                                          int(bad["scalar_hex"], 16),
                                          **randomness(vector["seal_inputs"]["packet/wrong"])), bad["object"])
        self.reject(bad["reason"], keys.open_packet, bad["object"], agreement, vector["roster"])

    def test_records_and_digest(self):
        vector = read("records")
        scalars = list(map(private, vector["ring_scalars_hex"]))
        for name, payload in vector["payloads"].items():
            with self.subTest(name=name):
                record = vector["records"][name]
                key = scalars[record["generation"] - 1]
                self.assertEqual(records.open_record(record, key), payload)
                identifier = vector["identifiers"][name]
                self.assertEqual(records.record_key(bytes.fromhex(vector["record_secret_hex"]), identifier),
                                 record["key"])
                # zlib streams may differ across implementations. The supplied
                # bytes must open, but only raw mode must reproduce ciphertext.
                if name != "replacement":
                    self.assertEqual(records.make_record(wire.without(record, *wire.SEAL_FIELDS),
                                                         wire.point(key), payload,
                                                         **randomness(vector["seal_inputs"][name])), record)
        for name, reason in vector["reject_open"].items():
            with self.subTest(name=name):
                self.reject(reason, records.open_record, vector["records"][name], scalars[0])
        for name, case in vector["digests"].items():
            with self.subTest(name=name):
                items = [vector["records"][key] for key in case["records"]]
                buckets, digest = records.bucket_digest(items)
                self.assertEqual(len(buckets), 256)
                self.assertEqual(wire.b64(digest), case["digest"])
                self.assertEqual({str(i): wire.b64(value) for i, value in enumerate(buckets)
                                  if value != wire.sha(b"")}, case["buckets"])
        bad = vector["reject_digest"]
        self.reject(bad["reason"], records.bucket_digest, [vector["records"][name] for name in bad["records"]])

    def test_reader(self):
        vector, rv = read("records"), read("roster")
        for case in vector["reader"]:
            with self.subTest(case=case["name"]):
                pin = roster.RosterPin(rv["genesis_hash"])
                for name in ("genesis", "admitted", "rotated"):
                    pin.observe(rv["chain"][name])
                if case.get("revoked"):
                    pin.observe(rv["chain"]["revoked"])
                floor = records.checkpoint(vector["heads"][case["floor"]]) if "floor" in case else None
                reader = records.Reader(pin, *records.scope(vector["scope"]), floor=floor)
                for page in case["pages"]:
                    state, reason = reader.page(head=vector["heads"][page["head"]],
                                                records=[vector["records"][name] for name in page["records"]],
                                                drained=page["drained"])
                    self.assertEqual((state, reason), (page["state"], page["reason"]))
                    self.assertEqual(reader.verified and reader.verified["head"], page["verified"])
                    self.assertEqual(reader.visible_head and reader.visible_head["head"], page["visible"])
                    dg = {1: "adds", 2: "delete", 5: "late"}.get(page["visible"], "empty")
                    self.assertEqual(wire.b64(records.bucket_digest(reader.visible.values())[1]),
                                     vector["digests"][dg]["digest"])

    def test_commit_transaction(self):
        vector, rv = read("records"), read("roster")
        for sequence in ("commit", "commit_incomplete"):
            pin = roster.RosterPin(rv["genesis_hash"])
            pin.observe(rv["chain"]["genesis"])
            store = records.CommitState(pin, *records.scope(vector["scope"]))
            for case in vector[sequence]:
                with self.subTest(sequence=sequence, case=case):
                    if case.get("rotate"):
                        for name in ("admitted", "rotated"):
                            pin.observe(rv["chain"][name])
                    data = wire.canonical({"head": vector["heads"][case["head"]],
                                           "records": [vector["records"][name] for name in case["records"]]})
                    before = deepcopy((store.head, store.records, store.last_bytes))
                    if "reason" in case:
                        self.reject(case["reason"], store.apply, data)
                        self.assertEqual((store.head, store.records, store.last_bytes), before)
                    else:
                        self.assertEqual(store.apply(data), case["result"])
                        self.assertEqual(store.last_bytes, data)
                        self.assertEqual(wire.b64(records.bucket_digest(store.records.values())[1]), store.head["digest"])

    def test_limited_roles(self):
        collections = {"device", "usage", "quota", "request"}
        writer = handshake.role_grants("source", collections)
        viewer = handshake.role_grants("viewer", collections)
        self.assertEqual(writer, {"device": "w", "usage": "w"})
        self.assertEqual(viewer, {"device": "rw", "request": "rw", "quota": "r", "usage": "r"})
        self.assertEqual(handshake.role_of({"kind": "source", "grants": writer}), "writer")
        self.assertEqual(handshake.role_of({"kind": "source", "grants": viewer}), "viewer")
        self.assertEqual(handshake.role_of({"kind": "full", "grants": {}}), "full")
        self.assertIsNone(handshake.role_of({"kind": "source", "grants": {"device": "rw", "usage": "rw"}}))
        self.assertEqual(handshake.JOIN_KINDS["viewer"], "source")
        self.reject("device_kind", handshake.role_grants, "full", collections)

    def test_pairing(self):
        vector, rv = read("pairing"), read("roster")
        secret, id_ = bytes.fromhex(vector["secret_hex"]), bytes.fromhex(vector["pairing_id_hex"])
        invite = vector["invite"]
        invite_fields = {key: invite[key] for key in ("workspace", "genesis_hash", "relay")}
        values = invite_fields | {"pairing_id": id_, "secret": secret}
        self.assertEqual(handshake.invite_text(**values), invite["text"])
        self.assertEqual(handshake.parse_invite(invite["text"]), values)
        self.assertEqual(keys.crockford_decode(invite["text"][4:], reason="invite_text").hex(),
                         invite["bytes_hex"])
        for bad in invite["reject"]:
            self.reject(bad["reason"], handshake.parse_invite, bad["text"])
        for name, slot in vector["slots"].items():
            self.assertEqual(handshake.seal_slot(secret, id_, name, slot["object"], **randomness(slot["input"])),
                             slot["sealed"])
            self.assertEqual(handshake.open_slot(secret, id_, name, slot["sealed"]), slot["object"])
        for bad in vector["reject_slots"]:
            self.reject(bad["reason"], handshake.open_slot, bytes.fromhex(bad["secret_hex"]), id_, bad["context"],
                        vector["slots"][bad["sealed"]]["sealed"])

        bad = vector["reject_unknown_slot_field"]
        self.reject(bad["reason"], handshake.open_slot, secret, id_, "join", bad["object"])
        join, accepted = (vector["slots"][name]["object"] for name in ("join", "accept"))
        self.assertEqual(handshake.check_digits(join), vector["check"])
        kwargs = {"genesis_hash": vector["genesis_hash"], "join": join}
        chain = [rv["chain"][name] for name in ("genesis", "admitted")]
        pin, floors = handshake.accept_pairing(accepted, chain, workspace=vector["workspace"], **kwargs)
        self.assertEqual(pin.latest, chain[-1])
        self.assertEqual(floors, accepted["heads"])
        for bad in vector["reject_accept"]:
            chain = [rv["chain"][name] for name in bad["chain"]]
            self.reject(bad["reason"], handshake.accept_pairing, accepted, chain,
                        workspace=bad["workspace"], **kwargs)

    def test_recovery(self):
        vector, rv = read("recovery"), read("roster")
        seed, workspace = bytes.fromhex(vector["seed_hex"]), vector["workspace"]
        fixtures = rv["chain"] | {"forged": vector["forged"]}
        for case in vector["history"]:
            with self.subTest(case=case):
                chain = [fixtures[name] for name in case["chain"]]
                if "reason" in case:
                    self.reject(case["reason"], handshake.recovery_history, chain, seed, workspace,
                                minimum_version=case["minimum"])
                else:
                    pin = handshake.recovery_history(chain, seed, workspace, minimum_version=case["minimum"])
                    self.assertEqual(pin.latest, chain[-1])
        pub = wire.point(keys.recovery_keys(seed)["signing"])
        challenge = bytes.fromhex(vector["challenge_hex"])
        start = vector["issued_at"]
        state = handshake.RecoveryChallenge(workspace, challenge, start)
        state.authenticate(vector["auth"], pub, start + 299)
        rejects = vector["auth_reject"]
        self.reject(rejects["used"], state.authenticate, vector["auth"], pub, start + 299)
        expired = handshake.RecoveryChallenge(workspace, challenge, start)
        self.reject(rejects["expired"], expired.authenticate, vector["auth"], pub, start + 300)
        self.reject(rejects["wrong_challenge"], handshake.verify_recovery_auth, vector["auth"], pub,
                    workspace=workspace, challenge=bytes(32))
        handshake.verify_takeover(vector["takeover"], fixtures["admitted"], set(vector["kept"]),
                                  current_heads=rv["current_heads"])

    def test_growth(self):
        vector, rv = read("growth"), read("roster")
        chain = rv["chain"] | {name: vector[name] for name in ("source", "historical", "added")}
        for name, case in vector["publication"].items():
            with self.subTest(publication=name):
                prev = chain.get(case["previous"])
                candidate, packets = chain[name], case["packets"]
                self.assertEqual(keys.required_packets(prev, candidate), list(map(tuple, case["required"])))
                keys.verify_publication(prev, candidate, packets, current_heads=rv["current_heads"])
                self.reject(vector["reject_duplicate"], keys.verify_publication, prev, candidate,
                            packets + packets[:1], current_heads=rv["current_heads"])
                for packet in packets:
                    if packet["collection"] == vector["reject_missing"]["collection"]:
                        self.reject(vector["reject_missing"]["reason"], keys.verify_publication, prev, candidate,
                                    [other for other in packets if other is not packet],
                                    current_heads=rv["current_heads"])
                        break

        validators = {"roster": roster.validate, "head": records.validate_head,
                      "record": records.validate_record, "keypacket": keys.validate_packet}
        for name, obj in vector["strict"]["objects"].items():
            self.reject(vector["strict"]["reason"], validators[name], obj)

        for name, case in vector["records"].items():
            with self.subTest(record=name):
                key = private(case["private_scalar_hex"])
                if name == "bad-known-field":
                    self.reject(case["result"], records.open_record, case["record"], key)
                else:
                    self.assertEqual(records.open_record(case["record"], key), case["result"])

        pin = roster.RosterPin(rv["genesis_hash"])
        pin.observe(chain["genesis"])
        reader = records.Reader(pin, *records.scope(vector["head"]))
        future = vector["records"]["unknown-collection"]["record"]
        self.assertEqual(reader.page(head=vector["head"], records=[future], drained=True), ("current", None))
        self.assertEqual(len(reader.visible), 1)

    def test_usage(self):
        vector = read("usage")
        registry = json.loads((ROOT / "vectors" / "usage-identity.json").read_text(encoding="utf-8"))
        for identity in vector["identities"]:
            logs = dict.fromkeys(identity["paths"], identity["jsonl"].encode())
            for path, raw in logs.items():
                harness = identity["harness"]
                with self.subTest(harness=harness, path=path):
                    log = json.loads(raw)
                    if harness == "claudeCode":
                        native = {"message_id": log["message"]["id"]}
                        if "requestId" in log:
                            native["request_id"] = log["requestId"]
                    elif harness == "grokBuild":
                        params = log["params"]
                        native = {"event_id": params["_meta"]["eventId"]}
                        model = identity["model_row"]
                        if model in params["update"].get("usage", {}).get("modelUsage", {}):
                            native["model"] = model
                    else:
                        native = dict(log["payload"])
                    self.assertEqual(native, identity["native"])
                    self.assertEqual(usage.usage_id(registry, harness, native | {"path": path}), identity["id"])
        for item in vector["tuples"]:
            with self.subTest(harness=item["harness"]):
                self.assertEqual(usage.usage_id(registry, item["harness"], item["native"]), item["id"])
                self.assertEqual(item["id"] is None, item["harness"] not in registry["active"])
        device = usage.validate_device(vector["device"])
        self.assertEqual(device["at"], vector["device"]["at"])
        for bad in (-1, 1.5, None, 253_402_300_800):
            with self.assertRaises(Exception):
                usage.validate_device(vector["device"] | {"at": bad})
        self.assertNotIn("future_display", device)
        self.assertEqual(device["heads"], vector["device"]["heads"])
        for case in vector["cases"]:
            reports = [vector["reports"][name] for name in case["reports"]]
            kwargs = {"replacements": case.get("replacements"), "include_legacy": case.get("include_legacy", False)}
            for rows in (reports, reports[::-1]):
                with self.subTest(case=case):
                    if "reason" in case:
                        self.reject(case["reason"], usage.count_events, rows, **kwargs)
                    else:
                        actual = usage.count_events(rows, **kwargs)
                        self.assertEqual(sorted(row["device"] for row in actual["events"]), case["winners"])
                        self.assertEqual(len(actual["legacy"]), case.get("legacy_count", 0))
                        if "total_out" in case:
                            self.assertEqual(actual["totals"]["out"], case["total_out"])
                        self.assertEqual(actual["totals"]["in"],
                                         case.get("total_in", 10 * len(case["winners"])))


if __name__ == "__main__":
    unittest.main()
