"""值班台范围判定、传输状态和案件隔离测试。"""

import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path
import sys
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from desk import Desk
from desk_server import create_handler


ROOT = Path(__file__).resolve().parents[1]


def digest_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_scene(root: Path, rows: list[dict], policy: dict | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    # 测试构造时自动补连续 seq，减少样板。
    normalized = []
    for index, row in enumerate(rows, 1):
        row = dict(row)
        row.setdefault("seq", index)
        normalized.append(row)
    (root / "observations.ndjson").write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in normalized) + "\n",
        encoding="utf-8",
    )
    (root / "policy.json").write_text(
        json.dumps(
            policy
            or {
                "sites": {
                    "street": {"capture": True},
                    "breakroom": {"capture": False},
                }
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return root


def independent_segment(seg_id: str, start: int, end: int, byte: int = 1) -> dict:
    data = bytes([byte]) * 8
    return {
        "device": "cam",
        "kind": "segment",
        "boot": 1,
        "file": "V",
        "id": seg_id,
        "from": start,
        "until": end,
        "independent": True,
        "payload_hex": data.hex(),
        "sha256": digest_hex(data),
    }


def permitted_baseline_rows() -> list[dict]:
    seg_a = independent_segment("A", 0, 5, 1)
    seg_b = independent_segment("B", 5, 10, 2)
    return [
        {"device": "cam", "kind": "switch", "boot": 1, "tick": 0, "covered": False},
        {"device": "cam", "kind": "zone", "boot": 1, "tick": 0, "site": "street"},
        {"device": "cam", "kind": "capture", "boot": 1, "file": "V", "from": 0, "until": 10},
        seg_a,
        seg_b,
        {
            "device": "cam",
            "kind": "proof_range",
            "boot": 1,
            "component": ["switch", "zone"],
            "from_tick": 0,
            "until_tick": 10,
        },
    ]


class BaselineSceneTest(unittest.TestCase):
    def setUp(self):
        self.desk = Desk(ROOT, read_journal=False)
        self.report = self.desk.report()
        self.segments = {s["segment"]: s for s in self.report["segments"]}

    def test_current_scene_physical_and_integrity(self):
        self.assertEqual([], self.report["issues"])
        self.assertEqual("verified", self.segments["X-a"]["integrity"])
        self.assertEqual("verified", self.segments["X-b"]["integrity"])
        self.assertEqual("verified", self.segments["X-c"]["integrity"])
        self.assertEqual("permitted", self.segments["X-a"]["physical"])
        self.assertEqual("blocked", self.segments["X-b"]["physical"])
        self.assertEqual("permitted", self.segments["X-c"]["physical"])
        self.assertTrue(self.segments["X-a"]["deliverable_unit"])
        self.assertFalse(self.segments["X-b"]["deliverable_unit"])
        self.assertTrue(self.segments["X-c"]["deliverable_unit"])

    def test_r2_only_gets_xa_and_r1_transfer_states_are_separate(self):
        r2 = self.desk.plan_request("R-2")
        self.assertEqual("target", r2["target"])
        self.assertEqual(["X-a"], r2["deliver_now"])
        by_segment = {d["segment"]: d for d in r2["segments"]}
        self.assertTrue(by_segment["X-a"]["eligible_for_new_delivery"])
        self.assertFalse(by_segment["X-b"]["eligible_for_new_delivery"])
        self.assertIn("physical_blocked", by_segment["X-b"]["reasons"])

        r1 = self.desk.case_report("R-1")
        handovers = {h["send"]: h for h in r1["handovers"]}
        self.assertEqual("taken", handovers["e1"]["state"])
        self.assertEqual("completed_authorized_pickup", handovers["e1"]["disposition"])
        self.assertEqual("taken", handovers["e2"]["state"])
        self.assertFalse(handovers["e2"]["recoverable"])
        self.assertTrue(handovers["e2"]["revoked_after_send_before_taken"])

        xc = next(d for p in r1["plans"] for d in p["segments"] if d["segment"] == "X-c")
        self.assertEqual("taken", xc["state"])
        self.assertIn("not_currently_authorized_for_case_scope", xc["reasons"])

    def test_case_isolation_in_fixture(self):
        # R-1 撤回 40..70 不缩小 R-2 的 0..25；R-1 已领取 X-a 也不把 R-2 的同一片标记为已交。
        r2 = self.desk.plan_request("R-2")
        xa = next(d for d in r2["segments"] if d["segment"] == "X-a")
        self.assertEqual("not_started", xa["state"])
        self.assertTrue(xa["eligible_for_new_delivery"])


class SyntheticEvidenceTest(unittest.TestCase):
    def test_half_proof_range_is_explicit_unknown_and_not_concatenated(self):
        rows = [
            {"kind": "switch", "boot": 1, "tick": 0, "covered": False},
            {"kind": "zone", "boot": 1, "tick": 0, "site": "street"},
            independent_segment("A", 0, 10),
            {"kind": "proof_range", "boot": 1, "component": ["switch", "zone"], "from_tick": 0, "until_tick": 5},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            report = desk.segment_reports()[0]
            self.assertEqual("unknown", report["physical"])
            self.assertFalse(report["deliverable_unit"])
            self.assertEqual([0.0, 5.0], report["physical_intervals"][0]["range"])
            self.assertEqual("permitted", report["physical_intervals"][0]["status"])
            self.assertEqual([5.0, 10.0], report["physical_intervals"][1]["range"])
            self.assertEqual("unknown", report["physical_intervals"][1]["status"])

    def test_boundary_selects_only_independent_permitted_chunk(self):
        rows = permitted_baseline_rows()
        rows.insert(
            5,
            {
                "kind": "segment",
                "boot": 1,
                "file": "V",
                "id": "CROSS",
                "from": 0,
                "until": 10,
                "independent": True,
                "payload_hex": "aabb",
                "sha256": digest_hex(bytes.fromhex("aabb")),
            },
        )
        rows.extend(
            [
                {"kind": "switch", "boot": 1, "tick": 5, "covered": True},
                {"kind": "zone", "boot": 1, "tick": 5, "site": "breakroom"},
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            reports = {r["segment"]: r for r in desk.segment_reports()}
            self.assertEqual("permitted", reports["A"]["physical"])
            self.assertEqual("blocked", reports["B"]["physical"])
            self.assertEqual("mixed", reports["CROSS"]["physical"])
            self.assertTrue(reports["A"]["deliverable_unit"])
            self.assertFalse(reports["CROSS"]["deliverable_unit"])

    def test_proven_hard_switch_block_still_flags_missing_zone_proof(self):
        rows = [
            {"kind": "switch", "boot": 1, "tick": 0, "covered": True},
            {"kind": "zone", "boot": 1, "tick": 0, "site": "street"},
            independent_segment("A", 0, 5),
            {"kind": "proof_range", "boot": 1, "component": ["switch"], "from_tick": 0, "until_tick": 5},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            report = desk.segment_reports()[0]
            self.assertEqual("unknown", report["physical"])
            self.assertFalse(report["deliverable_unit"])
            interval = report["physical_intervals"][0]
            self.assertIn("zone_proof_gap", interval["reasons"])
            self.assertTrue(interval["certain_denial"])

    def test_recipient_mismatch_is_denied(self):
        rows = permitted_baseline_rows()
        rows.extend(
            [
                {"kind": "allow", "case": "C", "file": "V", "target": "allowed", "from": 0, "until": 5, "at": 1},
                {"kind": "request", "case": "C", "file": "V", "from": 0, "until": 5, "target": "other", "at": 2},
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            plan = desk.plan_request("C")
            self.assertEqual([], plan["deliver_now"])
            self.assertFalse(plan["segments"][0]["target_ok"])
            self.assertTrue(any("recipient_mismatch" in reason for reason in plan["segments"][0]["reasons"]))

    def test_bad_digest_blocks_delivery_even_if_authorization_exists(self):
        seg = independent_segment("BAD", 0, 5)
        seg["sha256"] = "0" * 64
        rows = [
            {"kind": "switch", "boot": 1, "tick": 0, "covered": False},
            {"kind": "zone", "boot": 1, "tick": 0, "site": "street"},
            seg,
            {"kind": "proof_range", "boot": 1, "component": ["switch", "zone"], "from_tick": 0, "until_tick": 5},
            {"kind": "allow", "case": "C", "file": "V", "target": "r", "from": 0, "until": 5, "at": 1},
            {"kind": "request", "case": "C", "file": "V", "from": 0, "until": 5, "target": "r", "at": 2},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            plan = desk.plan_request("C")
            self.assertEqual([], plan["deliver_now"])
            self.assertIn("integrity_failed", plan["segments"][0]["reasons"])


class TransferLifecycleTest(unittest.TestCase):
    def _desk_with_allowed_request(self, tmp: str) -> Desk:
        rows = permitted_baseline_rows()
        rows.extend(
            [
                {"kind": "allow", "case": "C", "file": "V", "target": "r", "from": 0, "until": 5, "at": 1},
                {"kind": "request", "case": "C", "file": "V", "from": 0, "until": 5, "target": "r", "at": 2},
            ]
        )
        return Desk(write_scene(Path(tmp), rows))

    def test_not_started_sent_revoked_and_taken_are_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            desk = self._desk_with_allowed_request(tmp)
            plan = desk.plan_request("C")
            self.assertEqual(["A"], plan["deliver_now"])

            desk.mark_sent("C", "s1", "A", 0, 5, at=10)
            plan = desk.plan_request("C")
            decision = plan["segments"][0]
            self.assertEqual("sent_unconfirmed", decision["state"])
            self.assertFalse(decision["eligible_for_new_delivery"])

            desk.revoke("C", "V", 0, 5, at=11)
            handover = desk.handovers("C")[0]
            self.assertEqual("sent_unconfirmed", handover["state"])
            self.assertEqual("sent_unconfirmed__authorization_ended", handover["disposition"])
            self.assertIn("withhold_confirmation", handover["remaining_control"])

            desk.mark_taken("C", "s1", "A", 0, 5, at=12)
            handover = desk.handovers("C")[0]
            self.assertEqual("taken", handover["state"])
            self.assertFalse(handover["recoverable"])
            self.assertFalse(handover["taken_events"][0]["authorized_at_time"])
            self.assertTrue(handover["sent_events"][0]["authorized_at_time"])

    def test_one_case_revocation_does_not_change_another_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = permitted_baseline_rows()
            rows.extend(
                [
                    {"kind": "allow", "case": "C1", "file": "V", "target": "r1", "from": 0, "until": 5, "at": 1},
                    {"kind": "allow", "case": "C2", "file": "V", "target": "r2", "from": 0, "until": 5, "at": 1},
                    {"kind": "request", "case": "C1", "file": "V", "from": 0, "until": 5, "at": 2},
                    {"kind": "request", "case": "C2", "file": "V", "from": 0, "until": 5, "at": 2},
                ]
            )
            desk = Desk(write_scene(root, rows))
            desk.mark_sent("C1", "s1", "A", 0, 5, at=10)
            desk.revoke("C1", "V", 0, 5, at=11)

            c1 = desk.plan_request("C1")
            c2 = desk.plan_request("C2")
            self.assertEqual([], c1["deliver_now"])
            self.assertEqual(["A"], c2["deliver_now"])
            self.assertEqual("r2", c2["target"])
            self.assertEqual("not_started", c2["segments"][0]["state"])

    def test_new_request_persists_to_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            desk = Desk(write_scene(root, permitted_baseline_rows()))
            desk.allow("N", "V", 0, 5, target="r", at=1)
            desk.create_request("N", "V", 0, 5, target="r", at=2)
            reloaded = Desk(root)
            plan = reloaded.plan_request("N")
            self.assertEqual(["A"], plan["deliver_now"])
            self.assertTrue((root / "desk-journal.ndjson").exists())

    def test_stage_writes_only_independent_bytes_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            desk = Desk(write_scene(root, permitted_baseline_rows()))
            desk.allow("C", "V", 0, 5, target="r", at=1)
            desk.create_request("C", "V", 0, 5, target="r", at=2)
            out = root / "out"
            manifest = desk.stage_plan(desk.plan_request("C"), out)
            staged_file = out / "A.bin"
            self.assertTrue(staged_file.exists())
            self.assertEqual(digest_hex(staged_file.read_bytes()), manifest["staged"][0]["sha256"])
            self.assertFalse(manifest["concatenated"])
            self.assertFalse((out / "r" / "B.bin").exists())


class HttpApiTest(unittest.TestCase):
    def test_health_and_report_route(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(Desk(ROOT, read_journal=False)))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{server.server_address[1]}/health", timeout=4) as response:
                self.assertEqual(200, response.status)
                self.assertEqual({"ok": True}, json.load(response))
            url = f"http://127.0.0.1:{server.server_address[1]}/api/plan?request=R-2"
            with urlopen(url, timeout=4) as response:
                body = json.load(response)
                self.assertEqual(["X-a"], body["deliver_now"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


class ReviewRegressionTest(unittest.TestCase):
    def test_wildcard_requires_concrete_recipient(self):
        rows = permitted_baseline_rows() + [
            {"kind": "allow", "case": "W", "file": "V", "target": "*", "from": 0, "until": 5, "at": 1},
            {"kind": "request", "case": "W", "file": "V", "from": 0, "until": 5, "at": 2},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            self.assertEqual([], desk.plan_request("W")["deliver_now"])
            desk.create_request("W2", "V", 0, 5, target="zoe", at=3)
            desk.allow("W2", "V", 0, 5, target="*", at=2)
            self.assertEqual(["A"], desk.plan_request("W2")["deliver_now"])

    def test_targets_are_scoped_per_interval(self):
        rows = permitted_baseline_rows() + [
            {"kind": "allow", "case": "T", "file": "V", "target": "alice", "from": 0, "until": 5, "at": 1},
            {"kind": "allow", "case": "T", "file": "V", "target": "bob", "from": 5, "until": 10, "at": 2},
            {"kind": "request", "id": "TA", "case": "T", "file": "V", "from": 0, "until": 5, "target": "alice", "at": 3},
            {"kind": "request", "id": "TB", "case": "T", "file": "V", "from": 5, "until": 10, "target": "bob", "at": 4},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            self.assertEqual(["A"], desk.plan_request("TA")["deliver_now"])
            self.assertEqual(["B"], desk.plan_request("TB")["deliver_now"])

    def test_rangeless_transfer_blocks_duplicate_delivery(self):
        rows = permitted_baseline_rows() + [
            {"kind": "allow", "case": "R", "file": "V", "target": "r", "from": 0, "until": 5, "at": 1},
            {"kind": "request", "case": "R", "file": "V", "from": 0, "until": 5, "at": 2},
            {"kind": "part_sent", "case": "R", "send": "s", "chunk": "A", "at": 3},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            desk = Desk(write_scene(Path(tmp), rows))
            decision = desk.plan_request("R")["segments"][0]
            self.assertEqual("transfer_record_unresolved", decision["state"])
            self.assertFalse(decision["eligible_for_new_delivery"])

    def test_invalid_interval_is_reported_not_fatal(self):
        bad = independent_segment("BAD", 0, 5)
        bad["from"], bad["until"] = 5, 2
        report = Desk(events=[bad]).report()
        self.assertTrue(any(i["code"] == "invalid_interval" for i in report["issues"]))
        self.assertEqual("unknown", report["segments"][0]["physical"])

    def test_unsafe_segment_id_cannot_become_deliverable(self):
        seg = independent_segment("../escape", 0, 5)
        rows = [
            {"kind": "switch", "boot": 1, "tick": 0, "covered": False},
            {"kind": "zone", "boot": 1, "tick": 0, "site": "street"},
            seg,
            {"kind": "proof_range", "boot": 1, "component": ["switch", "zone"], "from_tick": 0, "until_tick": 5},
            {"kind": "allow", "case": "P", "file": "V", "target": "r", "from": 0, "until": 5, "at": 1},
            {"kind": "request", "case": "P", "file": "V", "from": 0, "until": 5, "target": "r", "at": 2},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            desk = Desk(write_scene(root, rows))
            plan = desk.plan_request("P")
            self.assertEqual([], plan["deliver_now"])
            desk.stage_plan(plan, root / "out")
            self.assertFalse((root / "escape.bin").exists())


if __name__ == "__main__":
    unittest.main()
