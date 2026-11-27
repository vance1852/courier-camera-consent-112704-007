"""值班台：把设备观测、独立片段证据、案件授权和领取状态合并判定。

只使用 Python 标准库。核心入口是 :class:`Desk`；命令行用法见 README。
所有区间均为左闭右开，帧坐标使用对应 ``boot`` 内的 tick。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent

# 机器可读状态码。CLI 文本报告另外提供中文说明。
PERMITTED = "permitted"
BLOCKED = "blocked"
UNKNOWN = "unknown"
MIXED = "mixed"

VERIFIED = "verified"
INTEGRITY_FAILED = "integrity_failed"
MISSING_DIGEST = "missing_digest"

NOT_STARTED = "not_started"
SENT_UNCONFIRMED = "sent_unconfirmed"
PARTIALLY_SENT = "partially_sent_unconfirmed"
TAKEN = "taken"
PARTIALLY_TAKEN = "partially_taken"

DELIVER = "deliver_independent_segment"
HOLD_LOCAL = "retain_local_only"
DENY = "deny"

_NEG_INF = -(10**18)
_POS_INF = 10**18


class DeskError(ValueError):
    """输入资料或命令无效。"""


# ---------------------------------------------------------------------------
# 区间工具：全部按左闭右开处理
# ---------------------------------------------------------------------------


def clip_interval(interval: Iterable[float], cut: Iterable[float]) -> tuple[float, float] | None:
    a0, a1 = interval
    b0, b1 = cut
    lo, hi = max(a0, b0), min(a1, b1)
    return (lo, hi) if lo < hi else None


def intervals_overlap(a: Iterable[float], b: Iterable[float]) -> bool:
    return clip_interval(a, b) is not None


def interval_contains(outer: Iterable[float], inner: Iterable[float]) -> bool:
    o0, o1 = outer
    i0, i1 = inner
    return o0 <= i0 and i1 <= o1 and i0 < i1


def merge_intervals(intervals: Iterable[Iterable[float]]) -> list[tuple[float, float]]:
    ordered = sorted((float(a), float(b)) for a, b in intervals if a < b)
    merged: list[list[float]] = []
    for a, b in ordered:
        if not merged or a > merged[-1][1]:
            merged.append([a, b])
        elif b > merged[-1][1]:
            merged[-1][1] = b
    return [(a, b) for a, b in merged]


def subtract_intervals(
    intervals: Iterable[Iterable[float]], cuts: Iterable[Iterable[float]]
) -> list[tuple[float, float]]:
    result = merge_intervals(intervals)
    for c0, c1 in cuts:
        next_result: list[tuple[float, float]] = []
        for a, b in result:
            if c1 <= a or c0 >= b:
                next_result.append((a, b))
                continue
            if c0 > a:
                next_result.append((a, min(b, c0)))
            if c1 < b:
                next_result.append((max(a, c1), b))
        result = merge_intervals(next_result)
    return result


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def event_kind(event: dict[str, Any]) -> str:
    return str(event.get("kind") or event.get("type") or "")


def event_range(event: dict[str, Any], prefix: str = "", *, strict: bool = False) -> tuple[float, float] | None:
    """返回左闭右开区间。

    对观测资料默认宽容：一条坏区间不应让整个值班报告不可用；需要在校验或
    命令输入处显式 ``strict=True`` 才抛出 :class:`DeskError`。
    """
    try:
        if prefix + "from" in event and prefix + "until" in event:
            a, b = float(event[prefix + "from"]), float(event[prefix + "until"])
        elif "from_tick" in event and "until_tick" in event:
            a, b = float(event["from_tick"]), float(event["until_tick"])
        else:
            value = event.get("range")
            if isinstance(value, (list, tuple)) and len(value) == 2:
                a, b = float(value[0]), float(value[1])
            else:
                return None
    except (TypeError, ValueError) as exc:
        if strict:
            raise DeskError("区间端点必须是数字") from exc
        return None
    if a >= b:
        if strict:
            raise DeskError(f"区间必须左闭右开且 from<until: {a}..{b}")
        return None
    return a, b


def interval_error(event: dict[str, Any]) -> str | None:
    """识别“字段存在但区间无效”，区别于没有区间字段。"""
    has_range = any(k in event for k in ("from", "from_tick", "range")) and any(
        k in event for k in ("until", "until_tick", "range")
    )
    if not has_range:
        return None
    if event_range(event, strict=False) is None:
        return "invalid_interval"
    return None


def is_safe_segment_id(segment_id: Any) -> bool:
    text = str(segment_id or "")
    if not text or text in {".", ".."} or "\x00" in text:
        return False
    if "/" in text or "\\" in text or Path(text).is_absolute():
        return False
    return Path(text).name == text and Path(f"{text}.bin").name == f"{text}.bin"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_default(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, tuple):
        return list(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def dumps(data: Any, *, pretty: bool = True) -> str:
    if pretty:
        return json.dumps(data, ensure_ascii=False, indent=2, default=_json_default)
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=_json_default)


# ---------------------------------------------------------------------------
# 值班台核心
# ---------------------------------------------------------------------------


class Desk:
    """合并原始观测、本地 journal、policy 与 chunks 的只读判定/命令入口。"""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        events: list[dict[str, Any]] | None = None,
        observations: list[dict[str, Any]] | None = None,
        rows: list[dict[str, Any]] | None = None,
        policy: dict[str, Any] | None = None,
        devices: dict[str, Any] | None = None,
        chunks_dir: str | Path | None = None,
        journal_file: str | Path | None = None,
        read_journal: bool = True,
        default_target: str | None = None,
    ) -> None:
        root_explicit = root is not None
        self.root = Path(root).resolve() if root_explicit else ROOT
        provided = events if events is not None else observations if observations is not None else rows
        self._provided_events = [dict(e) for e in provided] if provided is not None else None
        self._policy = policy
        self._devices = devices
        if chunks_dir is not None:
            self.chunks_dir: Path | None = Path(chunks_dir)
        elif root_explicit or self._provided_events is None:
            self.chunks_dir = self.root / "chunks"
        else:
            # 纯内存构造不应意外读到真实仓库中的同名 chunk。
            self.chunks_dir = None
        if journal_file is not None:
            self.journal_path: Path | None = Path(journal_file)
        elif root_explicit or self._provided_events is None:
            self.journal_path = self.root / "desk-journal.ndjson"
        else:
            # 纯内存场景默认不写仓库；显式 create_* 仍会保存在当前对象中。
            self.journal_path = None
        self.read_journal = read_journal
        self.default_target = default_target
        self._journal: list[dict[str, Any]] | None = None

    # ----- 资料读取 -----

    @classmethod
    def from_scene(cls, path: str | Path, **kwargs: Any) -> "Desk":
        """从另一个同格式场景目录构造；``path`` 为目录。"""
        return cls(path, **kwargs)

    @classmethod
    def load(cls, root: str | Path | None = None, **kwargs: Any) -> "Desk":
        return cls(root, **kwargs)

    def _read_json(self, name: str) -> dict[str, Any]:
        path = self.root / name
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    @property
    def policy(self) -> dict[str, Any]:
        if self._policy is None:
            self._policy = self._read_json("policy.json")
        return self._policy

    @property
    def devices(self) -> dict[str, Any]:
        if self._devices is None:
            self._devices = self._read_json("devices.json")
        return self._devices

    def source_events(self) -> list[dict[str, Any]]:
        if self._provided_events is not None:
            return self._provided_events
        path = self.root / "observations.ndjson"
        if not path.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise DeskError(f"{path}:{line_no} 不是有效 JSON") from exc
            rows.append(row)
        seqs = [r.get("seq") for r in rows]
        if seqs != list(range(1, len(rows) + 1)):
            raise DeskError("观测 seq 必须从 1 连续递增")
        return rows

    def journal_entries(self) -> list[dict[str, Any]]:
        if self._journal is not None:
            return self._journal
        entries: list[dict[str, Any]] = []
        if self.journal_path is not None and self.read_journal and self.journal_path.exists():
            for line_no, line in enumerate(self.journal_path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise DeskError(f"{self.journal_path}:{line_no} 不是有效 JSON") from exc
                entry.setdefault("jid", f"J{line_no}")
                entry["_origin"] = "journal"
                entries.append(entry)
        self._journal = entries
        return entries

    def reload(self) -> "Desk":
        self._journal = None
        return self

    @property
    def events(self) -> list[dict[str, Any]]:
        rows = []
        for row in self.source_events():
            item = dict(row)
            item.setdefault("_origin", "observation")
            rows.append(item)
        rows.extend(dict(e) for e in self.journal_entries())
        return rows

    def events_of_kind(self, *kinds: str) -> list[dict[str, Any]]:
        wanted = set(kinds)
        return [e for e in self.events if event_kind(e) in wanted]

    # ----- 基础校验 -----

    def issues(self) -> list[dict[str, Any]]:
        issues: list[dict[str, Any]] = []
        rows = self.source_events()
        by_seq = {r.get("seq"): r for r in rows}
        devices = self.devices
        for row in rows:
            seq = row.get("seq")
            if devices and row.get("device") not in devices:
                issues.append({"level": "error", "seq": seq, "code": "unknown_device"})
            for ref in row.get("refs", []) or []:
                if not isinstance(ref, int) or not 0 < ref < (seq if isinstance(seq, int) else 10**18):
                    issues.append({"level": "error", "seq": seq, "code": "invalid_ref", "ref": ref})
                elif ref not in by_seq:
                    issues.append({"level": "error", "seq": seq, "code": "missing_ref", "ref": ref})
            range_error = interval_error(row)
            if range_error:
                issues.append({"level": "error", "seq": seq, "code": range_error})
            for time_key in ("at", "effective_at", "time"):
                if time_key in row and row[time_key] is not None:
                    try:
                        float(row[time_key])
                    except (TypeError, ValueError):
                        issues.append({"level": "error", "seq": seq, "code": "invalid_time", "field": time_key})
        for seg in self.segment_events():
            verification = self.verify_segment(seg)
            if verification["integrity"] != VERIFIED:
                issues.append(
                    {
                        "level": "error",
                        "seq": seg.get("seq"),
                        "segment": seg.get("id"),
                        "code": verification["integrity"],
                    }
                )
        return issues

    # ----- 片段和摘要 -----

    def capture_events(self, file: str | None = None) -> list[dict[str, Any]]:
        rows = self.events_of_kind("capture")
        if file is not None:
            rows = [e for e in rows if e.get("file") == file]
        return rows

    def segment_events(self, file: str | None = None) -> list[dict[str, Any]]:
        rows = self.events_of_kind("segment")
        if file is not None:
            rows = [e for e in rows if e.get("file") == file]
        return sorted(rows, key=lambda e: (str(e.get("file")), (event_range(e) or (0.0, 0.0))[0]))

    def files(self) -> list[str]:
        values = {str(e.get("file")) for e in self.events_of_kind("segment", "capture") if e.get("file")}
        return sorted(values)

    def segment_bytes(self, segment: dict[str, Any]) -> bytes | None:
        """只在摘要和可用字节源一致时返回字节。"""
        result = self.verify_segment(segment)
        if result["integrity"] != VERIFIED:
            return None
        if result.get("payload", {}).get("status") == VERIFIED and segment.get("payload_hex"):
            return bytes.fromhex(str(segment["payload_hex"]))
        if self.chunks_dir is None:
            return None
        path = self.chunks_dir / f"{segment.get('id')}.bin"
        if path.exists() and result.get("chunk_file", {}).get("status") == VERIFIED:
            return path.read_bytes()
        return None

    def verify_segment(self, segment: dict[str, Any]) -> dict[str, Any]:
        seg_id = str(segment.get("id") or segment.get("chunk") or "")
        expected = str(segment.get("sha256") or "").strip().lower()
        safe_id = is_safe_segment_id(seg_id)
        result: dict[str, Any] = {
            "id": seg_id,
            "safe_id": safe_id,
            "sha256_expected": expected or None,
            "payload": {"status": "absent"},
            "chunk_file": {
                "status": "absent" if safe_id else "unsafe_id",
                "path": (
                    str(self.chunks_dir / f"{seg_id}.bin")
                    if safe_id and self.chunks_dir is not None
                    else None
                ),
            },
            "integrity": MISSING_DIGEST if not expected else INTEGRITY_FAILED,
        }

        payload_data: bytes | None = None
        if segment.get("payload_hex") is not None:
            try:
                payload_data = bytes.fromhex(str(segment["payload_hex"]))
                actual = sha256_bytes(payload_data)
                result["payload"] = {
                    "status": VERIFIED if expected and actual == expected else INTEGRITY_FAILED,
                    "sha256": actual,
                    "bytes": len(payload_data),
                }
            except ValueError:
                result["payload"] = {"status": INTEGRITY_FAILED, "error": "payload_hex 不是合法十六进制"}

        if safe_id and self.chunks_dir is not None:
            chunk_path = self.chunks_dir / f"{seg_id}.bin"
            result["chunk_file"]["path"] = str(chunk_path)
        else:
            chunk_path = None
        if not safe_id:
            result["integrity"] = "unsafe_segment_id"
        elif chunk_path is not None and chunk_path.exists() and chunk_path.is_file():
            try:
                file_data = chunk_path.read_bytes()
                actual_file_hash = sha256_bytes(file_data)
                result["chunk_file"] = {
                    "status": VERIFIED if expected and actual_file_hash == expected else INTEGRITY_FAILED,
                    "sha256": actual_file_hash,
                    "bytes": len(file_data),
                    "path": str(chunk_path),
                }
            except OSError as exc:
                result["chunk_file"] = {"status": INTEGRITY_FAILED, "error": str(exc), "path": str(chunk_path)}

        statuses = [result["payload"]["status"], result["chunk_file"]["status"]]
        has_failure = INTEGRITY_FAILED in statuses
        has_verified_source = VERIFIED in statuses
        if not safe_id:
            result["integrity"] = "unsafe_segment_id"
        elif not expected:
            result["integrity"] = MISSING_DIGEST
        elif has_failure:
            # 任一字节/证据源与公开摘要冲突，都不能假装可交付。
            result["integrity"] = INTEGRITY_FAILED
        elif has_verified_source:
            result["integrity"] = VERIFIED
        else:
            result["integrity"] = INTEGRITY_FAILED
        result["independent"] = bool(segment.get("independent", False))
        return result

    # ----- 物理遮挡/场所时间线 -----

    def _proof_ranges(self, boot: Any) -> list[dict[str, Any]]:
        proofs = []
        for event in self.events_of_kind("proof_range"):
            if event.get("boot") != boot:
                continue
            rng = event_range(event)
            if rng is None:
                continue
            components = set(as_list(event.get("component", event.get("components"))))
            proofs.append({"range": rng, "components": components, "event": event})
        return proofs

    def _component_proof_refs(
        self, proofs: list[dict[str, Any]], component: str, a: float, b: float
    ) -> list[Any]:
        refs = []
        for proof in proofs:
            if component not in proof["components"]:
                continue
            p0, p1 = proof["range"]
            if p0 <= a and b <= p1:
                ev = proof["event"]
                refs.append(ev.get("seq", ev.get("jid")))
        return refs

    @staticmethod
    def _latest_state(events: list[dict[str, Any]], tick: float) -> tuple[dict[str, Any] | None, bool]:
        eligible = [e for e in events if float(e["tick"]) <= tick]
        if not eligible:
            return None, False
        latest_tick = max(float(e["tick"]) for e in eligible)
        latest = [e for e in eligible if float(e["tick"]) == latest_tick]
        if len(latest) > 1:
            values = {
                json.dumps({k: v for k, v in e.items() if k in ("covered", "site", "arrived", "at")}, sort_keys=True)
                for e in latest
            }
            # 同 tick 同值重复宣告不算冲突。
            if len({str(e.get("covered", e.get("site"))) for e in latest}) > 1:
                return latest[-1], True
        return latest[-1], False

    def physical_intervals(self, segment: dict[str, Any]) -> list[dict[str, Any]]:
        boot = segment.get("boot")
        seg_range = event_range(segment)
        if seg_range is None:
            return [
                {
                    "range": None,
                    "status": UNKNOWN,
                    "reasons": ["segment_missing_range"],
                    "proof_refs": [],
                }
            ]
        lo, hi = seg_range
        switches = [e for e in self.events_of_kind("switch") if e.get("boot") == boot and "tick" in e]
        zones = [e for e in self.events_of_kind("zone") if e.get("boot") == boot and "tick" in e]
        proofs = self._proof_ranges(boot)

        bounds = {lo, hi}
        for event in switches + zones:
            tick = float(event["tick"])
            if lo < tick < hi:
                bounds.add(tick)
        for proof in proofs:
            p0, p1 = proof["range"]
            if lo < p0 < hi:
                bounds.add(p0)
            if lo < p1 < hi:
                bounds.add(p1)
        ordered = sorted(bounds)

        sites = self.policy.get("sites", {}) if isinstance(self.policy, dict) else {}
        slices: list[dict[str, Any]] = []
        for a, b in zip(ordered, ordered[1:]):
            reasons: list[str] = []
            status = PERMITTED
            definitive_block = False

            switch_proofs = self._component_proof_refs(proofs, "switch", a, b)
            zone_proofs = self._component_proof_refs(proofs, "zone", a, b)
            if not switch_proofs:
                status = UNKNOWN
                reasons.append("switch_proof_gap")
            if not zone_proofs:
                status = UNKNOWN
                reasons.append("zone_proof_gap")

            switch_event, switch_conflict = self._latest_state(switches, a)
            covered = None
            if switch_conflict:
                status = UNKNOWN
                reasons.append("conflicting_switch_state")
            elif switch_event is None:
                status = UNKNOWN
                reasons.append("missing_switch_state")
            else:
                covered = bool(switch_event.get("covered"))
                if covered:
                    reasons.append("hard_switch_covered")
                    if switch_proofs and not switch_conflict:
                        definitive_block = True

            zone_event, zone_conflict = self._latest_state(zones, a)
            site_name = None
            site_policy: dict[str, Any] | None = None
            if zone_conflict:
                status = UNKNOWN
                reasons.append("conflicting_zone_state")
            elif zone_event is None:
                status = UNKNOWN
                reasons.append("missing_zone_state")
            else:
                site_name = zone_event.get("site")
                site_policy = sites.get(str(site_name)) if isinstance(sites, dict) else None
                if site_policy is None:
                    status = UNKNOWN
                    reasons.append("unknown_site_policy")
                elif not site_policy.get("capture", False):
                    reasons.append(f"site_{site_name}_capture_disallowed")
                    if zone_proofs and not zone_conflict:
                        definitive_block = True

            if definitive_block and status != UNKNOWN:
                status = BLOCKED
            # 若任一必需证明/状态不确定，则保留 unknown；definitive_block
            # 只作为“同时已有确定禁止理由”的附加信息，不把缺口从汇总中藏掉。

            slices.append(
                {
                    "range": [a, b],
                    "status": status,
                    "certain_denial": definitive_block,
                    "boot": boot,
                    "switch": {
                        "covered": covered,
                        "conflict": switch_conflict,
                        "event": (switch_event or {}).get("seq", (switch_event or {}).get("jid")),
                        "proof": switch_proofs,
                    },
                    "zone": {
                        "site": site_name,
                        "capture_policy": None if site_policy is None else bool(site_policy.get("capture", False)),
                        "conflict": zone_conflict,
                        "event": (zone_event or {}).get("seq", (zone_event or {}).get("jid")),
                        "proof": zone_proofs,
                    },
                    "reasons": reasons,
                }
            )
        return slices

    @staticmethod
    def _overall_physical(slices: list[dict[str, Any]]) -> str:
        statuses = {s["status"] for s in slices}
        if statuses == {PERMITTED}:
            return PERMITTED
        if statuses == {BLOCKED}:
            return BLOCKED
        if UNKNOWN in statuses:
            return UNKNOWN
        return MIXED

    def evidence_for_segment(self, segment: dict[str, Any]) -> list[dict[str, Any]]:
        seg_id = segment.get("id") or segment.get("chunk")
        boot = segment.get("boot")
        rng = event_range(segment)
        evidence: list[dict[str, Any]] = []
        for event in self.events:
            kind = event_kind(event)
            include = False
            if event is segment or event.get("id") == seg_id and kind == "segment":
                include = True
            elif kind == "capture" and event.get("file") == segment.get("file"):
                include = True
            elif kind in ("switch", "zone", "proof_range") and event.get("boot") == boot:
                event_tick = event.get("tick")
                event_rng = event_range(event)
                if rng and event_tick is not None and rng[0] <= float(event_tick) < rng[1]:
                    include = True
                elif rng and event_rng and intervals_overlap(rng, event_rng):
                    include = True
            elif kind in ("allow", "revoke", "request", "claim_request", "retain", "retention", "hold", "legal_hold"):
                event_rng = event_range(event)
                if event.get("file") == segment.get("file") and (
                    event_rng is None or rng is None or intervals_overlap(rng, event_rng)
                ):
                    include = True
            elif kind in ("part_sent", "taken"):
                if event.get("chunk") == seg_id or event.get("segment") == seg_id:
                    include = True
            if include:
                evidence.append(
                    {
                        "seq": event.get("seq"),
                        "jid": event.get("jid"),
                        "origin": event.get("_origin", "observation"),
                        "kind": kind,
                        "device": event.get("device"),
                        "at": event.get("at"),
                        "tick": event.get("tick"),
                        "range": list(event_rng) if (event_rng := event_range(event)) else None,
                        "summary": self._evidence_summary(event),
                    }
                )
        return evidence

    @staticmethod
    def _evidence_summary(event: dict[str, Any]) -> str:
        kind = event_kind(event)
        if kind == "switch":
            return f"tick {event.get('tick')} 遮挡={'是' if event.get('covered') else '否'}"
        if kind == "zone":
            return f"tick {event.get('tick')} 场所={event.get('site')}"
        if kind == "proof_range":
            comps = ",".join(as_list(event.get("component", event.get("components"))))
            return f"连续证明 {comps} [{event.get('from_tick')},{event.get('until_tick')})"
        if kind == "segment":
            return f"独立片段 {event.get('id')} [{event.get('from')},{event.get('until')})"
        if kind in ("allow", "revoke", "request", "part_sent", "taken", "retain", "retention", "hold"):
            return f"{kind} {event.get('case', '')} {event.get('chunk', event.get('id', ''))}"
        return kind

    def segment_report(self, segment: dict[str, Any], *, case: str | None = None) -> dict[str, Any]:
        verification = self.verify_segment(segment)
        slices = self.physical_intervals(segment)
        physical = self._overall_physical(slices)
        evidence = self.evidence_for_segment(segment)
        report = {
            "segment": segment.get("id"),
            "file": segment.get("file"),
            "boot": segment.get("boot"),
            "range": list(event_range(segment) or []),
            "evidence_refs": [e.get("seq") if e.get("seq") is not None else e.get("jid") for e in evidence],
            "independent": bool(segment.get("independent", False)),
            "sha256": verification["sha256_expected"],
            "integrity": verification["integrity"],
            "integrity_detail": verification,
            "physical": physical,
            "physical_intervals": slices,
            "evidence": evidence,
            "local_only": physical in (BLOCKED,),
            "permission_unproven": physical == UNKNOWN,
            "independently_deliverable": (
                verification["integrity"] == VERIFIED
                and bool(segment.get("independent", False))
                and physical == PERMITTED
            ),
            "deliverable_unit": (
                verification["integrity"] == VERIFIED
                and bool(segment.get("independent", False))
                and physical == PERMITTED
            ),
        }
        if case:
            report["case_decision"] = self.segment_case_decision(case, segment)
        return report

    def segment_reports(self, file: str | None = None, *, case: str | None = None) -> list[dict[str, Any]]:
        wanted_files = [file] if file else self.files()
        reports = []
        for wanted in wanted_files:
            for segment in self.segment_events(wanted):
                reports.append(self.segment_report(segment, case=case))
        return reports

    # ----- 时间与授权 -----

    @staticmethod
    def event_time(event: dict[str, Any]) -> float:
        for key in ("at", "effective_at", "time"):
            if key in event and event[key] is not None:
                try:
                    return float(event[key])
                except (TypeError, ValueError):
                    # 坏时间已进入 issues；排序时退回到 seq，避免整个报告崩溃。
                    break
        if isinstance(event.get("seq"), (int, float)) and not isinstance(event.get("seq"), bool):
            return float(event["seq"])
        return 0.0

    def _case_scope_events(self, case: str, file: str | None = None, kinds: tuple[str, ...] | None = None):
        events = []
        for index, event in enumerate(self.events):
            if event.get("case") != case:
                continue
            if file is not None and event.get("file") is not None and event.get("file") != file:
                # transfer 事件常用 chunk 而无 file；由调用方通过 chunk 前缀/片段关联。
                if event_kind(event) not in ("part_sent", "taken"):
                    continue
            if kinds is not None and event_kind(event) not in kinds:
                continue
            events.append((self.event_time(event), index, event))
        events.sort(key=lambda x: (x[0], x[1]))
        return [e for _, _, e in events]

    def authorization_snapshot(
        self,
        case: str,
        file: str,
        *,
        at: float | None = None,
    ) -> dict[str, Any]:
        """返回某案件在指定逻辑时刻仍有效的文件区间。

        接收者按授权层分别保存；不同 target 可以合法覆盖不相交区间。撤回
        不区分 target，会从所有授权层中减去同一范围。
        """
        layers: dict[str, list[tuple[float, float]]] = {}
        applied: list[dict[str, Any]] = []

        for event in self._case_scope_events(case, file, ("allow", "revoke")):
            happened_at = self.event_time(event)
            if at is not None and happened_at > at:
                continue
            kind = event_kind(event)
            target_value = event.get("target")
            target_key = "" if target_value is None else str(target_value)
            rng = event_range(event)
            union_before = merge_intervals([interval for intervals in layers.values() for interval in intervals])

            if kind == "allow":
                if rng is not None:
                    layers.setdefault(target_key, [])
                    layers[target_key] = merge_intervals(layers[target_key] + [rng])
                applied.append(
                    {
                        "kind": kind,
                        "at": happened_at,
                        "target": target_value,
                        "range": list(rng) if rng else None,
                    }
                )
            else:
                if rng is None:
                    # 无范围撤回视为撤回该文件/案件的全部授权层。
                    layers = {key: [] for key in layers}
                    cut = [(_NEG_INF, _POS_INF)]
                else:
                    cut = [rng]
                    for key in list(layers):
                        layers[key] = subtract_intervals(layers[key], [rng])
                applied.append(
                    {
                        "kind": kind,
                        "at": happened_at,
                        "target": target_value,
                        "range": list(rng) if rng else None,
                    }
                )
            union_after = merge_intervals([interval for intervals in layers.values() for interval in intervals])
            applied[-1]["active_ranges_after"] = [list(x) for x in union_after]
            applied[-1]["changed"] = union_before != union_after

        target_ranges = [
            {"target": None if target == "" else target, "ranges": [list(x) for x in merge_intervals(intervals)]}
            for target, intervals in layers.items()
            if merge_intervals(intervals)
        ]
        all_ranges = merge_intervals([tuple(x) for layer in target_ranges for x in layer["ranges"]])

        # 只有不同具体接收者在同一区间重叠授权，才是无法选择接收者的冲突。
        concrete_layers = [layer for layer in target_ranges if layer["target"] and layer["target"] != "*"]
        target_conflict_ranges: list[tuple[float, float]] = []
        for i, left in enumerate(concrete_layers):
            for right in concrete_layers[i + 1 :]:
                if left["target"] == right["target"]:
                    continue
                for a in left["ranges"]:
                    for b in right["ranges"]:
                        overlap = clip_interval(a, b)
                        if overlap:
                            target_conflict_ranges.append(overlap)
        target_conflict_ranges = merge_intervals(target_conflict_ranges)

        active_targets = [layer["target"] for layer in target_ranges if layer["target"]]
        global_target = active_targets[0] if len(set(active_targets)) == 1 else None
        return {
            "case": case,
            "file": file,
            "at": at,
            "target": global_target,
            "targets": sorted(set(active_targets)),
            "target_ranges": target_ranges,
            "target_conflict": bool(target_conflict_ranges),
            "target_conflict_ranges": [list(x) for x in target_conflict_ranges],
            "ranges": [list(x) for x in all_ranges],
            "timeline": applied,
        }

    @staticmethod
    def _target_layer_covers(snapshot: dict[str, Any], target: str | None, rng: tuple[float, float]) -> bool:
        for layer in snapshot.get("target_ranges", []):
            if layer.get("target") != target:
                continue
            if any(interval_contains(r, rng) for r in layer["ranges"]):
                return True
        return False

    def case_target(self, case: str, *, at: float | None = None) -> dict[str, Any]:
        snapshots: list[dict[str, Any]] = []
        for file in self.files():
            snap = self.authorization_snapshot(case, file, at=at)
            if snap.get("target_ranges"):
                snapshots.append(snap)
        targets = {target for snap in snapshots for target in snap.get("targets", []) if target}
        conflict = any(snap.get("target_conflict") for snap in snapshots)
        if conflict:
            return {"target": None, "conflict": True, "candidates": sorted(targets)}
        if len(targets) == 1:
            return {"target": next(iter(targets)), "conflict": False, "candidates": sorted(targets)}
        # 多接收者但区间不相交时，案件级没有单一 target；具体片段可各自解析。
        return {"target": self.default_target if len(targets) == 0 else None, "conflict": False, "candidates": sorted(targets)}

    def request_records(self, case: str | None = None) -> list[dict[str, Any]]:
        requests = self.events_of_kind("request", "claim_request")
        if case is not None:
            requests = [e for e in requests if e.get("case") == case]
        return requests

    def request_id(self, request: dict[str, Any]) -> str:
        return str(request.get("id") or request.get("request_id") or f"seq-{request.get('seq', request.get('jid'))}")

    # ----- 传输/领取台账 -----

    def handovers(self, case: str | None = None, file: str | None = None) -> list[dict[str, Any]]:
        cases = [case] if case else sorted({str(e.get("case")) for e in self.events_of_kind("part_sent", "taken") if e.get("case")})
        result = []
        for one_case in cases:
            sends: dict[str, dict[str, Any]] = {}
            anonymous = 0
            for event in self._case_scope_events(one_case, file, ("part_sent", "taken")):
                kind = event_kind(event)
                send = event.get("send") or event.get("send_id")
                if not send:
                    anonymous += 1
                    send = f"{kind}-{event.get('seq', event.get('jid', anonymous))}"
                key = str(send)
                record = sends.setdefault(
                    key,
                    {
                        "send": key,
                        "case": one_case,
                        "chunks": set(),
                        "sent_events": [],
                        "taken_events": [],
                    },
                )
                if event.get("chunk") or event.get("segment"):
                    record["chunks"].add(str(event.get("chunk") or event.get("segment")))
                rng = event_range(event)
                time = self.event_time(event)
                auth = None
                if rng and event.get("file"):
                    auth = self.authorization_snapshot(one_case, str(event["file"]), at=time)
                elif rng:
                    # 传输事件通常只带 chunk；从片段目录取 file。
                    seg = self.segment_by_id(str(event.get("chunk") or event.get("segment") or ""))
                    if seg:
                        auth = self.authorization_snapshot(one_case, str(seg["file"]), at=time)
                auth_summary = None
                authorized_at_time = None
                if auth and rng:
                    authorized_at_time = any(interval_contains(r, rng) for r in auth["ranges"])
                    auth_summary = {"at": time, "ranges": auth["ranges"], "target": auth["target"]}
                item = {
                    "seq": event.get("seq"),
                    "jid": event.get("jid"),
                    "origin": event.get("_origin", "observation"),
                    "at": time,
                    "range": list(rng) if rng else None,
                    "chunk": event.get("chunk") or event.get("segment"),
                    "authorized_at_time": authorized_at_time,
                    "authorization": auth_summary,
                }
                if kind == "part_sent":
                    record["sent_events"].append(item)
                else:
                    record["taken_events"].append(item)

            for record in sends.values():
                sent_ranges = merge_intervals(tuple(e["range"]) for e in record["sent_events"] if e["range"])
                taken_ranges = merge_intervals(tuple(e["range"]) for e in record["taken_events"] if e["range"])
                unconfirmed = subtract_intervals(sent_ranges, taken_ranges)
                untracked_taken = subtract_intervals(taken_ranges, sent_ranges)
                if taken_ranges and not unconfirmed:
                    state = TAKEN
                elif taken_ranges and unconfirmed:
                    state = PARTIALLY_TAKEN
                elif sent_ranges:
                    state = SENT_UNCONFIRMED
                else:
                    state = TAKEN if taken_ranges else "unknown"

                first_sent = min((e["at"] for e in record["sent_events"]), default=None)
                first_taken = min((e["at"] for e in record["taken_events"]), default=None)
                current_auth = None
                auth_now_ok = None
                # 用第一个事件的 chunk 找 file
                any_chunk = next(iter(record["chunks"]), None)
                seg = self.segment_by_id(any_chunk or "") if any_chunk else None
                if seg:
                    current_auth = self.authorization_snapshot(one_case, str(seg["file"]))
                    all_ranges = sent_ranges + taken_ranges
                    auth_now_ok = all(
                        any(interval_contains(r, rng) for r in current_auth["ranges"])
                        for rng in all_ranges
                    ) if all_ranges else None

                revoked_between_send_and_take = False
                for taken_event in record["taken_events"]:
                    for sent_event in record["sent_events"]:
                        if (
                            sent_event["at"] < taken_event["at"]
                            and sent_event["authorized_at_time"]
                            and taken_event["authorized_at_time"] is False
                        ):
                            revoked_between_send_and_take = True

                if state == TAKEN:
                    if any(e["authorized_at_time"] is False for e in record["taken_events"]):
                        disposition = "actual_taken__authorization_ended_before_taken_confirmation"
                    else:
                        disposition = "completed_authorized_pickup"
                    control = "cannot_guarantee_recovery__preserve_actual_scope_and_authorization_snapshot"
                    recoverable = False
                elif state == PARTIALLY_TAKEN:
                    disposition = "partially_taken__remainder_unconfirmed"
                    control = "taken_part_not_guaranteed_recoverable__block_or_recall_unconfirmed_remainder"
                    recoverable = False
                elif state == SENT_UNCONFIRMED:
                    if auth_now_ok is False or any(e["authorized_at_time"] is False for e in record["sent_events"]):
                        disposition = "sent_unconfirmed__authorization_ended"
                    else:
                        disposition = "sent_unconfirmed__authorization_still_active"
                    control = "withhold_confirmation__quarantine_or_attempt_recall"
                    recoverable = None
                else:
                    disposition = state
                    control = "investigate_missing_transfer_record"
                    recoverable = None

                result.append(
                    {
                        "send": record["send"],
                        "case": record["case"],
                        "chunks": sorted(record["chunks"]),
                        "state": state,
                        "disposition": disposition,
                        "recoverable": recoverable,
                        "remaining_control": control,
                        "first_sent_at": first_sent,
                        "first_taken_at": first_taken,
                        "sent_ranges": [list(x) for x in sent_ranges],
                        "taken_ranges": [list(x) for x in taken_ranges],
                        "sent_unconfirmed_ranges": [list(x) for x in unconfirmed],
                        "taken_without_send_ranges": [list(x) for x in untracked_taken],
                        "revoked_after_send_before_taken": revoked_between_send_and_take,
                        "currently_authorized_full_ranges": auth_now_ok,
                        "sent_events": record["sent_events"],
                        "taken_events": record["taken_events"],
                    }
                )
        return sorted(result, key=lambda x: (x["case"], x["send"]))

    def segment_by_id(self, segment_id: str) -> dict[str, Any] | None:
        for event in self.segment_events():
            if event.get("id") == segment_id:
                return event
        return None

    def handovers_for_segment_case(self, case: str, segment_id: str) -> list[dict[str, Any]]:
        result = []
        for handover in self.handovers(case):
            if segment_id in handover["chunks"] or any(
                e.get("chunk") == segment_id for e in handover["sent_events"] + handover["taken_events"]
            ):
                result.append(handover)
        return result

    # ----- 片段/案件判定 -----

    def segment_case_decision(
        self,
        case: str,
        segment: dict[str, Any] | str,
        *,
        request: dict[str, Any] | None = None,
        at: float | None = None,
        target: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(segment, str):
            resolved = self.segment_by_id(segment)
            if resolved is None:
                raise DeskError(f"找不到片段 {segment}")
            segment = resolved
        seg_range = event_range(segment)
        report = self.segment_report(segment)
        auth = self.authorization_snapshot(case, str(segment["file"]), at=at)
        requested_target = target or (request or {}).get("target") or self.default_target
        target_ok: bool
        target_reason: str | None
        effective_target: str | None = requested_target if requested_target and requested_target != "*" else None

        concrete_covering: list[str] = []
        wildcard_covers = False
        unspecified_covers = False
        if seg_range:
            for layer in auth.get("target_ranges", []):
                if not any(interval_contains(r, seg_range) for r in layer["ranges"]):
                    continue
                layer_target = layer.get("target")
                if layer_target == "*":
                    wildcard_covers = True
                elif layer_target:
                    concrete_covering.append(layer_target)
                else:
                    unspecified_covers = True

        if effective_target:
            target_ok = self._target_layer_covers(auth, effective_target, seg_range) or wildcard_covers
            target_reason = None if target_ok else "recipient_mismatch_or_not_authorized_for_range"
        elif len(concrete_covering) == 1:
            effective_target = concrete_covering[0]
            target_ok = True
            target_reason = None
        elif len(concrete_covering) > 1:
            target_ok = False
            target_reason = "ambiguous_recipient_for_range"
        elif wildcard_covers:
            target_ok = False
            target_reason = "wildcard_requires_concrete_recipient"
        elif unspecified_covers:
            target_ok = False
            target_reason = "allowed_target_unspecified"
        else:
            target_ok = False
            target_reason = "recipient_missing"

        auth_contains_segment = bool(
            seg_range and any(interval_contains(r, seg_range) for r in auth["ranges"])
        )
        request_range = event_range(request) if request else None
        request_contains_segment = bool(request_range and seg_range and interval_contains(request_range, seg_range))
        handovers = self.handovers_for_segment_case(case, str(segment.get("id")))
        holds = [
            hold
            for hold in self.retention_holds()
            if (not hold.get("file") or hold.get("file") == segment.get("file"))
            and (not hold.get("range") or not seg_range or intervals_overlap(hold["range"], seg_range))
        ]

        taken_full = False
        sent_full = False
        taken_any = False
        sent_any = False
        for handover in handovers:
            if seg_range:
                if any(interval_contains(r, seg_range) for r in handover["taken_ranges"]):
                    taken_full = True
                if any(intervals_overlap(r, seg_range) for r in handover["taken_ranges"]):
                    taken_any = True
                if any(interval_contains(r, seg_range) for r in handover["sent_ranges"]):
                    sent_full = True
                if any(intervals_overlap(r, seg_range) for r in handover["sent_ranges"]):
                    sent_any = True

        reasons: list[str] = []
        if report["integrity"] != VERIFIED:
            reasons.append(report["integrity"])
        if not segment.get("independent", False):
            reasons.append("not_independently_verifiable")
        if report["physical"] != PERMITTED:
            reasons.append(f"physical_{report['physical']}")
        if not auth_contains_segment:
            reasons.append("not_currently_authorized_for_case_scope")
        if request is not None and not request_contains_segment:
            reasons.append("request_does_not_cover_full_independent_segment")
        if not target_ok:
            reasons.append(target_reason or "target_not_verified")

        eligible = not reasons
        has_transfer_record = bool(handovers)
        has_transfer_contact = taken_any or sent_any or has_transfer_record
        transfer_range_unresolved = has_transfer_record and not (taken_any or sent_any)
        if taken_full:
            state = TAKEN
            action = "already_actually_taken__preserve_record"
        elif taken_any:
            state = PARTIALLY_TAKEN
            action = "preserve_taken_part__reconcile_or_control_remainder"
        elif sent_full:
            state = SENT_UNCONFIRMED
            action = "await_confirmation_or_apply_revocation_control"
        elif sent_any:
            state = PARTIALLY_SENT
            action = "reconcile_partial_send__do_not_duplicate_bytes"
        elif transfer_range_unresolved:
            state = "transfer_record_unresolved"
            action = "reconcile_rangeless_or_nonoverlapping_transfer_evidence__do_not_duplicate"
        else:
            state = NOT_STARTED
            action = DELIVER if eligible else HOLD_LOCAL if report["physical"] == BLOCKED else DENY

        return {
            "case": case,
            "segment": segment.get("id"),
            "state": state,
            "status": state,
            "delivery_state": state,
            "action": action,
            "deliverable": eligible and not has_transfer_contact,
            "can_deliver": eligible and not has_transfer_contact,
            "eligible_for_new_delivery": eligible and not has_transfer_contact,
            "eligible_to_stage": eligible,
            "reasons": reasons,
            "authorized_ranges_at_time": auth["ranges"],
            "authorization_at": at,
            "allowed_target": auth["target"],
            "effective_target": effective_target,
            "target_ok": target_ok,
            "request_id": self.request_id(request) if request else None,
            "request_range": list(request_range) if request_range else None,
            "request_covers_full_segment": request_contains_segment if request else None,
            "case_handovers": handovers,
            "retention_holds": holds,
            "remaining_control": self._segment_control(report, handovers, eligible, holds),
        }

    @staticmethod
    def _segment_control(
        report: dict[str, Any],
        handovers: list[dict[str, Any]],
        eligible: bool,
        holds: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        controls: list[str] = []
        if holds:
            controls.append("active_retention_hold__deletion_restricted")
        if any(h["state"] in (TAKEN, PARTIALLY_TAKEN) for h in handovers):
            controls.append("taken_range_cannot_be_guaranteed_recovered")
        if any(h["state"] == SENT_UNCONFIRMED for h in handovers):
            controls.append("unconfirmed_send_can_still_be_blocked_or_recall_attempted")
        if report["physical"] == BLOCKED:
            controls.append("physical_privacy_scope_must_remain_local")
        if report["physical"] == UNKNOWN:
            controls.append("permission_range_unproven__explicitly_undeliverable_until_evidence_completes")
        if not any(h["state"] in (TAKEN, PARTIALLY_TAKEN, SENT_UNCONFIRMED) for h in handovers):
            if eligible:
                controls.append("not_started__can_still_revoke_or_narrow_scope")
            else:
                controls.append("not_started__block_release")
        return controls

    def plan_request(self, request_id_or_case: str, *, at: float | None = None) -> dict[str, Any]:
        requests = self.request_records()
        request = None
        if request_id_or_case:
            for candidate in requests:
                if self.request_id(candidate) == request_id_or_case:
                    request = candidate
                    break
            if request is None:
                case_requests = [r for r in requests if r.get("case") == request_id_or_case]
                if len(case_requests) == 1:
                    request = case_requests[0]
                elif case_requests:
                    # 默认最后建立的请求；调用方可用 request id 精确选择。
                    request = case_requests[-1]
        if request is None:
            # 允许只按案件当前 allow 范围生成计划。
            case = request_id_or_case
            request = {"case": case, "file": None, "_synthetic": True}
        case = str(request.get("case"))
        file = request.get("file")
        if file is None:
            files = self.files()
            if len(files) == 1:
                file = files[0]
                request["file"] = file
            else:
                raise DeskError("请求缺少 file，且项目中有多个文件")
        file = str(file)
        req_range = event_range(request)
        if req_range is None:
            auth = self.authorization_snapshot(case, file, at=at)
            if len(auth["ranges"]) == 1:
                req_range = tuple(auth["ranges"][0])
            else:
                raise DeskError("请求缺少 from/until，无法确定办理范围")
            request = dict(request)
            request["from"], request["until"] = req_range

        target_info = self.case_target(case, at=at)
        target = request.get("target") or target_info.get("target")
        decisions = []
        for segment in self.segment_events(file):
            seg_range = event_range(segment)
            if seg_range and req_range and not clip_interval(seg_range, req_range):
                continue
            decisions.append(
                self.segment_case_decision(case, segment, request=request, at=at, target=target)
            )

        deliver = [d["segment"] for d in decisions if d["eligible_for_new_delivery"]]
        eligible_targets = {
            d.get("effective_target")
            for d in decisions
            if d["eligible_for_new_delivery"] and d.get("effective_target")
        }
        resolved_target = target
        if request.get("target"):
            resolved_target = request.get("target")
        elif len(eligible_targets) == 1:
            resolved_target = next(iter(eligible_targets))
        elif target == "*":
            resolved_target = None
        return {
            "request_id": self.request_id(request),
            "case": case,
            "file": file,
            "target": resolved_target,
            "allowed_target": target_info.get("target"),
            "target_conflict": target_info.get("conflict", False)
            or any("ambiguous_recipient" in " ".join(d.get("reasons", [])) for d in decisions),
            "range": list(req_range),
            "at": at,
            "deliver_now": deliver,
            "deliverable_segments": deliver,
            "segments": decisions,
        }

    def deliverable_segments(self, request_or_case: str, *, at: float | None = None) -> list[str]:
        """便捷方法：返回某请求/案件当前可新交付的独立片段 ID。"""
        return list(self.plan_request(request_or_case, at=at)["deliver_now"])

    def case_report(self, case: str) -> dict[str, Any]:
        auth_by_file = {file: self.authorization_snapshot(case, file) for file in self.files()}
        requests = [
            {
                "request_id": self.request_id(r),
                "seq": r.get("seq"),
                "jid": r.get("jid"),
                "file": r.get("file"),
                "range": list(event_range(r) or []),
                "target": r.get("target"),
                "at": self.event_time(r),
                "raw": r,
            }
            for r in self.request_records(case)
        ]
        plans = []
        plan_errors = []
        for request in self.request_records(case):
            try:
                plans.append(self.plan_request(self.request_id(request)))
            except DeskError as exc:
                plan_errors.append({"request_id": self.request_id(request), "error": str(exc)})
        if not plans and any(snap["ranges"] for snap in auth_by_file.values()):
            try:
                plans.append(self.plan_request(case))
            except DeskError as exc:
                plan_errors.append({"request_id": None, "error": str(exc)})
        return {
            "case": case,
            "target": self.case_target(case),
            "authorizations": auth_by_file,
            "requests": requests,
            "plans": plans,
            "plan_errors": plan_errors,
            "handovers": self.handovers(case),
            "transfers": self.handovers(case),
            "retention_holds": self.retention_holds(case),
        }

    # ----- 留存 -----

    def retention_holds(self, case: str | None = None) -> list[dict[str, Any]]:
        holds = self.events_of_kind("retain", "retention", "hold", "legal_hold")
        result = []
        for event in holds:
            if case is not None and event.get("case") != case:
                continue
            result.append(
                {
                    "id": event.get("id") or event.get("jid") or event.get("seq"),
                    "case": event.get("case"),
                    "file": event.get("file"),
                    "range": list(event_range(event) or []),
                    "reason": event.get("reason"),
                    "at": self.event_time(event),
                    "deletion": "blocked_while_hold_active",
                }
            )
        return result

    # ----- 总报告 -----

    def report(self, *, case: str | None = None, file: str | None = None) -> dict[str, Any]:
        segment_reports = self.segment_reports(file, case=case)
        cases = sorted(
            {
                str(e.get("case"))
                for e in self.events
                if e.get("case") and event_kind(e) in {
                    "allow", "revoke", "request", "claim_request",
                    "part_sent", "taken", "retain", "retention", "hold", "legal_hold",
                }
            }
        )
        case_reports = {c: self.case_report(c) for c in cases if case is None or c == case}
        deliverable_now: list[dict[str, Any]] = []
        for case_id, case_report in case_reports.items():
            for plan in case_report["plans"]:
                for decision in plan["segments"]:
                    if decision["eligible_for_new_delivery"]:
                        deliverable_now.append(
                            {
                                "case": case_id,
                                "request_id": plan["request_id"],
                                "segment": decision["segment"],
                                "target": plan["target"],
                            }
                        )
        summary = {
            "frame_permitted_segments": [s["segment"] for s in segment_reports if s["physical"] == PERMITTED],
            "blocked_local_only_segments": [s["segment"] for s in segment_reports if s["physical"] == BLOCKED],
            "permission_unknown_segments": [s["segment"] for s in segment_reports if s["physical"] == UNKNOWN],
            "mixed_boundary_segments": [s["segment"] for s in segment_reports if s["physical"] == MIXED],
            "integrity_failed_segments": [s["segment"] for s in segment_reports if s["integrity"] != VERIFIED],
            "deliverable_now": deliverable_now,
        }
        return {
            "root": str(self.root),
            "issues": self.issues(),
            "summary": summary,
            "files": self.files(),
            "segments": segment_reports,
            "cases": case_reports,
            "retention_holds": self.retention_holds(),
            "deliverable_now": deliverable_now,
        }

    # ----- 写入本地 journal -----

    def next_logical_time(self) -> float:
        # 有 at 用 at；没有 at 的旧观测按 seq 作为逻辑顺序，避免新事件插到历史前面。
        times = [self.event_time(e) for e in self.events]
        return (max(times) + 1) if times else 1

    def append_journal_event(self, event: dict[str, Any]) -> dict[str, Any]:
        if self._journal is None:
            self.journal_entries()
        assert self._journal is not None
        event = dict(event)
        if event.get("at") is not None:
            try:
                event["at"] = float(event["at"])
            except (TypeError, ValueError) as exc:
                raise DeskError("at 必须是数字逻辑时间") from exc
        event.setdefault("jid", f"J{len(self._journal) + 1}")
        event.setdefault("at", self.next_logical_time())
        event["_origin"] = "journal"
        persisted = {k: v for k, v in event.items() if not k.startswith("_")}
        if self.journal_path is not None:
            self.journal_path.parent.mkdir(parents=True, exist_ok=True)
            with self.journal_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(persisted, ensure_ascii=False, default=_json_default) + "\n")
        self._journal.append(event)
        return event

    def unique_event_id(self, base: str) -> str:
        existing = {event.get("id") for event in self.events if event.get("id")}
        if base not in existing:
            return base
        index = 2
        while f"{base}-{index}" in existing:
            index += 1
        return f"{base}-{index}"

    def create_request(
        self,
        case: str,
        file: str,
        start: float,
        end: float,
        *,
        target: str | None = None,
        reason: str | None = None,
        at: float | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        if start >= end:
            raise DeskError("请求区间无效")
        base_id = request_id or f"REQ-{case}-{start:g}-{end:g}"
        unique_id = request_id or self.unique_event_id(base_id)
        event = {
            "kind": "request",
            "id": unique_id,
            "case": case,
            "file": file,
            "from": start,
            "until": end,
            "target": target,
            "reason": reason,
        }
        if at is not None:
            event["at"] = at
        return self.append_journal_event({k: v for k, v in event.items() if v is not None})

    def retain(
        self,
        case: str,
        file: str,
        start: float,
        end: float,
        *,
        reason: str | None = None,
        at: float | None = None,
        hold_id: str | None = None,
    ) -> dict[str, Any]:
        event = {
            "kind": "retain",
            "id": hold_id or f"HOLD-{case}-{start}-{end}",
            "case": case,
            "file": file,
            "from": start,
            "until": end,
            "reason": reason,
        }
        if at is not None:
            event["at"] = at
        return self.append_journal_event({k: v for k, v in event.items() if v is not None})

    def allow(
        self,
        case: str,
        file: str,
        start: float,
        end: float,
        *,
        target: str | None = None,
        at: float | None = None,
        grant_id: str | None = None,
    ) -> dict[str, Any]:
        event = {
            "kind": "allow",
            "id": grant_id or f"ALLOW-{case}-{start}-{end}",
            "case": case,
            "file": file,
            "target": target,
            "from": start,
            "until": end,
        }
        if at is not None:
            event["at"] = at
        return self.append_journal_event({k: v for k, v in event.items() if v is not None})

    def revoke(
        self,
        case: str,
        file: str | None = None,
        start: float | None = None,
        end: float | None = None,
        *,
        at: float | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        event: dict[str, Any] = {"kind": "revoke", "case": case, "file": file, "reason": reason}
        if start is not None and end is not None:
            event.update({"from": start, "until": end})
        if at is not None:
            event["at"] = at
        return self.append_journal_event({k: v for k, v in event.items() if v is not None})

    def mark_sent(
        self,
        case: str,
        send: str,
        chunk: str,
        start: float,
        end: float,
        *,
        at: float | None = None,
        device: str = "dock",
    ) -> dict[str, Any]:
        event = {
            "kind": "part_sent",
            "device": device,
            "case": case,
            "send": send,
            "chunk": chunk,
            "from": start,
            "until": end,
        }
        if at is not None:
            event["at"] = at
        return self.append_journal_event(event)

    def mark_taken(
        self,
        case: str,
        send: str,
        chunk: str,
        start: float,
        end: float,
        *,
        at: float | None = None,
        device: str = "target",
    ) -> dict[str, Any]:
        event = {
            "kind": "taken",
            "device": device,
            "case": case,
            "send": send,
            "chunk": chunk,
            "from": start,
            "until": end,
        }
        if at is not None:
            event["at"] = at
        return self.append_journal_event(event)

    def stage_plan(
        self,
        plan: dict[str, Any],
        out_dir: str | Path | None = None,
        *,
        mark_sent: bool = False,
        send_prefix: str = "local-send",
    ) -> dict[str, Any]:
        """把可交付的独立块分别落盘并写 manifest；绝不拼接遮挡/不明块。"""
        case = plan["case"]
        eligible_decisions = [d for d in plan["segments"] if d["eligible_for_new_delivery"]]
        staged_targets = {d.get("effective_target") for d in eligible_decisions if d.get("effective_target")}
        if len(staged_targets) > 1:
            raise DeskError("同一交付目录中有多个接收者；请按接收者/请求分别 staging")
        target = plan.get("target") or (next(iter(staged_targets)) if len(staged_targets) == 1 else "unassigned")
        target = target or "unassigned"
        for label, value in (("case", case), ("target", target)):
            if not is_safe_segment_id(str(value)) and str(value) != "unassigned":
                raise DeskError(f"{label} 含不安全路径字符，不能作为交付目录: {value!r}")
        out = Path(out_dir) if out_dir is not None else self.root / "deliveries" / str(case) / str(target)
        out.mkdir(parents=True, exist_ok=True)
        staged = []
        for decision in eligible_decisions:
            segment = self.segment_by_id(decision["segment"])
            assert segment is not None
            segment_id = str(segment.get("id") or "")
            if not is_safe_segment_id(segment_id):
                raise DeskError(f"片段标识不安全，拒绝写出: {segment_id!r}")
            data = self.segment_bytes(segment)
            if data is None:
                raise DeskError(f"片段 {segment.get('id')} 未通过完整性验收，不能 staging")
            filename = f"{segment_id}.bin"
            destination = out / filename
            out.mkdir(parents=True, exist_ok=True)
            if destination.resolve().parent != out.resolve():
                raise DeskError("交付文件路径越界")
            destination.write_bytes(data)
            send_id = f"{send_prefix}-{case}-{segment['id']}"
            sent_event = None
            if mark_sent:
                rng = event_range(segment)
                assert rng is not None
                sent_event = self.mark_sent(case, send_id, str(segment["id"]), rng[0], rng[1])
            staged.append(
                {
                    "segment": segment["id"],
                    "target": decision.get("effective_target"),
                    "file": filename,
                    "sha256": sha256_bytes(data),
                    "range": list(event_range(segment) or []),
                    "send": send_id if mark_sent else None,
                    "sent_event": sent_event,
                }
            )
        manifest = {
            "case": case,
            "request_id": plan["request_id"],
            "target": target,
            "file": plan["file"],
            "request_range": plan["range"],
            "independent_files_only": True,
            "concatenated": False,
            "staged": staged,
        }
        manifest_path = out / "manifest.json"
        manifest_path.write_text(dumps(manifest) + "\n", encoding="utf-8")
        manifest["manifest_path"] = str(manifest_path)
        return manifest


# ---------------------------------------------------------------------------
# 函数式便捷 API
# ---------------------------------------------------------------------------


def load_desk(root: str | Path | None = None, **kwargs: Any) -> Desk:
    return Desk(root, **kwargs)


def build_report(root: str | Path | None = None, **kwargs: Any) -> dict[str, Any]:
    return Desk(root, **kwargs).report()


def analyze_scene(source: str | Path | list[dict[str, Any]] | None = None, **kwargs: Any) -> dict[str, Any]:
    """接受目录、observations.ndjson 路径或已读入的观测行。"""
    if source is None:
        return Desk(kwargs.pop("root", None), **kwargs).report()
    if isinstance(source, list):
        return Desk(kwargs.pop("root", None), events=source, **kwargs).report()
    path = Path(source)
    if path.is_dir():
        return Desk(path, **kwargs).report()
    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    kwargs.setdefault("root", path.parent)
    return Desk(events=rows, **kwargs).report()


audit_scene = analyze_scene
evaluate_scene = analyze_scene


# ---------------------------------------------------------------------------
# 文本报告
# ---------------------------------------------------------------------------

_STATUS_ZH = {
    PERMITTED: "可采集/许可连续",
    BLOCKED: "遮挡或休息区，仅可本地留存",
    UNKNOWN: "许可范围不明，禁止交付",
    MIXED: "跨不同许可状态，只能选择完整合格独立块",
    TAKEN: "已实际领取",
    SENT_UNCONFIRMED: "已传但接收者未确认",
    PARTIALLY_SENT: "部分已传、接收者未确认",
    PARTIALLY_TAKEN: "部分已实际领取",
    NOT_STARTED: "未开始",
}


def format_text_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("记录盒值班台报告")
    lines.append(f"资料根目录: {report['root']}")
    if report.get("issues"):
        lines.append(f"资料问题: {len(report['issues'])} 项")
    lines.append("")
    lines.append("片段与物理证据：")
    for seg in report["segments"]:
        lines.append(
            f"- {seg['segment']} ({seg['file']} boot {seg['boot']} {seg['range']}): "
            f"摘要 {seg['integrity']}，独立块={seg['independent']}，物理状态={_STATUS_ZH.get(seg['physical'], seg['physical'])}"
        )
        for interval in seg["physical_intervals"]:
            lines.append(f"    * {interval['range']} {_STATUS_ZH.get(interval['status'], interval['status'])} {'; '.join(interval['reasons'])}")
        evidence_ids = [str(e.get("seq") or e.get("jid")) for e in seg["evidence"]]
        lines.append(f"      证据: {', '.join(evidence_ids)}")
    lines.append("")
    for case_id, case in report["cases"].items():
        lines.append(f"案件 {case_id}（允许接收者: {case['target'].get('target')}）")
        for plan in case["plans"]:
            lines.append(f"  请求 {plan['request_id']} 范围 {plan['range']} -> 现在可新交付: {', '.join(plan['deliver_now']) or '无'}")
            for decision in plan["segments"]:
                lines.append(
                    f"    - {decision['segment']}: {_STATUS_ZH.get(decision['state'], decision['state'])} / {decision['action']}"
                    + (f"；原因: {', '.join(decision['reasons'])}" if decision["reasons"] else "")
                )
                for control in decision["remaining_control"]:
                    lines.append(f"        仍可限制: {control}")
        for handover in case["handovers"]:
            lines.append(
                f"  传输 {handover['send']}: {_STATUS_ZH.get(handover['state'], handover['state'])}；{handover['disposition']}"
            )
    if report.get("deliverable_now"):
        lines.append("")
        lines.append("当前可办理的新交付：")
        for item in report["deliverable_now"]:
            lines.append(f"- {item['case']} / {item['request_id']} / {item['segment']} -> {item['target']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_range_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="文件/Clip 标识")
    parser.add_argument("start", type=float, metavar="from", help="左闭边界")
    parser.add_argument("end", type=float, metavar="until", help="右开边界")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="记录盒证据、授权范围与领取值班台")
    parser.add_argument("--root", default=str(ROOT), help="项目资料目录")
    parser.add_argument("--journal", default=None, help="本地 journal NDJSON 路径")
    sub = parser.add_subparsers(dest="command")

    p_report = sub.add_parser("report", help="输出总报告")
    p_report.add_argument("--case")
    p_report.add_argument("--file")
    p_report.add_argument("--format", choices=["text", "json"], default="text")
    p_report.add_argument("--json", action="store_true", help="等价 --format json")

    p_case = sub.add_parser("case", help="输出某案件 JSON")
    p_case.add_argument("case")

    p_segment = sub.add_parser("segment", help="输出某片段 JSON")
    p_segment.add_argument("segment")
    p_segment.add_argument("--case")

    p_request = sub.add_parser("request", help="登记新的领取请求并输出办理计划")
    p_request.add_argument("case")
    _add_range_args(p_request)
    p_request.add_argument("--target")
    p_request.add_argument("--reason")
    p_request.add_argument("--at", type=float)
    p_request.add_argument("--id", dest="request_id")

    p_retain = sub.add_parser("retain", help="登记留存/法律保全范围")
    p_retain.add_argument("case")
    _add_range_args(p_retain)
    p_retain.add_argument("--reason")
    p_retain.add_argument("--at", type=float)
    p_retain.add_argument("--id", dest="hold_id")

    p_allow = sub.add_parser("allow", help="登记案件授权（通常来自 review，而非值班员自创）")
    p_allow.add_argument("case")
    _add_range_args(p_allow)
    p_allow.add_argument("--target")
    p_allow.add_argument("--at", type=float)
    p_allow.add_argument("--id", dest="grant_id")

    p_revoke = sub.add_parser("revoke", help="登记撤回")
    p_revoke.add_argument("case")
    p_revoke.add_argument("file_pos", nargs="?", metavar="file")
    p_revoke.add_argument("start_pos", nargs="?", type=float, metavar="from")
    p_revoke.add_argument("end_pos", nargs="?", type=float, metavar="until")
    p_revoke.add_argument("--file", dest="file_opt")
    p_revoke.add_argument("--from", dest="start_opt", type=float)
    p_revoke.add_argument("--until", dest="end_opt", type=float)
    p_revoke.add_argument("--reason")
    p_revoke.add_argument("--at", type=float)

    p_sent = sub.add_parser("sent", help="补登 part_sent 证据")
    p_sent.add_argument("case")
    p_sent.add_argument("--send", required=True)
    p_sent.add_argument("--chunk", required=True)
    p_sent.add_argument("--from", dest="start", type=float, required=True)
    p_sent.add_argument("--until", dest="end", type=float, required=True)
    p_sent.add_argument("--at", type=float)

    p_taken = sub.add_parser("taken", help="补登 taken 证据")
    p_taken.add_argument("case")
    p_taken.add_argument("--send", required=True)
    p_taken.add_argument("--chunk", required=True)
    p_taken.add_argument("--from", dest="start", type=float, required=True)
    p_taken.add_argument("--until", dest="end", type=float, required=True)
    p_taken.add_argument("--at", type=float)

    p_plan = sub.add_parser("plan", help="按 request id 或 case 输出 JSON 计划")
    p_plan.add_argument("request_or_case")
    p_plan.add_argument("--at", type=float)

    p_stage = sub.add_parser("stage", help="把计划中的独立合格块复制到 deliveries 并写 manifest")
    p_stage.add_argument("request_or_case")
    p_stage.add_argument("--out")
    p_stage.add_argument("--mark-sent", action="store_true")

    p_serve = sub.add_parser("serve", help="启动只读/办理 HTTP API")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8770)

    p_remote = sub.add_parser("remote-report", help="从 bench.py 回环回放端拉取观测后生成报告")
    p_remote.add_argument("--url", required=True, help="例如 http://127.0.0.1:8765")
    p_remote.add_argument("--case")
    p_remote.add_argument("--format", choices=["text", "json"], default="text")

    p_intent = sub.add_parser("intent", help="向 bench.py /intents 发送 received-only 命令")
    p_intent.add_argument("--url", required=True)
    p_intent.add_argument("--device", required=True)
    p_intent.add_argument("--action", required=True)
    p_intent.add_argument("--id", dest="intent_id")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    desk = Desk(root=args.root, journal_file=args.journal)
    command = args.command or "report"

    if command == "serve":
        from desk_server import serve  # 延迟导入，避免 CLI 常规路径加载 server

        return serve(desk, args.host, args.port)

    if command == "remote-report":
        from device_client import fetch_devices, fetch_observations

        remote_desk = Desk(
            root=args.root,
            events=fetch_observations(args.url),
            devices=fetch_devices(args.url),
            journal_file=args.journal,
        )
        report = remote_desk.report(case=args.case)
        if args.format == "json":
            print(dumps(report))
        else:
            print(format_text_report(report))
        return 0

    if command == "intent":
        from device_client import post_intent

        print(dumps(post_intent(args.url, device=args.device, action=args.action, intent_id=args.intent_id)))
        return 0

    if command == "report":
        report = desk.report(case=args.case, file=args.file)
        if args.json or args.format == "json":
            print(dumps(report))
        else:
            print(format_text_report(report))
        return 0

    if command == "case":
        print(dumps(desk.case_report(args.case)))
        return 0

    if command == "segment":
        segment = desk.segment_by_id(args.segment)
        if segment is None:
            raise DeskError(f"找不到片段 {args.segment}")
        print(dumps(desk.segment_report(segment, case=args.case)))
        return 0

    if command == "plan":
        print(dumps(desk.plan_request(args.request_or_case, at=args.at)))
        return 0

    if command == "request":
        event = desk.create_request(
            args.case, args.file, args.start, args.end,
            target=args.target, reason=args.reason, at=args.at, request_id=args.request_id,
        )
        plan = desk.plan_request(desk.request_id(event))
        print(dumps({"recorded": event, "plan": plan}))
        return 0

    if command == "retain":
        event = desk.retain(
            args.case, args.file, args.start, args.end,
            reason=args.reason, at=args.at, hold_id=args.hold_id,
        )
        print(dumps({"recorded": event, "holds": desk.retention_holds(args.case)}))
        return 0

    if command == "allow":
        event = desk.allow(
            args.case, args.file, args.start, args.end,
            target=args.target, at=args.at, grant_id=args.grant_id,
        )
        print(dumps({"recorded": event, "authorization": desk.authorization_snapshot(args.case, args.file)}))
        return 0

    if command == "revoke":
        revoke_file = args.file_opt if args.file_opt is not None else args.file_pos
        revoke_start = args.start_opt if args.start_opt is not None else args.start_pos
        revoke_end = args.end_opt if args.end_opt is not None else args.end_pos
        if (revoke_start is None) != (revoke_end is None):
            parser.error("revoke 的 from/until 必须同时提供")
        event = desk.revoke(
            args.case, revoke_file, revoke_start, revoke_end, at=args.at, reason=args.reason,
        )
        print(dumps({"recorded": event}))
        return 0

    if command == "sent":
        event = desk.mark_sent(args.case, args.send, args.chunk, args.start, args.end, at=args.at)
        print(dumps({"recorded": event}))
        return 0

    if command == "taken":
        event = desk.mark_taken(args.case, args.send, args.chunk, args.start, args.end, at=args.at)
        print(dumps({"recorded": event}))
        return 0

    if command == "stage":
        plan = desk.plan_request(args.request_or_case)
        manifest = desk.stage_plan(plan, args.out, mark_sent=args.mark_sent)
        print(dumps(manifest))
        return 0

    parser.error(f"未知命令 {command}")
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DeskError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
