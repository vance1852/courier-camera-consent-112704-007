"""值班台的本机 JSON HTTP 接口。

只侦听回环地址。它是 desk.py 核心能力的薄适配层，不改变判定规则。
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from desk import Desk, DeskError, dumps


def create_handler(desk: Desk):
    class DeskHandler(BaseHTTPRequestHandler):
        def reply(self, status: int, body: Any, *, content_type: str = "application/json; charset=utf-8") -> None:
            if content_type.startswith("application/json"):
                payload = dumps(body).encode("utf-8")
            else:
                payload = str(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def read_json(self) -> dict[str, Any]:
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 1_000_000:
                    raise DeskError("消息大小无效")
                data = json.loads(self.rfile.read(size).decode("utf-8"))
                if not isinstance(data, dict):
                    raise DeskError("请求体必须是 JSON 对象")
                return data
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise DeskError("请求体不是有效 JSON") from exc

        def do_GET(self) -> None:  # noqa: N802
            try:
                parsed = urlsplit(self.path)
                path = parsed.path.rstrip("/") or "/"
                query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                if path == "/health":
                    self.reply(200, {"ok": True})
                elif path in ("/", "/api"):
                    self.reply(
                        200,
                        {
                            "service": "record-desk",
                            "endpoints": [
                                "/api/report",
                                "/api/cases/<case>",
                                "/api/segments/<id>",
                                "/api/plan?request=R-1",
                                "POST /api/requests",
                                "POST /api/retain",
                                "POST /api/allow",
                                "POST /api/revoke",
                                "POST /api/sent",
                                "POST /api/taken",
                                "POST /api/stage",
                            ],
                        },
                    )
                elif path == "/api/report":
                    self.reply(200, desk.report(case=query.get("case"), file=query.get("file")))
                elif path == "/api/cases":
                    self.reply(200, desk.case_report(query["case"]))
                elif path.startswith("/api/cases/"):
                    self.reply(200, desk.case_report(path.rsplit("/", 1)[-1]))
                elif path == "/api/segments":
                    segment = desk.segment_by_id(query.get("id", ""))
                    if segment is None:
                        raise DeskError("找不到片段")
                    self.reply(200, desk.segment_report(segment, case=query.get("case")))
                elif path.startswith("/api/segments/"):
                    segment_id = path.rsplit("/", 1)[-1]
                    segment = desk.segment_by_id(segment_id)
                    if segment is None:
                        self.reply(404, {"error": "找不到片段"})
                        return
                    self.reply(200, desk.segment_report(segment, case=query.get("case")))
                elif path == "/api/plan":
                    key = query.get("request") or query.get("case")
                    if not key:
                        raise DeskError("缺少 request 或 case")
                    at = float(query["at"]) if "at" in query else None
                    self.reply(200, desk.plan_request(key, at=at))
                else:
                    self.reply(404, {"error": "路径不存在"})
            except DeskError as exc:
                self.reply(400, {"error": str(exc)})
            except (KeyError, TypeError, ValueError) as exc:
                self.reply(400, {"error": f"请求参数无效: {exc}"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                path = urlsplit(self.path).path.rstrip("/")
                data = self.read_json()
                if path == "/api/requests":
                    event = desk.create_request(
                        str(data["case"]), str(data["file"]),
                        float(data["from"]), float(data["until"]),
                        target=data.get("target"), reason=data.get("reason"),
                        at=data.get("at"), request_id=data.get("id"),
                    )
                    self.reply(201, {"recorded": event, "plan": desk.plan_request(desk.request_id(event))})
                elif path == "/api/retain":
                    event = desk.retain(
                        str(data["case"]), str(data["file"]),
                        float(data["from"]), float(data["until"]),
                        reason=data.get("reason"), at=data.get("at"), hold_id=data.get("id"),
                    )
                    self.reply(201, {"recorded": event})
                elif path == "/api/allow":
                    event = desk.allow(
                        str(data["case"]), str(data["file"]),
                        float(data["from"]), float(data["until"]),
                        target=data.get("target"), at=data.get("at"), grant_id=data.get("id"),
                    )
                    self.reply(201, {"recorded": event})
                elif path == "/api/revoke":
                    start = data.get("from")
                    end = data.get("until")
                    event = desk.revoke(
                        str(data["case"]), data.get("file"),
                        float(start) if start is not None else None,
                        float(end) if end is not None else None,
                        at=data.get("at"), reason=data.get("reason"),
                    )
                    self.reply(201, {"recorded": event})
                elif path == "/api/sent":
                    event = desk.mark_sent(
                        str(data["case"]), str(data["send"]), str(data["chunk"]),
                        float(data["from"]), float(data["until"]), at=data.get("at"),
                    )
                    self.reply(201, {"recorded": event})
                elif path == "/api/taken":
                    event = desk.mark_taken(
                        str(data["case"]), str(data["send"]), str(data["chunk"]),
                        float(data["from"]), float(data["until"]), at=data.get("at"),
                    )
                    self.reply(201, {"recorded": event})
                elif path == "/api/stage":
                    key = str(data.get("request") or data.get("case"))
                    plan = desk.plan_request(key)
                    manifest = desk.stage_plan(plan, data.get("out"), mark_sent=bool(data.get("mark_sent")))
                    self.reply(201, manifest)
                else:
                    self.reply(404, {"error": "路径不存在"})
            except DeskError as exc:
                self.reply(400, {"error": str(exc)})
            except (KeyError, TypeError, ValueError) as exc:
                self.reply(400, {"error": f"请求参数无效: {exc}"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return DeskHandler


def serve(desk: Desk, host: str = "127.0.0.1", port: int = 8770) -> int:
    server = ThreadingHTTPServer((host, port), create_handler(desk))
    actual_port = server.server_address[1]
    print(f"值班台 API 监听 http://{host}:{actual_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="记录盒值班台 API")
    parser.add_argument("--root", default=".")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8770)
    args = parser.parse_args()
    return serve(Desk(args.root), args.host, args.port)


if __name__ == "__main__":
    raise SystemExit(main())
