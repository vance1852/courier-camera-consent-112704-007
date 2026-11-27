"""本机回放端 HTTP 客户端。

回放端的 202 只表示命令通道收到消息；真实开关/领取仍以补来的原始观测为准。
"""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def _ensure_loopback(base_url: str) -> str:
    parts = urlsplit(base_url)
    if parts.scheme != "http":
        raise ValueError("回放端只应通过 http 回环地址访问")
    host = (parts.hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("拒绝访问非回环地址")
    return base_url.rstrip("/")


def fetch_json(url: str, *, timeout: float = 4.0) -> Any:
    with urlopen(url, timeout=timeout) as response:  # noqa: S310 - 已限制回环
        return json.load(response)


def fetch_devices(base_url: str) -> dict[str, Any]:
    base = _ensure_loopback(base_url)
    return fetch_json(f"{base}/devices")


def fetch_observations(base_url: str, *, page_limit: int = 100) -> list[dict[str, Any]]:
    base = _ensure_loopback(base_url)
    after = 0
    rows: list[dict[str, Any]] = []
    seen_cursors: set[int] = set()
    while True:
        page = fetch_json(f"{base}/observations?after={after}&limit={page_limit}")
        items = page.get("items", [])
        rows.extend(items)
        cursor = int(page.get("cursor", after))
        if not items or cursor == after or cursor in seen_cursors:
            break
        seen_cursors.add(cursor)
        after = cursor
    return rows


def post_intent(
    base_url: str,
    *,
    device: str,
    action: str,
    intent_id: str | None = None,
    timeout: float = 4.0,
) -> dict[str, Any]:
    base = _ensure_loopback(base_url)
    intent_id = intent_id or uuid.uuid4().hex
    body = json.dumps({"device": device, "id": intent_id, "action": action}).encode("utf-8")
    request = Request(
        f"{base}/intents",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:  # noqa: S310 - 已限制回环
        result = json.load(response)
        result["status"] = response.status
        return result
