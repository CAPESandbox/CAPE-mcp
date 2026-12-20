"""Unit tests for CAPE-mcp submission tools (tunnel resolution and path containment)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

from cape_mcp import server


class _DummyResponse:
    status_code = 200

    def __init__(self, payload: Dict[str, Any]) -> None:
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self) -> Dict[str, Any]:
        return self._payload


@pytest.mark.parametrize(
    ("tool_fn", "expected_path"),
    [
        (server.submit_file, "/apiv2/tasks/create/file/"),
        (server.submit_static, "/apiv2/tasks/create/static/"),
    ],
)
def test_submit_uses_resolved_tunnel_url(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    tool_fn: Any,
    expected_path: str,
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZtest")

    monkeypatch.setattr(server, "ALLOWED_SUBMISSION_DIR", str(tmp_path))
    monkeypatch.setattr(server, "API_URL", "http://cape-remote.internal:8000/apiv2")

    resolved_calls: List[str] = []

    async def fake_resolve(url: str) -> str:
        resolved_calls.append(url)
        return "http://127.0.0.1:41234/apiv2"

    posted_urls: List[str] = []

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> _DummyResponse:
        posted_urls.append(url)
        return _DummyResponse({"error": False, "data": {"task_ids": [42]}})

    monkeypatch.setattr(server, "resolve_api_base_url", fake_resolve)
    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    res = json.loads(asyncio.run(tool_fn(str(sample))))
    assert res["error"] is False
    assert resolved_calls == ["http://cape-remote.internal:8000/apiv2"]
    assert posted_urls == [f"http://127.0.0.1:41234{expected_path}"]


@pytest.mark.parametrize("tool_fn", [server.submit_file, server.submit_static])
def test_submit_rejects_sibling_prefix_and_symlink_escape(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    tool_fn: Any,
) -> None:
    allowed = tmp_path / "samples"
    sibling = tmp_path / "samples_evil"
    allowed.mkdir()
    sibling.mkdir()

    outside_file = sibling / "evil.bin"
    outside_file.write_bytes(b"evil")
    symlink_escape = allowed / "link.bin"
    symlink_escape.symlink_to(outside_file)

    monkeypatch.setattr(server, "ALLOWED_SUBMISSION_DIR", str(allowed))

    for bad_path in (outside_file, symlink_escape):
        res = json.loads(asyncio.run(tool_fn(str(bad_path))))
        assert res["error"] is True
        assert "Security Violation" in res["message"]


@pytest.mark.parametrize("tool_fn", [server.submit_file, server.submit_static])
def test_submit_missing_file_inside_allowed_dir_returns_not_found(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    tool_fn: Any,
) -> None:
    monkeypatch.setattr(server, "ALLOWED_SUBMISSION_DIR", str(tmp_path))
    res = json.loads(asyncio.run(tool_fn(str(tmp_path / "missing.bin"))))
    assert res == {"error": True, "message": "File not found"}


@pytest.mark.parametrize("tool_fn", [server.submit_file, server.submit_static])
def test_submit_requires_token_when_auth_enabled(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    tool_fn: Any,
) -> None:
    monkeypatch.setenv("CAPE_API_TOKEN_REQUIRED", "true")
    monkeypatch.setattr(server, "API_TOKEN", "")
    monkeypatch.setattr(server, "ALLOWED_SUBMISSION_DIR", str(tmp_path))
    res = json.loads(asyncio.run(tool_fn(str(tmp_path / "sample.bin"))))
    assert res == {"error": True, "message": "Authentication required but no token provided."}
