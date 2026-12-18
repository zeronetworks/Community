"""Tests for the request-throttling behaviour of the Zero Networks API client.

The platform never rate-limits, so the client paces itself: each concurrency slot is
held for ``request_delay`` seconds after a request completes. These tests check the
validation and that the pause is applied (or skipped when the delay is zero) without
making any network calls.

Run with:  uv run pytest -q
"""

import asyncio

import pytest

import blast_radius.zn_client as zn_client
from blast_radius.zn_client import DEFAULT_REQUEST_DELAY, ZnClient


def test_negative_request_delay_is_rejected():
    with pytest.raises(ValueError):
        ZnClient("https://example.invalid/api/v1/", "key", request_delay=-0.1)


def test_get_sleeps_for_request_delay(monkeypatch):
    sleeps: list[float] = []

    async def fake_request_json(self, method, path, **_kwargs):
        return {}

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(ZnClient, "request_json", fake_request_json)
    monkeypatch.setattr(zn_client.asyncio, "sleep", fake_sleep)

    client = ZnClient("https://example.invalid/api/v1/", "key", request_delay=0.25)
    try:
        result = asyncio.run(client.get("x"))
    finally:
        asyncio.run(client.aclose())

    assert result == {}
    assert sleeps == [0.25]


def test_get_skips_sleep_when_delay_is_zero(monkeypatch):
    sleeps: list[float] = []

    async def fake_request_json(self, method, path, **_kwargs):
        return {}

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(ZnClient, "request_json", fake_request_json)
    monkeypatch.setattr(zn_client.asyncio, "sleep", fake_sleep)

    client = ZnClient("https://example.invalid/api/v1/", "key", request_delay=0)
    try:
        asyncio.run(client.get("x"))
    finally:
        asyncio.run(client.aclose())

    assert sleeps == []


def test_default_request_delay_is_applied():
    client = ZnClient("https://example.invalid/api/v1/", "key")
    try:
        assert client.request_delay == DEFAULT_REQUEST_DELAY
    finally:
        asyncio.run(client.aclose())


def _jwt(payload: dict) -> str:
    import base64
    import json

    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"h.{body}.s"


def test_env_name_comes_from_token(tmp_path, monkeypatch):
    from blast_radius.zn_client import build_client

    for var in ("ZN_API_KEY", "ZN_BASE_URL", "ZN_ENV_ID", "ZN_ENV_NAME"):
        monkeypatch.delenv(var, raising=False)
    env = tmp_path / ".env"
    env.write_text(f'ZN_API_KEY="{_jwt({"e_name": "Acme Corp"})}"\n')
    _, name = build_client(tmp_path, 10, env_file=env)
    assert name == "Acme_Corp"


def test_env_name_override_wins_and_allows_tokens_without_e_name(tmp_path, monkeypatch):
    from blast_radius.zn_client import build_client

    for var in ("ZN_API_KEY", "ZN_BASE_URL", "ZN_ENV_ID", "ZN_ENV_NAME"):
        monkeypatch.delenv(var, raising=False)
    env = tmp_path / ".env"
    env.write_text(f'ZN_API_KEY="{_jwt({"sub": "x"})}"\nZN_ENV_NAME="Globex / Prod"\n')
    _, name = build_client(tmp_path, 10, env_file=env)
    assert name == "Globex___Prod"
