"""Async HTTP client for the Zero Networks public API.

Wraps the handful of conventions the ZN portal API expects so the rest of the tool
never has to think about them:

  * ``Authorization`` carries the raw API key/JWT -- there is NO ``Bearer`` prefix.
  * An optional ``zn-env-id`` header targets one customer environment when an MSP
    key spans several.
  * Two different pagination styles coexist: offset-based (``_offset``/``nextOffset``,
    used by the rules endpoints) and cursor-based (``_cursor``/``nextCursor``, used by
    ``/assets`` and ``/groups``).
  * ``_limit`` is capped at 400 server-side.

Only endpoints documented in the public OpenAPI spec are used anywhere in this tool.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import random
import re
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Sequence, TypeVar

import httpx
from dotenv import load_dotenv

DEFAULT_BASE_URL = "https://portal.zeronetworks.com"
DEFAULT_BATCH_SIZE = 10

# Seconds each concurrency slot is held after a request completes. The Zero Networks
# platform does not rate-limit clients (it never returns 429), so this pause is purely
# proactive throttling: with DEFAULT_BATCH_SIZE it caps throughput at roughly
# batch_size / request_delay requests per second (about 100/s at the defaults).
DEFAULT_REQUEST_DELAY = 0.1

# Server-side maximum for the _limit query parameter.
MAX_PAGE_SIZE = 400

# Retry policy for transient failures (rate limiting and server errors).
MAX_RETRIES = 4
RETRY_STATUSES = {429, 500, 502, 503, 504}
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_MAX_SECONDS = 30.0

log = logging.getLogger("zn.client")

T = TypeVar("T")


class ZnApiError(RuntimeError):
    """Raised when the API returns an unrecoverable error for a request."""


def decode_env_name(api_key: str) -> str:
    """Return the ``e_name`` claim from the API key's JWT payload.

    The environment's display name is used for the on-disk cache directory, so a
    single checkout can hold snapshots for several customers without collision.
    The signature is deliberately not verified -- we are reading our own key to
    label a folder, not making a trust decision.
    """
    parts = api_key.split(".")
    if len(parts) != 3:
        raise ZnApiError("ZN_API_KEY does not look like a JWT (expected 3 dot-separated parts)")

    # JWT uses base64url without padding; restore it before decoding.
    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (ValueError, binascii.Error) as exc:
        raise ZnApiError(f"Failed to decode ZN_API_KEY payload: {exc}") from exc

    env_name = payload.get("e_name")
    if not env_name:
        raise ZnApiError("ZN_API_KEY payload has no 'e_name' claim")

    return safe_env_name(env_name)


def safe_env_name(name: object) -> str:
    """Constrain an environment name to characters safe in a path segment on every platform."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(name))


class ZnClient:
    """Thin async wrapper over the Zero Networks REST API.

    Concurrency is bounded by ``batch_size`` in two places that must agree: the
    semaphore guarding :meth:`get` and the httpx connection pool limits. If the
    pool were smaller than the semaphore, requests would queue invisibly inside
    httpx and the progress logging would misreport how much work is in flight.

    The platform never rate-limits, so ``request_delay`` is client-side throttling:
    each slot is held for that many seconds after every request, which caps the
    request rate at roughly ``batch_size / request_delay`` per second. Set it to 0
    to disable the pause.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        extra_headers: dict[str, str] | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        timeout: float = 60.0,
        request_delay: float = DEFAULT_REQUEST_DELAY,
    ) -> None:
        if request_delay < 0:
            raise ValueError("request_delay must be zero or positive")
        headers = {"Authorization": api_key, **(extra_headers or {})}
        limits = httpx.Limits(
            max_connections=batch_size,
            max_keepalive_connections=batch_size,
        )
        self._client = httpx.AsyncClient(
            base_url=base_url, headers=headers, timeout=timeout, limits=limits
        )
        self._semaphore = asyncio.Semaphore(batch_size)
        self.batch_size = batch_size
        self.request_delay = request_delay

    async def __aenter__(self) -> "ZnClient":
        return self

    async def __aexit__(self, *_exc_info: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    # ---------------------------------------------------------------- requests

    async def request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        allow_missing: bool = False,
    ) -> dict[str, Any] | None:
        """Issue one request and return the decoded JSON body.

        Retries on rate limiting and server errors with exponential backoff plus
        jitter. A 401 is fatal and exits immediately -- every subsequent call would
        fail identically, so failing fast gives the user a single clear message
        instead of thousands of stack traces.

        With ``allow_missing``, a 403/404 returns ``None`` rather than raising. Some
        per-asset endpoints (listening ports on an asset whose agent never reported,
        for instance) legitimately 404, and one missing asset should not abort a run
        covering thousands.
        """
        last_error: str = ""

        for attempt in range(MAX_RETRIES + 1):
            try:
                response = await self._client.request(
                    method, path, params=params, json=json_body
                )
            except httpx.RequestError as exc:
                # Connection-level failure (DNS, TLS, timeout): retryable.
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt >= MAX_RETRIES:
                    break
                await self._sleep_for_retry(attempt, None)
                continue

            if response.status_code == 401:
                log.error(
                    "Authentication failed (401) - check ZN_API_KEY (and ZN_ENV_ID, if set) in .env"
                )
                sys.exit(1)

            if allow_missing and response.status_code in (403, 404):
                log.debug("%s %s -> HTTP %d (treated as absent)", method, path, response.status_code)
                return None

            if response.status_code in RETRY_STATUSES:
                last_error = f"HTTP {response.status_code}"
                if attempt >= MAX_RETRIES:
                    break
                await self._sleep_for_retry(attempt, response.headers.get("Retry-After"))
                continue

            if response.status_code >= 400:
                raise ZnApiError(
                    f"{method} {path} failed: HTTP {response.status_code} {response.text[:500]}"
                )

            if not response.content:
                return {}
            return response.json()

        raise ZnApiError(f"{method} {path} failed after {MAX_RETRIES} retries ({last_error})")

    @staticmethod
    async def _sleep_for_retry(attempt: int, retry_after: str | None) -> None:
        """Honour Retry-After when the server sends it, else exponential backoff."""
        if retry_after:
            try:
                delay = float(retry_after)
            except ValueError:
                delay = BACKOFF_BASE_SECONDS * (2 ** attempt)
        else:
            delay = BACKOFF_BASE_SECONDS * (2 ** attempt)
        # Jitter avoids a thundering herd when many concurrent requests are throttled together.
        delay = min(delay, BACKOFF_MAX_SECONDS) * (0.5 + random.random() / 2)
        log.debug("Retrying in %.1fs (attempt %d)", delay, attempt + 1)
        await asyncio.sleep(delay)

    async def get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        allow_missing: bool = False,
    ) -> dict[str, Any] | None:
        """GET a single resource, bounded by the shared concurrency semaphore.

        The slot stays held for ``request_delay`` seconds after the response arrives,
        so concurrent callers are throttled to about ``batch_size / request_delay``
        requests per second. The pause is client-side only; the server never asks for it.
        """
        async with self._semaphore:
            result = await self.request_json(
                "GET", path, params=params, allow_missing=allow_missing
            )
            if self.request_delay:
                await asyncio.sleep(self.request_delay)
            return result

    # ------------------------------------------------------------- pagination

    async def get_all_offset(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        page_size: int = MAX_PAGE_SIZE,
    ) -> list[dict[str, Any]]:
        """Collect every item from an offset-paginated endpoint.

        Several endpoints (notably /protection/rules/*) always return
        ``nextOffset: null`` even when more rows exist, so advancing on that field
        alone silently truncates at one page. Instead: keep requesting while a full
        page comes back, and cross-check the total against ``count`` when the server
        reports one.
        """
        items: list[dict[str, Any]] = []
        offset = 0
        reported_count: int | None = None

        while True:
            page_params = {
                **(params or {}),
                "_limit": page_size,
                "_offset": offset,
                "with_count": "true",
            }
            data = await self.get(path, page_params) or {}
            page = data.get("items") or []
            items.extend(page)

            if reported_count is None and isinstance(data.get("count"), int):
                reported_count = data["count"]

            # A short page means the end of the data, whatever nextOffset claims.
            if len(page) < page_size:
                break

            next_offset = data.get("nextOffset")
            offset = next_offset if isinstance(next_offset, int) and next_offset > offset \
                else offset + len(page)

            if reported_count is not None and offset >= reported_count:
                break

        if reported_count is not None and len(items) < reported_count:
            # Loud rather than silent: a short read here means missing rules, which
            # would show up as false "blocked" verdicts.
            log.warning(
                "%s returned %d of %d reported items - results may be incomplete",
                path, len(items), reported_count,
            )

        return items

    async def get_all_cursor(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        page_size: int = MAX_PAGE_SIZE,
    ) -> list[dict[str, Any]]:
        """Collect every item from a cursor-paginated endpoint (``/assets``, ``/groups``).

        Falls back to offset pagination when the endpoint returns ``nextOffset`` but no
        ``nextCursor`` -- a few list endpoints accept ``_cursor`` yet answer with offsets.
        """
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        offset = 0
        use_offset = False

        while True:
            page_params: dict[str, Any] = {**(params or {}), "_limit": page_size, "with_count": "true"}
            if use_offset:
                page_params["_offset"] = offset
            elif cursor:
                page_params["_cursor"] = cursor

            data = await self.get(path, page_params) or {}
            page = data.get("items") or []
            items.extend(page)
            if not page:
                break

            next_cursor = data.get("nextCursor")
            if next_cursor:
                cursor = next_cursor
                continue

            next_offset = data.get("nextOffset")
            if next_offset is not None and next_offset > offset:
                use_offset = True
                offset = next_offset
                continue

            break

        return items

    # ------------------------------------------------------------- concurrency

    async def gather(
        self,
        items: Sequence[T],
        worker: Callable[[T], Awaitable[Any]],
        *,
        progress_label: str | None = None,
    ) -> list[Any]:
        """Run ``worker`` over ``items`` concurrently, preserving input order.

        Concurrency is already bounded by the semaphore inside :meth:`get`, so the
        workers are simply gathered. ``progress_label`` emits a periodic INFO line --
        progress, not per-request chatter, which belongs at DEBUG under --verbose.
        """
        total = len(items)
        if total == 0:
            return []

        completed = 0
        lock = asyncio.Lock()
        # Report ~20 times over the run, but no more often than every 50 items.
        step = max(50, total // 20)

        async def run(item: T) -> Any:
            nonlocal completed
            try:
                return await worker(item)
            finally:
                if progress_label:
                    async with lock:
                        completed += 1
                        if completed % step == 0 or completed == total:
                            log.info("%s: %d/%d", progress_label, completed, total)

        return await asyncio.gather(*(run(item) for item in items))


def build_client(
    script_dir: Path,
    batch_size: int = DEFAULT_BATCH_SIZE,
    env_file: Path | None = None,
    request_delay: float = DEFAULT_REQUEST_DELAY,
) -> tuple[ZnClient, str]:
    """Load a ``.env`` file and construct a client plus environment name.

    ``env_file`` defaults to ``.env`` beside the script; pass a different path (e.g.
    via ``--envFile``) to load a different set of credentials.

    Returns ``(client, environment_name)``. Exits with a clear message rather than a
    traceback when configuration is missing -- this is the first thing a new user hits.
    """
    env_path = env_file if env_file is not None else script_dir / ".env"
    if env_file is not None and not env_path.is_file():
        log.error("Env file not found: %s", env_path)
        sys.exit(1)
    load_dotenv(env_path, override=True)

    api_key = os.environ.get("ZN_API_KEY", "").strip()
    if not api_key:
        log.error("ZN_API_KEY is not set. Copy .env.example to .env and set your API key.")
        sys.exit(1)

    # ZN_ENV_NAME overrides the token's e_name claim, for tokens that don't carry one.
    env_name_override = os.environ.get("ZN_ENV_NAME", "").strip()
    if env_name_override:
        env_name = safe_env_name(env_name_override)
    else:
        try:
            env_name = decode_env_name(api_key)
        except ZnApiError as exc:
            log.error("%s (set ZN_ENV_NAME in .env to name the environment instead)", exc)
            sys.exit(1)

    base_url = os.environ.get("ZN_BASE_URL", "").strip() or DEFAULT_BASE_URL
    api_base_url = base_url.rstrip("/") + "/api/v1/"

    extra_headers: dict[str, str] = {}
    zn_env_id = os.environ.get("ZN_ENV_ID", "").strip()
    if zn_env_id:
        # MSP keys can span environments; this header pins requests to one of them.
        extra_headers["zn-env-id"] = zn_env_id
        log.debug("Targeting environment via zn-env-id header")

    client = ZnClient(
        api_base_url, api_key, extra_headers, batch_size, request_delay=request_delay
    )
    return client, env_name


def configure_logging(verbose: bool) -> None:
    """Set up logging so INFO tells the story and --verbose adds the mechanics.

    The httpx logger is noisy at INFO (one line per request), so it is raised to
    WARNING unless the user asked for verbose output.
    """
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.DEBUG if verbose else logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
