"""Outbound HTTP pool slots must survive caller cancellation (0.1.6).

httpcore 1.0.9 (the current release; also seen with httpx 0.28.1 + anyio 4.16) can strand a
connection-pool slot when a caller's cancellation lands at the wrong instant inside a request. The
guard's client is long-lived and is used inside the request on every API-key validation and every
server-mode permission check, and starlette's BaseHTTPMiddleware cancels the endpoint whenever the
client disconnects. Enough of those and the pool is full of dead slots: every auth call raises
httpx.PoolTimeout (fail-closed 401/503) until the process restarts.

These tests pin DETERMINISTIC properties of the fix only. That the raw client strands slots is
timing-dependent, so it is deliberately not asserted (a flaky test is a defect). What IS
deterministic about the raw client, and used as the counterfactual: a cancel mid-request tears the
connection down (the next request needs a new TCP connection), while the safe client lets the request
finish and reuses the connection.

FIX tests fail against 0.1.5's client.py; GUARD tests pin behaviour that must not change and pass on
both.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import pathlib
import random
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from structlog.testing import capture_logs

import ab0t_auth.client as client_module
from ab0t_auth import CancellationSafeAsyncClient as ExportedClient
from ab0t_auth import pool_stats as exported_pool_stats
from ab0t_auth.client import create_http_client
from ab0t_auth.guard import AuthGuard
from ab0t_auth.http import CancellationSafeAsyncClient, pool_stats

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src" / "ab0t_auth"


# ---------------------------------------------------------------- local server
class _Server:
    """A keep-alive HTTP/1.1 server on 127.0.0.1 that counts TCP connections and answered requests.
    `/ms/<n>` answers after n milliseconds; anything else answers at once."""

    def __init__(self) -> None:
        self.accepts = 0
        self.answered = 0
        self._server: asyncio.AbstractServer | None = None
        self.base = ""

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.accepts += 1
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                path = head.split(b" ", 2)[1].decode()
                if path.startswith("/ms/"):
                    await asyncio.sleep(int(path.split("/")[2]) / 1000)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                await writer.drain()
                self.answered += 1
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    async def __aenter__(self) -> _Server:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._server is not None
        self._server.close()


async def _drain(client: httpx.AsyncClient, limit: float = 120.0) -> None:
    """Wait until no request is left in the pool (shielded requests finishing after their caller left).

    Returns as soon as the pool is empty, so the ceiling costs nothing on a healthy machine; it is
    generous because every cancelled request still completes, and on a loaded CI box that backlog
    drains slowly (measured: ~12 requests/s at load average 14 on 2 CPUs). A wedged pool never
    empties and still fails the assertions that follow."""
    deadline = time.monotonic() + limit
    while client._transport._pool._requests and time.monotonic() < deadline:  # type: ignore[attr-defined]
        await asyncio.sleep(0.05)


# ================================================================ FIX tests (fail on 0.1.5)
def test_create_http_client_returns_the_cancellation_safe_client() -> None:
    client = create_http_client()
    assert isinstance(client, CancellationSafeAsyncClient)
    assert ExportedClient is CancellationSafeAsyncClient
    assert exported_pool_stats is pool_stats


def test_pool_wait_is_short_and_every_other_default_is_unchanged() -> None:
    client = create_http_client()
    assert client.timeout.pool == 5.0, "pool wait used to be the full 30 s"
    assert getattr(client_module, "DEFAULT_POOL_TIMEOUT", None) == 5.0
    assert (client.timeout.connect, client.timeout.read, client.timeout.write) == (30.0, 30.0, 30.0)
    pool = client._transport._pool  # type: ignore[attr-defined]
    assert pool._max_connections == 100
    assert pool._max_keepalive_connections == 10
    assert pool._http2 is True


def test_pool_timeout_is_configurable_and_never_longer_than_timeout() -> None:
    assert create_http_client(pool_timeout=1.5).timeout.pool == 1.5
    short = create_http_client(timeout=2.0)
    assert short.timeout.pool == 2.0, "a pool wait must never exceed the caller's own timeout"
    assert short.timeout.read == 2.0


async def test_cancelled_caller_returns_at_once_and_the_request_keeps_its_connection() -> None:
    async with _Server() as server:
        client = create_http_client(max_connections=1)
        try:
            task = asyncio.create_task(client.get(f"{server.base}/ms/300"))
            await asyncio.sleep(0.05)
            started = time.monotonic()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert time.monotonic() - started < 0.2, "the caller must not wait for the shielded request"
            await _drain(client)
            assert pool_stats(client)["busy_connections"] == 0
            assert (await client.get(f"{server.base}/fast")).status_code == 200
            # The cancelled request completed upstream and its connection went back to the pool.
            # A raw httpx.AsyncClient tears the connection down on the cancel (accepts == 2).
            assert server.answered == 2
            assert server.accepts == 1, f"the cancel tore the pooled connection down ({server.accepts} TCP connections)"
        finally:
            await client.aclose()


async def test_cancel_storm_strands_no_slot_and_never_churns_connections() -> None:
    async with _Server() as server:
        client = create_http_client(max_connections=2, max_keepalive_connections=2)
        rnd = random.Random(20261113)

        async def one() -> None:
            task = asyncio.create_task(client.get(f"{server.base}/ms/{rnd.randint(2, 30)}"))
            await asyncio.sleep(rnd.uniform(0, 0.04))
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task

        try:
            for _ in range(10):
                await asyncio.gather(*[one() for _ in range(12)])
            await _drain(client)
            stats = pool_stats(client)
            assert stats["requests_in_pool"] == 0, stats
            assert stats["busy_connections"] == 0, f"stranded slots: {stats}"
            assert server.accepts <= 2, f"cancels tore {server.accepts} connections down (pool of 2)"
            response = await client.get(f"{server.base}/fast", timeout=httpx.Timeout(5.0, pool=1.0))
            assert response.status_code == 200
        finally:
            await client.aclose()


async def test_an_exhausted_pool_fails_fast_and_says_so() -> None:
    async with _Server() as server:
        client = create_http_client(max_connections=1, pool_timeout=0.3)
        try:
            holder = asyncio.create_task(client.get(f"{server.base}/ms/1500"))
            await asyncio.sleep(0.1)
            started = time.monotonic()
            with capture_logs() as logs, pytest.raises(httpx.PoolTimeout):
                await client.get(f"{server.base}/fast")
            assert time.monotonic() - started < 1.0, "waited the full request timeout for a pool slot"
            events = [e for e in logs if e.get("event") == "http_pool_exhausted"]
            assert events and events[0]["pool"] == "ab0t_auth" and events[0]["busy_connections"] == 1
            assert (await holder).status_code == 200
        finally:
            await client.aclose()


async def test_the_guard_holds_the_cancellation_safe_client() -> None:
    guard = AuthGuard(auth_url="https://auth.example.invalid")
    await guard.initialize()
    try:
        assert isinstance(guard._http_client, CancellationSafeAsyncClient)
        assert guard._http_client.timeout.pool == 5.0
    finally:
        await guard.shutdown()


LONG_LIVED_PLAIN_CLIENT = re.compile(r"httpx\.AsyncClient\(")


def test_the_sdk_builds_clients_only_through_the_safe_class() -> None:
    """Tripwire: every client the SDK builds itself must be a CancellationSafeAsyncClient (via
    create_http_client). A bare `httpx.AsyncClient(` anywhere else in the package is a new pool that
    can strand slots."""
    offenders = []
    for path in SRC_DIR.rglob("*.py"):
        if path.name == "http.py" or "__pycache__" in path.parts:
            continue
        text = path.read_text(errors="replace")
        for match in LONG_LIVED_PLAIN_CLIENT.finditer(text):
            offenders.append(f"{path.relative_to(SRC_DIR.parent)}:{text[: match.start()].count(chr(10)) + 1}")
    assert not offenders, "plain httpx.AsyncClient (use ab0t_auth.client.create_http_client):\n  " + "\n  ".join(offenders)


# ================================================================ GUARD tests (pass on 0.1.5 and 0.1.6)
def test_factory_stays_backward_compatible() -> None:
    client = create_http_client(timeout=10.0, max_keepalive_connections=5, max_connections=50)
    assert isinstance(client, httpx.AsyncClient), "callers type-check against httpx.AsyncClient"
    params = inspect.signature(create_http_client).parameters
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in params.values())
    assert [params[n].default for n in ("timeout", "max_keepalive_connections", "max_connections")] == [30.0, 10, 100]


async def test_streaming_sends_pass_through_unshielded() -> None:
    async with _Server() as server:
        client = create_http_client()
        try:
            async with client.stream("GET", f"{server.base}/fast") as response:
                assert response.status_code == 200
                assert await response.aread() == b"ok"
        finally:
            await client.aclose()


def test_the_sync_flask_pattern_still_works() -> None:
    """The Flask extension builds a client per call and drives it with loop.run_until_complete."""

    class _Ok(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args: object) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    loop = asyncio.new_event_loop()
    try:
        client = create_http_client()
        response = loop.run_until_complete(client.get(f"http://127.0.0.1:{httpd.server_port}/"))
        loop.run_until_complete(client.aclose())
        assert response.status_code == 200 and response.text == "ok"
    finally:
        loop.close()
        httpd.shutdown()
        httpd.server_close()
