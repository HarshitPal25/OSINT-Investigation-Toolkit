"""Offline tests for HttpClient: retries, size caps, rate limit, cache, and SSRF guard."""

from __future__ import annotations

import socket
from pathlib import Path

import httpx
import pytest
import respx

from osint_toolkit.config import Settings
from osint_toolkit.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    HttpClient,
    ResponseTooLargeError,
    SSRFError,
)


def _public_resolver(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def _make_client(
    *,
    max_retries: int = 2,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    min_interval: float = 0.0,
    cache_dir: Path | None = None,
    use_cache: bool = False,
    cache_ttl: float = 3600.0,
    allow_private: bool = False,
    max_redirects: int = 3,
    resolver=None,
    time_fn=None,
    cache_time_fn=None,
    sleep_fn=None,
    settings: Settings | None = None,
) -> HttpClient:
    kwargs: dict[str, object] = {
        "settings": settings or Settings(_env_file=None),
        "max_retries": max_retries,
        "max_response_bytes": max_response_bytes,
        "min_interval": min_interval,
        "cache_dir": cache_dir,
        "use_cache": use_cache,
        "cache_ttl": cache_ttl,
        "allow_private": allow_private,
        "max_redirects": max_redirects,
        "resolver": resolver or _public_resolver,
        "sleep_fn": sleep_fn or (lambda _: None),
    }
    if time_fn is not None:
        kwargs["time_fn"] = time_fn
    if cache_time_fn is not None:
        kwargs["cache_time_fn"] = cache_time_fn
    return HttpClient(**kwargs)  # type: ignore[arg-type]


def test_retry_on_503_then_succeed() -> None:
    """HttpClient retries on 503 and returns the subsequent 200 response."""
    url = "https://api.example.test/data"
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(
            side_effect=[
                httpx.Response(503, text="unavailable"),
                httpx.Response(200, json={"ok": True}),
            ]
        )
        with _make_client() as client:
            response = client.get(url)

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert route.call_count == 2


def test_gives_up_after_retry_limit_on_503() -> None:
    """HttpClient stops after 1 initial attempt + 2 retries (3 total) and raises."""
    url = "https://api.example.test/always-503"
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(return_value=httpx.Response(503, text="down"))
        with _make_client(max_retries=2) as client:
            with pytest.raises(httpx.HTTPStatusError) as exc_info:
                client.get(url)

    assert exc_info.value.response.status_code == 503
    assert route.call_count == 3


def test_retry_on_timeout_and_give_up() -> None:
    """HttpClient retries timeouts up to max_retries then re-raises TimeoutException."""
    url = "https://api.example.test/slow"
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(side_effect=httpx.ReadTimeout("timed out"))
        with _make_client(max_retries=2) as client:
            with pytest.raises(httpx.ReadTimeout):
                client.get(url)

    assert route.call_count == 3


def test_retry_on_429_respects_retry_after() -> None:
    """429 triggers retry and uses numeric Retry-After header when present."""
    url = "https://api.example.test/ratelimited"
    sleeps: list[float] = []
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(
            side_effect=[
                httpx.Response(429, headers={"Retry-After": "3"}),
                httpx.Response(200, text="ok"),
            ]
        )
        with _make_client(sleep_fn=sleeps.append) as client:
            response = client.get(url)

    assert response.status_code == 200
    assert route.call_count == 2
    assert sleeps == [3.0]


def test_404_is_not_retried_and_returns_response() -> None:
    """Non-429 4xx responses (such as InternetDB 404) are returned without retrying."""
    url = "https://api.example.test/missing"
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(return_value=httpx.Response(404, text="not found"))
        with _make_client() as client:
            response = client.get(url)

    assert response.status_code == 404
    assert route.call_count == 1


def test_configured_user_agent_and_defaults() -> None:
    """Every request carries the configured User-Agent and Phase 1 default limits."""
    url = "https://api.example.test/ua"
    settings = Settings(_env_file=None, user_agent="custom-osint/0.1 (+https://example.test)")
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(return_value=httpx.Response(200, text="ok"))
        with _make_client(settings=settings) as client:
            assert client.timeout == 10.0
            assert client.max_retries == 2
            assert client.max_response_bytes == 5 * 1024 * 1024
            client.get(url)

    sent_ua = route.calls[0].request.headers["user-agent"]
    assert sent_ua == "custom-osint/0.1 (+https://example.test)"


def test_size_cap_rejects_large_content_length_and_large_body() -> None:
    """Responses exceeding max_response_bytes raise ResponseTooLargeError."""
    url_header = "https://api.example.test/big-header"
    url_stream = "https://api.example.test/big-stream"
    url_exact = "https://api.example.test/exact"

    with respx.mock(assert_all_called=True) as mock:
        mock.get(url_header).mock(
            return_value=httpx.Response(
                200,
                headers={"Content-Length": str(DEFAULT_MAX_RESPONSE_BYTES + 1)},
                content=b"small",
            )
        )
        mock.get(url_stream).mock(
            return_value=httpx.Response(200, content=b"x" * 1025)
        )
        mock.get(url_exact).mock(
            return_value=httpx.Response(200, content=b"x" * 1024)
        )

        with _make_client() as default_client:
            with pytest.raises(ResponseTooLargeError):
                default_client.get(url_header)

        with _make_client(max_response_bytes=1024) as small_cap_client:
            with pytest.raises(ResponseTooLargeError):
                small_cap_client.get(url_stream)
            ok_resp = small_cap_client.get(url_exact)
            assert len(ok_resp.content) == 1024


def test_rate_limit_enforces_min_interval_per_host() -> None:
    """Requests to the same host wait at least min_interval; other hosts do not."""
    now = 100.0
    sleeps: list[float] = []

    def fake_time() -> float:
        return now

    def fake_sleep(seconds: float) -> None:
        nonlocal now
        sleeps.append(seconds)
        now += seconds

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://host-a.example.test/1").mock(return_value=httpx.Response(200))
        mock.get("https://host-a.example.test/2").mock(return_value=httpx.Response(200))
        mock.get("https://host-b.example.test/1").mock(return_value=httpx.Response(200))

        with _make_client(
            min_interval=0.5,
            time_fn=fake_time,
            sleep_fn=fake_sleep,
        ) as client:
            client.get("https://host-a.example.test/1")
            client.get("https://host-b.example.test/1")
            client.get("https://host-a.example.test/2")

    assert sleeps == [pytest.approx(0.5)]


def test_disk_cache_hits_and_expires(tmp_path: Path) -> None:
    """GET 2xx responses are cached on disk and expire after cache_ttl."""
    url = "https://api.example.test/cached"
    wall_time = 1_700_000_000.0

    def fake_wall_time() -> float:
        return wall_time

    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(
            side_effect=[
                httpx.Response(200, json={"visit": 1}),
                httpx.Response(200, json={"visit": 2}),
            ]
        )

        with _make_client(
            cache_dir=tmp_path,
            cache_ttl=3600.0,
            cache_time_fn=fake_wall_time,
        ) as client:
            first = client.get(url)
            second = client.get(url)
            assert first.json() == {"visit": 1}
            assert second.json() == {"visit": 1}
            assert route.call_count == 1

            wall_time += 3600.0
            third = client.get(url)
            assert third.json() == {"visit": 2}
            assert route.call_count == 2


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/admin",
        "http://[::1]/admin",
        "http://localhost/admin",
        "http://sub.localhost/admin",
        "http://10.0.0.5/internal",
        "http://172.16.10.2/internal",
        "http://192.168.1.10/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]/link-local",
        "http://[::ffff:127.0.0.1]/mapped",
        "http://0.0.0.0/unspecified",
        "file:///etc/passwd",
        "ftp://example.com/resource",
    ],
)
def test_ssrf_guard_blocks_private_and_unsafe_urls(blocked_url: str) -> None:
    """SSRF guard refuses private/loopback/link-local targets and non-HTTP schemes."""
    with respx.mock:
        with _make_client(allow_private=False) as client:
            with pytest.raises(SSRFError):
                client.get(blocked_url)


def test_ssrf_guard_blocks_hostname_resolving_to_private_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hostnames whose DNS answer contains a private IP are refused before connecting."""

    def fake_getaddrinfo(
        host: str, port: int, type: int = 0
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.10.0.1", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with respx.mock:
        client = HttpClient(
            settings=Settings(_env_file=None),
            min_interval=0.0,
            sleep_fn=lambda _: None,
        )
        try:
            with pytest.raises(SSRFError):
                client.get("https://rebind.example.test/")
        finally:
            client.close()


def test_ssrf_guard_blocks_redirect_to_private_address() -> None:
    """A public target redirecting to a private/metadata IP is refused on the redirect hop."""
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://public.example.test/").mock(
            return_value=httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        )
        with _make_client(allow_private=False) as client:
            with pytest.raises(SSRFError):
                client.get("https://public.example.test/")


def test_allow_private_permits_private_addresses() -> None:
    """When allow_private=True, private IP requests proceed normally."""
    url = "http://127.0.0.1:8080/health"
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(return_value=httpx.Response(200, text="healthy"))
        with _make_client(allow_private=True) as client:
            response = client.get(url)

    assert response.status_code == 200
    assert response.text == "healthy"


def test_redirect_limit_is_enforced() -> None:
    """Exceeding max_redirects raises httpx.TooManyRedirects."""
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://a.example.test/0").mock(
            return_value=httpx.Response(302, headers={"Location": "https://a.example.test/1"})
        )
        mock.get("https://a.example.test/1").mock(
            return_value=httpx.Response(302, headers={"Location": "https://a.example.test/2"})
        )
        mock.get("https://a.example.test/2").mock(
            return_value=httpx.Response(302, headers={"Location": "https://a.example.test/3"})
        )
        mock.get("https://a.example.test/3").mock(
            return_value=httpx.Response(302, headers={"Location": "https://a.example.test/4"})
        )

        with _make_client(max_redirects=3) as client:
            with pytest.raises(httpx.TooManyRedirects):
                client.get("https://a.example.test/0")
