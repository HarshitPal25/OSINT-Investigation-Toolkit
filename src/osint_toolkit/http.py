"""Shared synchronous HTTP client with retries, rate limiting, size caps, cache, and SSRF guard."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import socket
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Self
from urllib.parse import urljoin, urlsplit

import httpx
from tenacity import RetryCallState, Retrying, retry_if_exception, stop_after_attempt

from osint_toolkit.config import Settings, get_settings

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_MIN_INTERVAL = 0.5
DEFAULT_CACHE_TTL = 3600.0  # 1 hour
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
LOCALHOST_NAMES = frozenset({"localhost", "localhost."})

Resolver = Callable[[str, int], list[str]]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class HttpClientError(Exception):
    """Base exception raised by the shared HTTP client."""


class SSRFError(HttpClientError):
    """Raised when a URL fails SSRF validation (disallowed scheme or non-public target IP)."""


class ResponseTooLargeError(HttpClientError):
    """Raised when a response exceeds the configured byte limit."""


def default_cache_dir() -> Path:
    """Return the default on-disk HTTP cache directory."""
    return Path.home() / ".osint-toolkit" / "http_cache"


def _is_disallowed_ip(ip: IPAddress) -> bool:
    """Return True if the IP is loopback, private, link-local, or otherwise non-global."""
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_disallowed_ip(ip.ipv4_mapped)
    return False


def resolve_host_ips(host: str, port: int) -> list[str]:
    """Resolve a hostname to a deduplicated list of IP address strings."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        if raw_ip not in seen:
            seen.add(raw_ip)
            ips.append(raw_ip)
    return ips


def validate_url_ssrf(
    url: str,
    *,
    allow_private: bool = False,
    resolver: Resolver | None = None,
) -> None:
    """Validate a URL scheme and ensure resolved destination IPs are public unless allowed."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in DEFAULT_ALLOWED_SCHEMES:
        raise SSRFError(f"Unsupported URL scheme {parsed.scheme!r}; only http/https are allowed.")

    host = parsed.hostname
    if not host:
        raise SSRFError(f"URL {url!r} does not contain a hostname.")

    normalized_host = host.lower()
    if not allow_private and (
        normalized_host in LOCALHOST_NAMES or normalized_host.endswith(".localhost")
    ):
        raise SSRFError(f"Refused loopback hostname {host!r} for URL {url!r}.")

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not allow_private and _is_disallowed_ip(literal_ip):
            raise SSRFError(f"Refused non-public IP address {literal_ip} for URL {url!r}.")
        return

    if allow_private:
        return

    port = parsed.port or (443 if scheme == "https" else 80)
    resolve_fn = resolver or resolve_host_ips
    try:
        resolved_ips = resolve_fn(host, port)
    except OSError as exc:
        raise SSRFError(f"DNS resolution failed during SSRF check for {host!r}: {exc}") from exc

    if not resolved_ips:
        raise SSRFError(f"No IP addresses resolved for {host!r}.")

    for ip_str in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SSRFError(f"Invalid resolved IP {ip_str!r} for {host!r}.") from exc
        if _is_disallowed_ip(ip_obj):
            raise SSRFError(
                f"Refused URL {url!r}: host {host!r} resolved to non-public address {ip_obj}."
            )


def _should_retry_exception(exc: BaseException) -> bool:
    """Retry only transient timeouts, transport failures, 429, and 5xx HTTP responses."""
    if isinstance(exc, (httpx.TimeoutException, httpx.TransportError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or 500 <= status < 600
    return False


class HttpClient:
    """Shared synchronous wrapper around httpx.Client."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        timeout: float | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        cache_dir: Path | None = None,
        use_cache: bool = False,
        cache_ttl: float = DEFAULT_CACHE_TTL,
        allow_private: bool = False,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        backoff_base: float = 0.5,
        client: httpx.Client | None = None,
        resolver: Resolver | None = None,
        time_fn: Callable[[], float] = time.monotonic,
        cache_time_fn: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be > 0")
        if min_interval < 0:
            raise ValueError("min_interval must be >= 0")
        if cache_ttl <= 0:
            raise ValueError("cache_ttl must be > 0")
        if max_redirects < 0:
            raise ValueError("max_redirects must be >= 0")

        self.settings = settings or get_settings()
        self.timeout = timeout if timeout is not None else self.settings.http_timeout
        self.user_agent = self.settings.user_agent
        self.max_retries = max_retries
        self.max_response_bytes = max_response_bytes
        self.min_interval = min_interval
        self.cache_ttl = cache_ttl
        self.allow_private = allow_private
        self.max_redirects = max_redirects
        self.backoff_base = backoff_base
        self._resolver = resolver
        self._time_fn = time_fn
        self._cache_time_fn = cache_time_fn
        self._sleep_fn = sleep_fn

        if cache_dir is not None:
            self.cache_dir: Path | None = cache_dir
            self.cache_enabled = True
        elif use_cache:
            self.cache_dir = default_cache_dir()
            self.cache_enabled = True
        else:
            self.cache_dir = None
            self.cache_enabled = False

        self._owns_client = client is None
        self._client = client or httpx.Client(
            headers={"User-Agent": self.user_agent},
            timeout=self.timeout,
            follow_redirects=False,
        )

        self._rate_lock = threading.Lock()
        self._host_next_allowed: dict[str, float] = {}

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying httpx.Client if owned by this wrapper."""
        if self._owns_client:
            self._client.close()

    def validate_url(self, url: str) -> None:
        """Validate a URL against the configured SSRF guard."""
        validate_url_ssrf(url, allow_private=self.allow_private, resolver=self._resolver)

    def _respect_rate_limit(self, url: str) -> None:
        """Enforce a minimum interval between requests to the same host."""
        if self.min_interval <= 0:
            return
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            return

        with self._rate_lock:
            now = self._time_fn()
            next_allowed = self._host_next_allowed.get(host, now)
            delay = max(0.0, next_allowed - now)
            scheduled = max(now, next_allowed)
            self._host_next_allowed[host] = scheduled + self.min_interval

        if delay > 0:
            self._sleep_fn(delay)

    def _cache_path(self, cache_dir: Path, method: str, url: str) -> Path:
        digest = hashlib.sha256(f"{method.upper()}:{url}".encode()).hexdigest()
        return cache_dir / f"{digest}.json"

    def _read_cache(self, cache_dir: Path, method: str, url: str) -> httpx.Response | None:
        if method.upper() != "GET":
            return None
        path = self._cache_path(cache_dir, method, url)
        if not path.exists():
            return None

        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            cached_at = float(payload["cached_at"])
            if self._cache_time_fn() - cached_at >= self.cache_ttl:
                path.unlink(missing_ok=True)
                return None

            raw_body = base64.b64decode(payload["body_b64"].encode("ascii"))
            if len(raw_body) > self.max_response_bytes:
                path.unlink(missing_ok=True)
                return None

            headers = httpx.Headers(payload.get("headers", []))
            status_code = int(payload["status_code"])
            req_url = str(payload.get("url", url))
            req = httpx.Request(method.upper(), req_url)
            return httpx.Response(
                status_code=status_code,
                headers=headers,
                content=raw_body,
                request=req,
            )
        except (OSError, ValueError, KeyError, TypeError):
            path.unlink(missing_ok=True)
            return None

    def _write_cache(
        self, cache_dir: Path, method: str, url: str, response: httpx.Response
    ) -> None:
        if (
            method.upper() != "GET"
            or not (200 <= response.status_code < 300)
            or len(response.content) > self.max_response_bytes
        ):
            return

        path = self._cache_path(cache_dir, method, url)
        cache_dir.mkdir(parents=True, exist_ok=True)
        entry = {
            "cached_at": self._cache_time_fn(),
            "status_code": response.status_code,
            "url": str(response.url),
            "headers": list(response.headers.multi_items()),
            "body_b64": base64.b64encode(response.content).decode("ascii"),
        }
        tmp_path = cache_dir / f"{path.stem}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            tmp_path.write_text(json.dumps(entry), encoding="utf-8")
            os.replace(tmp_path, path)
        except OSError as exc:
            logger.debug("Failed to write HTTP cache entry %s: %s", path, exc)
            tmp_path.unlink(missing_ok=True)

    def _wait_for_retry(self, retry_state: RetryCallState) -> float:
        exc = retry_state.outcome.exception() if retry_state.outcome else None
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429:
            retry_after = exc.response.headers.get("retry-after")
            if retry_after is not None:
                try:
                    delay = float(retry_after)
                    if delay >= 0:
                        return min(delay, 30.0)
                except ValueError:
                    pass
        attempt = max(retry_state.attempt_number, 1)
        return min(float(self.backoff_base * (2 ** (attempt - 1))), 16.0)

    def _stream_single_hop(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        timeout: float,
        check_ssrf: bool,
        request_kwargs: dict[str, Any],
    ) -> httpx.Response:
        if check_ssrf:
            validate_url_ssrf(url, allow_private=self.allow_private, resolver=self._resolver)

        self._respect_rate_limit(url)

        req_headers = {"User-Agent": self.user_agent}
        if headers:
            req_headers.update(headers)

        with self._client.stream(
            method,
            url,
            headers=req_headers,
            timeout=timeout,
            follow_redirects=False,
            **request_kwargs,
        ) as streamed:
            raw_content_length = streamed.headers.get("content-length")
            if raw_content_length is not None:
                try:
                    declared_size = int(raw_content_length)
                except ValueError:
                    declared_size = None
                if declared_size is not None and declared_size > self.max_response_bytes:
                    raise ResponseTooLargeError(
                        f"Content-Length {declared_size} from {url} exceeds "
                        f"{self.max_response_bytes} byte limit."
                    )

            chunks: list[bytes] = []
            total_bytes = 0
            for chunk in streamed.iter_bytes():
                total_bytes += len(chunk)
                if (
                    total_bytes > self.max_response_bytes
                    or streamed.num_bytes_downloaded > self.max_response_bytes
                ):
                    raise ResponseTooLargeError(
                        f"Response from {url} exceeded {self.max_response_bytes} byte limit."
                    )
                chunks.append(chunk)

            body = b"".join(chunks)
            resp_headers = httpx.Headers(streamed.headers)
            resp_headers.pop("content-encoding", None)
            resp_headers.pop("content-length", None)
            resp_headers["content-length"] = str(len(body))

            return httpx.Response(
                status_code=streamed.status_code,
                headers=resp_headers,
                content=body,
                request=streamed.request,
                extensions=dict(streamed.extensions),
            )

    def _send_with_redirects(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        timeout: float,
        max_redirects: int,
        check_ssrf: bool,
        request_kwargs: dict[str, Any],
    ) -> httpx.Response:
        current_method = method.upper()
        current_url = url
        current_kwargs = dict(request_kwargs)

        for hop in range(max_redirects + 1):
            response = self._stream_single_hop(
                current_method,
                current_url,
                headers=headers,
                timeout=timeout,
                check_ssrf=check_ssrf,
                request_kwargs=current_kwargs,
            )

            location = response.headers.get("location")
            if response.status_code in REDIRECT_STATUS_CODES and location:
                if hop >= max_redirects:
                    raise httpx.TooManyRedirects(
                        f"Exceeded maximum redirects ({max_redirects}) for {url}",
                        request=response.request,
                    )
                current_url = urljoin(current_url, location)
                if response.status_code == 303 or (
                    response.status_code in (301, 302) and current_method == "POST"
                ):
                    current_method = "GET"
                    current_kwargs.pop("content", None)
                    current_kwargs.pop("data", None)
                    current_kwargs.pop("json", None)
                continue

            if response.status_code == 429 or 500 <= response.status_code < 600:
                response.raise_for_status()

            return response

        raise httpx.TooManyRedirects(
            f"Exceeded maximum redirects ({max_redirects}) for {url}",
            request=httpx.Request(method, url),
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        timeout: float | None = None,
        max_retries: int | None = None,
        max_redirects: int | None = None,
        check_ssrf: bool = True,
        use_cache: bool | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Execute an HTTP request with SSRF checks, retries, rate limiting, and optional cache."""
        effective_timeout = self.timeout if timeout is None else timeout
        effective_retries = self.max_retries if max_retries is None else max_retries
        effective_redirects = self.max_redirects if max_redirects is None else max_redirects
        cache_active = self.cache_enabled if use_cache is None else use_cache

        effective_url = str(httpx.URL(url).copy_merge_params(params)) if params else url
        active_cache_dir = (self.cache_dir or default_cache_dir()) if cache_active else None

        if active_cache_dir is not None:
            if check_ssrf:
                validate_url_ssrf(
                    effective_url,
                    allow_private=self.allow_private,
                    resolver=self._resolver,
                )
            cached = self._read_cache(active_cache_dir, method, effective_url)
            if cached is not None:
                logger.debug("HTTP cache hit for %s %s", method.upper(), effective_url)
                return cached

        retrying = Retrying(
            stop=stop_after_attempt(1 + effective_retries),
            wait=self._wait_for_retry,
            retry=retry_if_exception(_should_retry_exception),
            sleep=self._sleep_fn,
            reraise=True,
        )

        response = retrying(
            self._send_with_redirects,
            method,
            effective_url,
            headers=headers,
            timeout=effective_timeout,
            max_redirects=effective_redirects,
            check_ssrf=check_ssrf,
            request_kwargs=kwargs,
        )

        if active_cache_dir is not None:
            self._write_cache(active_cache_dir, method, effective_url, response)

        return response

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        """Perform an HTTP GET request through the shared client."""
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> httpx.Response:
        """Perform an HTTP HEAD request through the shared client."""
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        """Perform an HTTP POST request through the shared client."""
        return self.request("POST", url, **kwargs)
