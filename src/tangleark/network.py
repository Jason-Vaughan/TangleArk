"""Per-hop HTTPS redirect policy for reviewed Kiwix network sources."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

Origin = tuple[str, str, int]

KIWIX_ARCHIVE_ORIGINS: frozenset[Origin] = frozenset(
    {
        ("https", "download.kiwix.org", 443),
        ("https", "lb.download.kiwix.org", 443),
        ("https", "ftp.nluug.nl", 443),
        ("https", "dumps.wikimedia.org", 443),
    }
)
KIWIX_OPDS_ORIGINS: frozenset[Origin] = frozenset({("https", "opds.library.kiwix.org", 443)})


class NetworkPolicyError(RuntimeError):
    """Raised before following a URL outside an explicitly reviewed origin set."""

    def __init__(
        self, message: str, *, rejected_host: str | None = None, reason: str = "invalid_destination"
    ) -> None:
        super().__init__(message)
        self.rejected_host = rejected_host
        self.reason = reason


def validate_reviewed_url(url: str, allowed_origins: Iterable[Origin]) -> Origin:
    """Return the canonical HTTPS origin or reject the destination before a request."""
    try:
        parsed = urlsplit(url)
        port = parsed.port or 443
    except (TypeError, ValueError) as error:
        raise NetworkPolicyError("network destination URL is invalid") from error
    hostname = parsed.hostname
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or port != 443
    ):
        raise NetworkPolicyError("network destination must use reviewed HTTPS origin")
    hostname = hostname.rstrip(".").lower()
    try:
        address = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        address = None
    if address is not None and (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_reserved
        or address.is_unspecified
        or address.is_multicast
    ):
        raise NetworkPolicyError("network destination resolves to an unsafe address")
    origin = (parsed.scheme, hostname, port)
    if origin not in frozenset(allowed_origins):
        raise NetworkPolicyError(
            f"network destination origin is not reviewed: {hostname}",
            rejected_host=hostname,
            reason="origin_not_reviewed",
        )
    return origin


class ReviewedHTTPSRedirectHandler(HTTPRedirectHandler):
    """Validate every redirect Location before urllib constructs the next request."""

    def __init__(self, allowed_origins: Iterable[Origin]) -> None:
        super().__init__()
        self.allowed_origins = frozenset(allowed_origins)

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Request | None:
        validate_reviewed_url(newurl, self.allowed_origins)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_reviewed_url(
    request: Request,
    *,
    timeout: float,
    allowed_origins: Iterable[Origin],
    opener: Callable[..., Any] | None = None,
) -> Any:
    """Open one URL while validating the initial, every redirect, and effective URL."""
    allowed = frozenset(allowed_origins)
    validate_reviewed_url(request.full_url, allowed)
    if opener is None:
        response = build_opener(ReviewedHTTPSRedirectHandler(allowed)).open(
            request, timeout=timeout
        )
    else:
        response = opener(request, timeout=timeout)
    try:
        validate_reviewed_url(response.geturl(), allowed)
    except Exception:
        response.close()
        raise
    return response
