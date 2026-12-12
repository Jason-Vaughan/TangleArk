"""Reviewed-origin and per-hop redirect policy tests."""

from __future__ import annotations

from urllib.request import Request

import pytest

from tangleark.network import (
    KIWIX_ARCHIVE_ORIGINS,
    KIWIX_OPDS_ORIGINS,
    NetworkPolicyError,
    ReviewedHTTPSRedirectHandler,
    validate_reviewed_url,
)


@pytest.mark.parametrize(
    "destination",
    [
        "https://evil.example/archive.zim",
        "https://visualworksllc.com/archive.zim",
        "https://archives.tangleark.example/archive.zim",
        "https://127.0.0.1/archive.zim",
        "https://169.254.169.254/archive.zim",
        f"https://{'.'.join(('10', '0', '0', '1'))}/archive.zim",
        "https://240.0.0.1/archive.zim",
        "http://download.kiwix.org/archive.zim",
    ],
)
def test_archive_policy_rejects_cross_origin_private_and_downgrade_before_follow(
    destination: str,
) -> None:
    handler = ReviewedHTTPSRedirectHandler(KIWIX_ARCHIVE_ORIGINS)
    request = Request("https://download.kiwix.org/zim/test.zim")

    with pytest.raises(NetworkPolicyError):
        handler.redirect_request(request, None, 302, "Found", {}, destination)


def test_redirect_policy_validates_each_intermediate_hop() -> None:
    handler = ReviewedHTTPSRedirectHandler(KIWIX_ARCHIVE_ORIGINS)
    initial = Request("https://download.kiwix.org/zim/test.zim")

    load_balancer = handler.redirect_request(
        initial,
        None,
        301,
        "Moved",
        {},
        "https://lb.download.kiwix.org/zim/test.zim",
    )
    assert load_balancer is not None
    with pytest.raises(NetworkPolicyError, match="not reviewed"):
        handler.redirect_request(
            load_balancer,
            None,
            302,
            "Found",
            {},
            "https://unreviewed-mirror.example/zim/test.zim",
        )


def test_observed_unreviewed_mirror_remains_rejected_with_audit_metadata() -> None:
    handler = ReviewedHTTPSRedirectHandler(KIWIX_ARCHIVE_ORIGINS)
    request = Request("https://download.kiwix.org/zim/test.zim")

    with pytest.raises(NetworkPolicyError) as refused:
        handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://mirror-sites-ca.mblibrary.info/zim/test.zim",
        )

    assert refused.value.rejected_host == "mirror-sites-ca.mblibrary.info"
    assert refused.value.reason == "origin_not_reviewed"
    assert ("https", "ftp.nluug.nl", 443) in KIWIX_ARCHIVE_ORIGINS
    assert ("https", "lb.download.kiwix.org", 443) in KIWIX_ARCHIVE_ORIGINS


def test_opds_policy_does_not_inherit_archive_mirror_origins() -> None:
    validate_reviewed_url(
        "https://opds.library.kiwix.org/catalog/v2/entries",
        KIWIX_OPDS_ORIGINS,
    )
    with pytest.raises(NetworkPolicyError, match="not reviewed"):
        validate_reviewed_url(
            "https://lb.download.kiwix.org/catalog/v2/entries",
            KIWIX_OPDS_ORIGINS,
        )
