"""Regression tests for scope enforcement holes.

Every test here encodes a confirmed bypass: a target (or a secondary parameter
that becomes a network destination) that validated as IN-SCOPE while the request
actually left for a host the engagement never authorised.

Only reserved domains are used (RFC 2606 ``example.com``, RFC 6761 ``.test`` /
``.invalid``, RFC 3849 ``2001:db8::/32``).
"""

from __future__ import annotations

import pytest

from kambo.models import EngagementScope, ScopeTarget
from kambo.scope import ScopeManager, ScopeViolationError, get_scope_manager


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _manager(
    targets: list[ScopeTarget], exclusions: list[str] | None = None, **kw
) -> ScopeManager:
    manager = ScopeManager()
    manager.set_scope(
        EngagementScope(
            engagement_id=kw.pop("engagement_id", "REG-001"),
            targets=targets,
            exclusions=exclusions or [],
            **kw,
        )
    )
    return manager


def _install_scope(
    targets: list[str], exclusions: list[str] | None = None, engagement_id: str = "REG-001"
) -> None:
    """Point the global scope manager at a narrow engagement."""
    get_scope_manager().set_scope(
        EngagementScope(
            engagement_id=engagement_id,
            targets=[ScopeTarget(target=t) for t in targets],
            exclusions=exclusions or [],
        )
    )


def _blocked(manager: ScopeManager, target: str) -> bool:
    try:
        manager.validate(target)
    except ScopeViolationError:
        return True
    return False



# ---------------------------------------------------------------------------
# 1. host extraction — query string / fragment / missing scheme (scope.py:140)
# ---------------------------------------------------------------------------


class TestHostExtraction:
    @pytest.mark.parametrize(
        "target",
        [
            "https://attacker.test?x=.example.com",
            "https://attacker.test#.example.com",
            "attacker.test/#.example.com",
            "attacker.test/redir?to=https://safe.example.com",
            "attacker.test?x=.example.com",
            "https://attacker.test/redir?to=https://safe.example.com",
        ],
    )
    def test_wildcard_scope_rejects_embedded_host(self, target: str) -> None:
        manager = _manager([ScopeTarget(target="*.example.com")])
        assert _blocked(manager, target), f"{target!r} validated as in-scope"

    @pytest.mark.parametrize(
        "target",
        [
            "https://www.example.com:anything@attacker.test/admin",
            "https://www.example.com@attacker.test/",
            "https://www.example.com:8080@attacker.test/",
            "https://attacker.test/@www.example.com",
        ],
    )
    def test_userinfo_is_not_a_host(self, target: str) -> None:
        manager = _manager([ScopeTarget(target="www.example.com")])
        assert _blocked(manager, target), f"{target!r} validated as in-scope"

    def test_userinfo_bypasses_neither_exclusion_kind(self) -> None:
        manager = _manager(
            [ScopeTarget(target="*.example.com", exclusions=["admin.example.com"])],
            exclusions=["secret.example.com"],
        )
        assert _blocked(manager, "https://www.example.com:x@admin.example.com/")
        assert _blocked(manager, "https://www.example.com:x@secret.example.com/")

    @pytest.mark.parametrize(
        "target",
        [
            "www.example.com",
            "https://www.example.com/admin",
            "https://www.example.com:8443/admin",
            "https://WWW.EXAMPLE.COM/",
            "www.example.com.",
        ],
    )
    def test_legitimate_forms_still_validate(self, target: str) -> None:
        manager = _manager([ScopeTarget(target="www.example.com")])
        assert manager.validate(target) is True


# ---------------------------------------------------------------------------
# 2. case / whitespace normalisation (scope.py:115 and :123)
# ---------------------------------------------------------------------------


class TestCaseNormalisation:
    @pytest.mark.parametrize(
        "target",
        [
            "ADMIN.example.com",
            "Admin.Example.com",
            "aDmIn.example.com",
            " admin.example.com",
            "admin.example.com.",
            "https://ADMIN.example.com/x",
        ],
    )
    def test_global_exclusion_is_case_insensitive(self, target: str) -> None:
        manager = _manager(
            [ScopeTarget(target="*.example.com")], exclusions=["admin.example.com"]
        )
        assert _blocked(manager, target), f"{target!r} escaped the exclusion"

    @pytest.mark.parametrize("target", ["ADMIN.example.com", " admin.example.com"])
    def test_per_target_exclusion_is_case_insensitive(self, target: str) -> None:
        manager = _manager(
            [ScopeTarget(target="*.example.com", exclusions=["admin.example.com"])]
        )
        assert _blocked(manager, target), f"{target!r} escaped the exclusion"

    def test_mixed_case_exclusion_pattern_also_blocks(self) -> None:
        manager = _manager(
            [ScopeTarget(target="*.example.com")], exclusions=["Admin.Example.com"]
        )
        assert _blocked(manager, "admin.example.com")

    def test_mixed_case_in_scope_host_is_allowed(self) -> None:
        manager = _manager([ScopeTarget(target="*.example.com")])
        assert manager.validate("WWW.EXAMPLE.COM") is True


# ---------------------------------------------------------------------------
# 3. URL-form / path-form exclusion patterns (scope.py:149)
# ---------------------------------------------------------------------------


class TestExclusionPatternForms:
    @pytest.mark.parametrize(
        "target",
        [
            "admin.example.com",
            "https://admin.example.com/",
            "http://admin.example.com",
            "https://admin.example.com/panel",
        ],
    )
    def test_url_form_exclusion_blocks_the_host(self, target: str) -> None:
        manager = _manager(
            [ScopeTarget(target="*.example.com")], exclusions=["https://admin.example.com"]
        )
        assert _blocked(manager, target), f"{target!r} escaped the URL-form exclusion"

    def test_path_form_exclusion_blocks_the_host(self) -> None:
        manager = _manager(
            [ScopeTarget(target="*.example.com")], exclusions=["example.com/wp-admin"]
        )
        assert _blocked(manager, "https://example.com/wp-admin")
        assert _blocked(manager, "example.com")

    def test_url_form_allow_target_does_not_widen_scope(self) -> None:
        """A path-bearing allow pattern must never authorise the whole host."""
        manager = _manager([ScopeTarget(target="https://app.example.com/api")])
        assert _blocked(manager, "app.example.com")
        assert _blocked(manager, "other.example.com")

    def test_url_form_allow_target_without_path_matches_its_host(self) -> None:
        manager = _manager([ScopeTarget(target="https://app.example.com")])
        assert manager.validate("app.example.com") is True
        assert _blocked(manager, "other.example.com")


# ---------------------------------------------------------------------------
# 4. IP exclusions compared as addresses, not strings (scope.py:158)
# ---------------------------------------------------------------------------


class TestIpExclusions:
    @pytest.mark.parametrize(
        "target",
        [
            "2001:db8::1",
            "2001:DB8::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:0::1",
            "[2001:DB8::1]:443",
        ],
    )
    def test_ipv6_exclusion_matches_every_spelling(self, target: str) -> None:
        manager = _manager(
            [ScopeTarget(target="2001:db8::/32")], exclusions=["2001:db8::1"]
        )
        assert _blocked(manager, target), f"{target!r} escaped the IPv6 exclusion"

    def test_other_ipv6_in_range_still_allowed(self) -> None:
        manager = _manager(
            [ScopeTarget(target="2001:db8::/32")], exclusions=["2001:db8::1"]
        )
        assert manager.validate("2001:db8::2") is True

    def test_ipv4_exclusion_and_cidr_allow_still_work(self) -> None:
        manager = _manager(
            [ScopeTarget(target="192.168.1.0/24")], exclusions=["192.168.1.1"]
        )
        assert manager.validate("192.168.1.50") is True
        assert _blocked(manager, "192.168.1.1")
        assert _blocked(manager, "http://192.168.1.1/")
        assert _blocked(manager, "10.0.0.1")
