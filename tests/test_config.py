"""Tests for KamboConfig — defaults and environment variable overrides."""

from __future__ import annotations

import pytest

import os
from pathlib import Path
from unittest.mock import patch

from kambo.config import KamboConfig, get_config


class TestKamboConfigDefaults:
    def test_default_container_name(self) -> None:
        cfg = KamboConfig()
        assert cfg.container_name == "kambo-kali"

    def test_default_docker_timeout(self) -> None:
        cfg = KamboConfig()
        assert cfg.docker_timeout == 300

    def test_default_rate_limit_is_conservative(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            assert KamboConfig().rate_limit_rps == 5.0

    def test_no_proxy_by_default(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            cfg = KamboConfig()
            assert cfg.proxy == "" and cfg.container_proxy == ""

    def test_output_dir_is_path(self) -> None:
        cfg = KamboConfig()
        assert isinstance(cfg.output_dir, Path)

    def test_db_path_is_path(self) -> None:
        cfg = KamboConfig()
        assert isinstance(cfg.db_path, Path)
        assert cfg.db_path.name == "kambo.db"


class TestKamboConfigEnvOverride:
    def test_env_prefix(self) -> None:
        with patch.dict(os.environ, {"KAMBO_CONTAINER_NAME": "test-container"}):
            cfg = KamboConfig()
            assert cfg.container_name == "test-container"

    def test_env_timeout_override(self) -> None:
        with patch.dict(os.environ, {"KAMBO_DOCKER_TIMEOUT": "600"}):
            cfg = KamboConfig()
            assert cfg.docker_timeout == 600

    def test_extra_headers_parse_as_a_json_object(self) -> None:
        with patch.dict(os.environ, {"KAMBO_EXTRA_HEADERS": '{"X-Bugbounty": "h1-me"}'}):
            assert KamboConfig().extra_header_map() == {"X-Bugbounty": "h1-me"}

    def test_extra_headers_reject_non_objects(self) -> None:
        with patch.dict(os.environ, {"KAMBO_EXTRA_HEADERS": '["x"]'}):
            with pytest.raises(ValueError):
                KamboConfig().extra_header_map()


class TestGetConfig:
    def test_returns_kambo_config(self) -> None:
        cfg = get_config()
        assert isinstance(cfg, KamboConfig)
