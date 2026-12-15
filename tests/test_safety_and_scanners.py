from unittest.mock import patch

import pytest

from cyberpatriot.platform_detect import PlatformInfo
from cyberpatriot.safety import assert_read_only
from cyberpatriot.scanners import users, services


def test_read_only_control():
    assert_read_only(True)
    with pytest.raises(RuntimeError):
        assert_read_only(False)


def test_scanner_handles_missing_commands(monkeypatch):
    platform = PlatformInfo("Linux", "test", "test", "test", "Test Linux")
    with patch("cyberpatriot.scanners.services.run_command",
               return_value=(127, "", "command unavailable")):
        result = services.scan(platform)
    assert result.errors


def test_user_scanner_returns_metadata():
    platform = PlatformInfo("Linux", "test", "test", "test", "Test Linux")
    result = users.scan(platform)
    assert result.scanner_name == "users"
