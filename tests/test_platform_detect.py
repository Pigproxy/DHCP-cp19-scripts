from unittest.mock import patch

from cyberpatriot.platform_detect import detect_platform


def test_detect_platform_returns_values():
    with patch("cyberpatriot.platform_detect.platform.system", return_value="Linux"), \
         patch("cyberpatriot.platform_detect.platform.release", return_value="test"), \
         patch("cyberpatriot.platform_detect.platform.version", return_value="6"), \
         patch("cyberpatriot.platform_detect.platform.machine", return_value="x86_64"):
        info = detect_platform()
    assert info.system == "Linux"
    assert info.release == "test"
