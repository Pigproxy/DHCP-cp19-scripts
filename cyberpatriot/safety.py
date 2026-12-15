"""Safety controls. Remediation is intentionally unsupported."""


def assert_read_only(read_only: bool) -> None:
    if not read_only:
        raise RuntimeError("CYBERPATRIOT-HQ requires read-only mode; write operations are disabled")


def remediation_disabled_message() -> str:
    return (
        "Remediation is disabled. Review findings manually, create backups, obtain team approval, "
        "and implement changes through approved system tools."
    )
