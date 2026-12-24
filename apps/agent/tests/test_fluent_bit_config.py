from pathlib import Path

ASSETS = Path(__file__).resolve().parents[1] / "cyberledger_agent" / "assets"


def _filter_blocks(conf: str) -> list[dict[str, list[str]]]:
    blocks: list[dict[str, list[str]]] = []
    current: dict[str, list[str]] | None = None
    for raw in conf.splitlines():
        line = raw.strip()
        if line.startswith("["):
            current = {} if line == "[FILTER]" else None
            if current is not None:
                blocks.append(current)
            continue
        if current is None or not line or line.startswith("#"):
            continue
        key, _, value = line.partition(" ")
        current.setdefault(key, []).append(value.strip())
    return blocks


def test_linux_auth_keeps_the_syslog_program_as_service_name() -> None:
    # auth.log carries sshd, sudo, su, vsftpd, login... The API reads the program from the
    # syslog tag only when the record has no service_name, and skips PAM failures it thinks
    # came from sshd, so a blanket "sshd" hides non-SSH brute force.
    conf = (ASSETS / "fluent-bit.conf").read_text()
    auth_filters = [b for b in _filter_blocks(conf) if "cl.linux_auth" in b.get("Match", [])]
    assert auth_filters
    for block in auth_filters:
        settings = block.get("Set", []) + block.get("Add", [])
        assert not any(value.startswith("service_name") for value in settings)


def test_fluent_bit_keeps_retrying_through_a_long_outage() -> None:
    # With a retry limit Fluent Bit deletes a chunk after a few minutes offline, and the tail
    # position has already moved past those lines.
    for name in ("fluent-bit.conf", "fluent-bit-windows.conf"):
        settings = [line.split() for line in (ASSETS / name).read_text().splitlines()]
        assert ["Retry_Limit", "no_limits"] in settings, name
        assert ["Scheduler.Cap", "60"] in settings, name
