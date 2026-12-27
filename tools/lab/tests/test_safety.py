import pytest

import attack_runner
from attack_runner import SafetyError, check_safety
from helpers import fake_ip_runner


def working_probe(open_port=22, log=None):
    def probe(source_ip, port):
        if log is not None:
            log.append((source_ip, port))
        return port == open_port

    return probe


def test_parse_ipv4_interfaces_handles_suffix_and_multiple_lines():
    output = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0@if5    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"
        "3: eth1    inet 192.168.56.101/24 brd 192.168.56.255 "
        "scope global eth1\n"
        "3: eth1    inet 192.168.56.111/24 scope global secondary eth1\n"
    )
    parsed = attack_runner.parse_ipv4_interfaces(output)
    assert [i.name for i in parsed] == ["lo", "eth0", "eth1", "eth1"]
    assert str(parsed[2].address) == "192.168.56.101"
    assert parsed[2].prefixlen == 24


def test_safety_passes_with_lab_address_route_and_reachable_target():
    runner, calls = fake_ip_runner()
    probes = []
    report = check_safety(
        ip_runner=runner, probe=working_probe(open_port=22, log=probes)
    )
    assert report.interface == "eth1"
    assert report.attacker_ip == "192.168.56.101"
    assert report.target_ip == "192.168.56.102"
    assert report.reached_by == "TCP 22"
    assert ["ip", "route", "get", "192.168.56.102"] in calls
    assert probes == [("192.168.56.101", 22)]
    # route came before reachability probe
    assert calls.index(["ip", "route", "get", "192.168.56.102"]) == 1


def test_safety_falls_back_to_tcp_80():
    runner, _ = fake_ip_runner()
    probes = []
    report = check_safety(
        ip_runner=runner, probe=working_probe(open_port=80, log=probes)
    )
    assert report.reached_by == "TCP 80"
    assert probes == [("192.168.56.101", 22), ("192.168.56.101", 80)]


def test_safety_refuses_without_lab_address():
    runner, calls = fake_ip_runner(
        addresses="2: eth0    inet 10.0.2.15/24 scope global eth0\n"
    )
    with pytest.raises(SafetyError, match=r"192\.168\.56\.0/24"):
        check_safety(ip_runner=runner, probe=working_probe())
    # refused before route lookup or probing
    assert calls == [["ip", "-o", "-4", "addr", "show"]]


def test_safety_refuses_route_through_default_interface():
    runner, _ = fake_ip_runner(
        route="192.168.56.102 dev eth0 src 10.0.2.15 uid 1000\n"
    )
    with pytest.raises(SafetyError, match=r"host-only lab interface"):
        check_safety(ip_runner=runner, probe=working_probe())


def test_safety_refuses_route_through_gateway():
    runner, _ = fake_ip_runner(
        route=(
            "192.168.56.102 via 192.168.56.1 dev eth1 "
            "src 192.168.56.101 uid 1000\n"
        )
    )
    with pytest.raises(SafetyError, match="gateway"):
        check_safety(ip_runner=runner, probe=working_probe())


def test_safety_refuses_interface_that_carries_default_route():
    runner, _ = fake_ip_runner(
        default="default via 192.168.56.1 dev eth1 proto static\n"
    )
    with pytest.raises(SafetyError, match="default route"):
        check_safety(ip_runner=runner, probe=working_probe())


def test_safety_refuses_route_source_outside_lab_subnet():
    runner, _ = fake_ip_runner(
        route="192.168.56.102 dev eth1 src 10.0.2.15 uid 1000\n"
    )
    with pytest.raises(SafetyError, match=r"outside 192\.168\.56\.0/24"):
        check_safety(ip_runner=runner, probe=working_probe())


def test_safety_refuses_when_target_is_unreachable():
    runner, _ = fake_ip_runner()
    probes = []

    def closed(source_ip, port):
        probes.append((source_ip, port))
        return False

    with pytest.raises(SafetyError, match=r"TCP 22 or 80"):
        check_safety(ip_runner=runner, probe=closed)
    assert probes == [("192.168.56.101", 22), ("192.168.56.101", 80)]


def test_safety_refuses_when_ip_command_fails():
    def broken(argv):
        raise SafetyError("ip: not found")

    with pytest.raises(SafetyError, match="ip: not found"):
        check_safety(ip_runner=broken, probe=working_probe())


def test_safety_uses_route_source_when_route_has_one():
    runner, _ = fake_ip_runner(
        addresses=(
            "2: eth1    inet 192.168.56.101/24 scope global eth1\n"
            "3: eth2    inet 192.168.56.105/24 scope global eth2\n"
        ),
        route="192.168.56.102 dev eth2 src 192.168.56.105 uid 1000\n",
    )
    report = check_safety(ip_runner=runner, probe=working_probe())
    assert report.interface == "eth2"
    assert report.attacker_ip == "192.168.56.105"
