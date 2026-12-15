import ipaddress
import types

from backend import scanner

WINDOWS_ARP = """
Interface: 192.168.1.120 --- 0x8
  Internet Address      Physical Address      Type
  192.168.1.1          02-aa-bb-cc-dd-01     dynamic
  192.168.1.96         02-aa-bb-cc-dd-02     dynamic
  192.168.1.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.251           01-00-5e-00-00-fb     static
  10.9.9.9              aa-aa-aa-aa-aa-aa     dynamic
"""
LINUX_ARP = "? (192.168.1.1) at 02:aa:bb:cc:dd:01 [ether] on wlan0\ngw.lan (192.168.1.7) at 00:11:22:33:44:55 [ether] on wlan0\n"


def _fake(output):
    return lambda *a, **k: types.SimpleNamespace(stdout=output)


def test_read_arp_table_windows(monkeypatch):
    monkeypatch.setattr(scanner.subprocess, "run", _fake(WINDOWS_ARP))
    table = scanner.read_arp_table(ipaddress.IPv4Network("192.168.1.0/24"))
    assert table == {"192.168.1.1": "02:aa:bb:cc:dd:01", "192.168.1.96": "02:aa:bb:cc:dd:02"}   # no broadcast, multicast or foreign subnet


def test_read_arp_table_linux(monkeypatch):
    monkeypatch.setattr(scanner.subprocess, "run", _fake(LINUX_ARP))
    assert set(scanner.read_arp_table(ipaddress.IPv4Network("192.168.1.0/24"))) == {"192.168.1.1", "192.168.1.7"}


def test_read_arp_table_survives_command_failure(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError
    monkeypatch.setattr(scanner.subprocess, "run", boom)
    assert scanner.read_arp_table(ipaddress.IPv4Network("192.168.1.0/24")) == {}
