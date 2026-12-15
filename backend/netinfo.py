"""Facts about the machine the scanner runs on: its LAN address, default gateway and own MAC."""
import ctypes
import ipaddress
import os
import re
import socket
import subprocess
import platform

IS_WINDOWS = platform.system() == "Windows"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


_pcap_ok = None


def pcap_usable():
    """Whether raw-packet scanning through Scapy/Npcap can be used without a Windows UAC popup.

    Npcap installed in "Administrators only" mode makes every non-elevated program that touches it launch
    NpcapHelper.exe, which pops up a UAC prompt. In that case we skip Scapy and let the scanner use its
    ping + ARP-table method, which needs no privileges. Override with SCANNER_USE_PCAP=1 (force) or =0 (never)."""
    global _pcap_ok
    forced = os.environ.get("SCANNER_USE_PCAP")
    if forced in ("0", "1"):
        return forced == "1"
    if _pcap_ok is None:
        _pcap_ok = True
        if IS_WINDOWS and not _is_admin():
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
                    if winreg.QueryValueEx(key, "AdminOnly")[0] == 1:
                        _pcap_ok = False
            except OSError:
                pass  # Npcap not installed or setting absent: the scanner's own fallback handles it
    return _pcap_ok


def local_ip():
    """Address of the interface that routes to the internet (no packet is actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def local_range():
    ip = local_ip()
    if not ip:
        return "192.168.1.0/24"
    return str(ipaddress.IPv4Network(f"{ip}/24", strict=False))


def gateway():
    """Default gateway IP, or None. Scapy's route table first, then `route print` / `ip route`."""
    try:
        if not pcap_usable():
            raise RuntimeError("scapy skipped")
        from scapy.all import conf
        gw = conf.route.route("0.0.0.0")[2]
        if gw and gw != "0.0.0.0":
            return gw
    except Exception:
        pass
    cmd = ["route", "print", "-4"] if IS_WINDOWS else ["ip", "route", "show", "default"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5, creationflags=_NO_WINDOW).stdout
    except Exception:
        return None
    m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M) or re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def own_mac():
    """MAC of the interface used for the default route, lower-case with colons, or None."""
    try:
        if not pcap_usable():
            raise RuntimeError("scapy skipped")
        from scapy.all import conf, get_if_hwaddr
        mac = get_if_hwaddr(conf.route.route("0.0.0.0")[0])
        if mac and mac != "00:00:00:00:00:00":
            return mac.lower()
    except Exception:
        pass
    if IS_WINDOWS:
        return _mac_from_ipconfig(local_ip())
    return None


def _mac_from_ipconfig(ip):
    """MAC of the adapter that owns `ip`, read from `ipconfig /all` (adapter blocks list the MAC before the IPs;
    works regardless of Windows display language because it matches the value shapes, not the labels)."""
    if not ip:
        return None
    try:
        out = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=10, creationflags=_NO_WINDOW).stdout
    except Exception:
        return None
    current = None
    for line in out.splitlines():
        if line and not line[0].isspace():  # adapter header line
            current = None
        mac = re.search(r"\b((?:[0-9A-F]{2}-){5}[0-9A-F]{2})\b", line, re.I)
        if mac:
            current = mac.group(1).lower().replace("-", ":")
        elif current and re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", line):
            return current
    return None
