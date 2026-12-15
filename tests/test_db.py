from backend.db import Store


def dev(mac, ip="192.168.1.10", **extra):
    return {"mac": mac, "ip": ip, "type": "Phone", **extra}


def test_new_devices_and_presence():
    s = Store(":memory:")
    assert s.record_scan("192.168.1.0/24", [dev("aa:aa:aa:aa:aa:01"), dev("aa:aa:aa:aa:aa:02", "192.168.1.11")]) == {"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"}
    assert s.record_scan("192.168.1.0/24", [dev("aa:aa:aa:aa:aa:01")]) == set()            # nobody new
    assert s.record_scan("192.168.1.0/24", [dev("aa:aa:aa:aa:aa:01"), dev("aa:aa:aa:aa:aa:03")]) == {"aa:aa:aa:aa:aa:03"}
    known = s.known()
    assert known["aa:aa:aa:aa:aa:01"]["presence"] == [1, 1, 1]
    assert known["aa:aa:aa:aa:aa:02"]["presence"] == [1, 0, 0]           # seen once, then went offline
    assert known["aa:aa:aa:aa:aa:03"]["presence"] == [0, 0, 1]
    assert s.scan_count() == 3


def test_rename_trust_forget_and_ip_change():
    s = Store(":memory:")
    s.record_scan("r", [dev("aa:aa:aa:aa:aa:01")])
    assert s.update_device("aa:aa:aa:aa:aa:01", name="Dad's phone", trusted=True, set_name=True)
    s.record_scan("r", [dev("aa:aa:aa:aa:aa:01", ip="192.168.1.99")])
    rec = s.known()["aa:aa:aa:aa:aa:01"]
    assert rec["name"] == "Dad's phone" and rec["trusted"] and rec["last_ip"] == "192.168.1.99"   # name survives DHCP change
    assert s.update_device("aa:aa:aa:aa:aa:01", name="", set_name=True) and s.known()["aa:aa:aa:aa:aa:01"]["name"] is None
    assert not s.update_device("ff:ff:ff:ff:ff:ff", name="x", set_name=True)
    assert s.forget("aa:aa:aa:aa:aa:01") and s.known() == {}
