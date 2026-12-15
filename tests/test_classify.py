from backend import classify


def test_randomized_mac_bit():
    assert classify.is_randomized_mac("d2:4f:80:50:e3:35")      # 0xd2 has the locally-administered bit
    assert classify.is_randomized_mac("B2-49-84-34-9D-1C")
    assert not classify.is_randomized_mac("70:08:94:75:27:79")
    assert not classify.is_randomized_mac("garbage")


def test_gateway_is_router_even_if_vendor_looks_like_a_phone():
    v = classify.classify({"is_gateway": True, "vendor": "Samsung", "ttl": 64})
    assert v["type"] == "Router" and v["confidence"] == "high"
    assert "default gateway" in v["evidence"][0]


def test_phone_from_private_mac_and_model_hostname():
    v = classify.classify({"randomized_mac": True, "hostname": "PX1234.lan", "ttl": 64, "ports": []})
    assert v["type"] == "Phone"
    assert v["os"] == "Android / iOS"


def test_iphone_sync_port():
    v = classify.classify({"vendor": "Apple, Inc.", "ports": [62078], "randomized_mac": True})
    assert v["type"] == "Phone" and v["confidence"] in ("medium", "high")


def test_windows_pc():
    v = classify.classify({"vendor": "Liteon Technology", "ports": [135, 139, 445], "ttl": 128, "hostname": "desktop-01.lan"})
    assert v["type"] == "Computer" and v["os"] == "Windows"


def test_printer_and_chromecast_from_ports():
    assert classify.classify({"ports": [9100, 631]})["type"] == "Printer"
    assert classify.classify({"ports": [8008, 8009]})["type"] == "TV / Streaming"


def test_mdns_service_decides_type():
    v = classify.classify({"mdns_services": ["_googlecast._tcp"]})
    assert v["type"] == "TV / Streaming"


def test_ssdp_internet_gateway_is_router():
    v = classify.classify({"ssdp": {"device_type": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}})
    assert v["type"] == "Router"


def test_no_signals_is_unknown_not_a_guess():
    v = classify.classify({})
    assert v["type"] == "Unknown" and v["confidence"] == "low" and v["evidence"] == []


def test_label_services():
    assert classify.label_services(["_airplay._tcp", "_airplay._tcp", "_foo._tcp"]) == ["AirPlay", "foo"]
