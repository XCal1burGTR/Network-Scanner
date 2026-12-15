import http.server
import socket
import struct
import threading

from backend import probes


def _name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def _rr(name_bytes, rtype, rdata):
    return name_bytes + struct.pack(">HHIH", rtype, 1, 120, len(rdata)) + rdata


def test_dns_query_roundtrip_header():
    q = probes.dns_query("_services._dns-sd._udp.local")
    assert q[4:6] == b"\x00\x01" and q.endswith(struct.pack(">HH", 12, 1))


def test_parse_dns_handles_compression_ptr_srv_a():
    # header: 0 questions, 3 answers
    head = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0)
    body = _rr(_name("_googlecast._tcp.local"), 12, _name("Living Room TV._googlecast._tcp.local"))
    # SRV record whose owner is a compression pointer to the start of the first name (offset 12) and target name inline
    srv_rdata = struct.pack(">HHH", 0, 0, 8009) + _name("tv-box.local")
    body += _rr(b"\xc0\x0c", 33, srv_rdata)
    body += _rr(_name("tv-box.local"), 1, socket.inet_aton("192.168.1.50"))
    recs = probes.parse_dns(head + body)
    assert ("_googlecast._tcp.local", 12, "Living Room TV._googlecast._tcp.local") in recs
    assert ("_googlecast._tcp.local", 33, "tv-box.local") in recs
    assert ("tv-box.local", 1, "192.168.1.50") in recs


def test_parse_dns_survives_garbage_and_pointer_loops():
    assert probes.parse_dns(b"") == []
    assert probes.parse_dns(b"\x00" * 12 + b"\xc0\x0c" * 5) == []   # self-referencing pointer must not hang


def test_collect_mdns_builds_device_profile():
    recs = [("_services._dns-sd._udp.local", 12, "_airplay._tcp.local"),
            ("_airplay._tcp.local", 12, "Bedroom Apple TV._airplay._tcp.local"),
            ("Bedroom Apple TV._airplay._tcp.local", 33, "Bedroom-Apple-TV.local")]
    out = probes.collect_mdns({}, [("192.168.1.9", recs)])
    assert out["192.168.1.9"]["services"] == {"_airplay._tcp"}
    assert out["192.168.1.9"]["instance"] == "Bedroom Apple TV"
    assert out["192.168.1.9"]["hostname"] == "Bedroom-Apple-TV"


def test_parse_nbstat_returns_workstation_name():
    names = [(b"WORKGROUP      ", 0x00, 0x8400), (b"MYLAPTOP       ", 0x00, 0x0400), (b"MYLAPTOP       ", 0x20, 0x0400)]
    entries = b"".join(n + bytes([sfx]) + struct.pack(">H", fl) for n, sfx, fl in names)
    data = b"\x13\x37\x84\x00" + b"\x00" * 8 + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack(">HHIH", 0x21, 1, 0, 1 + len(entries)) + bytes([len(names)]) + entries
    assert probes.parse_nbstat(data) == "MYLAPTOP"          # group name (flag 0x8000) skipped
    assert probes.parse_nbstat(b"junk") is None


def test_parse_ssdp_response():
    h = probes.parse_ssdp_response("HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0\r\nLOCATION: http://192.168.1.1:80/desc.xml\r\nST: upnp:rootdevice\r\n\r\n")
    assert h["server"] == "Linux UPnP/1.0" and h["location"].endswith("desc.xml")


def test_clean_strips_control_chars_and_limits():
    assert probes.clean("a\x00b\n\x1bc") == "abc"
    assert len(probes.clean("x" * 500)) == 80
    assert probes.clean("   ") is None and probes.clean(None) is None


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/desc.xml":
            body = (b'<root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>Den TV</friendlyName>'
                    b'<manufacturer>Acme</manufacturer><modelName>X1</modelName></device></root>')
        else:
            body = b"<html><head><title>  My\n Router </title></head></html>"
        self.send_response(200)
        self.send_header("Server", "tiny/1.0")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _serve():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_http_probe_reads_title_and_server():
    srv = _serve()
    try:
        got = probes.http_probe("127.0.0.1", srv.server_port)
    finally:
        srv.shutdown()
    assert got["title"] == "My Router" and "tiny/1.0" in got["server"]


def test_upnp_description_only_fetched_from_the_devices_own_address():
    srv = _serve()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/desc.xml"
        assert probes.fetch_upnp_description(url, "127.0.0.1")["friendly_name"] == "Den TV"
        assert probes.fetch_upnp_description(url, "192.168.1.1") == {}            # location points elsewhere: refuse
    finally:
        srv.shutdown()
