import pytest
from fastapi.testclient import TestClient

from backend.main import app, store

client = TestClient(app, base_url="http://localhost:8000")
JSON = {"Content-Type": "application/json", "Origin": "http://localhost:8000"}
MAC = "aa:bb:cc:00:00:01"


@pytest.fixture(autouse=True)
def seed():
    store.forget(MAC)
    store.record_scan("192.168.1.0/24", [{"mac": MAC, "ip": "192.168.1.20", "type": "Phone", "vendor": "=HYPERLINK(\"http://evil\")", "hostname": "x"}])
    yield
    store.forget(MAC)


def test_rejects_foreign_host_header():
    assert client.get("/api/info", headers={"Host": "evil.example.com"}).status_code == 400


@pytest.mark.parametrize("rng", ["10.0.0.0/8", "8.8.8.0/24", "banana"])
def test_scan_refuses_bad_ranges(rng):
    r = client.get("/api/scan/stream", params={"ip_range": rng})
    assert r.status_code == 422 and r.json()["detail"]


def test_tools_refuse_public_addresses():
    assert client.get("/api/ping", params={"ip": "8.8.8.8"}).status_code == 422
    assert client.get("/api/ports", params={"ip": "127.0.0.1"}).status_code == 422


def test_writes_require_json_and_same_origin():
    assert client.patch(f"/api/devices/{MAC}", content="name=x", headers={"Origin": "http://localhost:8000"}).status_code == 415
    assert client.patch(f"/api/devices/{MAC}", json={"name": "x"}, headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.post("/api/wol", json={"mac": MAC}, headers={"Origin": "http://evil.example"}).status_code == 403


def test_rename_and_trust_roundtrip():
    r = client.patch(f"/api/devices/{MAC}", json={"name": "  Dad's phone\n", "trusted": True}, headers=JSON)
    assert r.status_code == 200 and r.json()["name"] == "Dad's phone" and r.json()["trusted"] is True
    listed = {d["mac"]: d for d in client.get("/api/devices").json()["devices"]}
    assert listed[MAC]["status"] == "offline" and listed[MAC]["name"] == "Dad's phone"


def test_forget_device_needs_json_content_type_even_without_a_body():
    # The browser client must send Content-Type on bodiless DELETEs too; this once made "Remove from history" fail with 415.
    assert client.delete(f"/api/devices/{MAC}", headers={"Origin": "http://localhost:8000"}).status_code == 415
    assert client.delete(f"/api/devices/{MAC}", headers={"Content-Type": "application/json", "Origin": "http://evil.example"}).status_code == 403
    assert client.delete(f"/api/devices/{MAC}", headers=JSON).status_code == 200
    assert MAC not in {d["mac"] for d in client.get("/api/devices").json()["devices"]}


def test_unknown_device_404s():
    assert client.patch("/api/devices/aa:aa:aa:aa:aa:99", json={"name": "x"}, headers=JSON).status_code == 404
    assert client.post("/api/wol", json={"mac": "aa:aa:aa:aa:aa:99"}, headers=JSON).status_code == 404
    assert client.patch("/api/devices/not-a-mac", json={"name": "x"}, headers=JSON).status_code == 422


def test_csv_export_neutralises_spreadsheet_formulas():
    body = client.get("/api/export?format=csv").text
    assert "'=HYPERLINK" in body and ",=HYPERLINK" not in body
    assert client.get("/api/export?format=json").json()[0]["ip"]


def test_frontend_is_not_cached_but_api_stays_uncached_by_us():
    assert client.get("/").headers["cache-control"] == "no-cache"
