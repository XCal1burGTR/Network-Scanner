import pytest

from backend import security


@pytest.mark.parametrize("value,expected", [
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("192.168.1.77/24", "192.168.1.0/24"),       # normalised
    ("10.0.0.0/22", "10.0.0.0/22"),
    ("172.16.5.9", "172.16.5.9/32"),
])
def test_valid_ranges(value, expected):
    assert security.validate_range(value) == expected


@pytest.mark.parametrize("value", ["", "banana", "8.8.8.0/24", "10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/24",
                                   "169.254.0.0/24", "224.0.0.0/24", "192.168.1.0/33", "::1"])
def test_rejected_ranges(value):
    with pytest.raises(ValueError):
        security.validate_range(value)


def test_validate_host():
    assert security.validate_host(" 192.168.1.5 ") == "192.168.1.5"
    for bad in ("8.8.8.8", "127.0.0.1", "0.0.0.0", "224.0.0.1", "nope", "192.168.1.0/24"):
        with pytest.raises(ValueError):
            security.validate_host(bad)


def test_validate_mac():
    assert security.validate_mac("AA-BB-CC-00-11-22") == "aa:bb:cc:00:11:22"
    with pytest.raises(ValueError):
        security.validate_mac("aa:bb:cc")


def test_clean_name_strips_control_chars_and_caps_length():
    assert security.clean_name("  Dad's\nphone\x00 ") == "Dad'sphone"
    assert len(security.clean_name("x" * 100)) == 40


def test_only_one_scan_at_a_time():
    security.acquire_scan()
    try:
        with pytest.raises(security.ScanBusy):
            security.acquire_scan()
    finally:
        security.release_scan()
    with security.single_scan():
        pass
