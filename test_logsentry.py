"""Tests for LogSentry detection logic. Run with:  pytest"""
from datetime import datetime, timedelta

from logsentry import detect_bruteforce, failed_per_ip, parse_line

START = datetime(2026, 12, 14, 8, 0, 0)


def make_events(ip, offsets_seconds, status="FAILED", user="admin"):
    """Build small hand-made log entries: one per offset (seconds after START)."""
    return [
        {"timestamp": START + timedelta(seconds=s), "user": user, "ip": ip, "status": status}
        for s in offsets_seconds
    ]


def test_burst_of_failures_is_flagged():
    events = make_events("10.0.0.1", [0, 10, 20, 30, 40])          # 5 in 40 s
    alerts = detect_bruteforce(events, threshold=5, window_seconds=120)
    assert [a["ip"] for a in alerts] == ["10.0.0.1"]
    assert alerts[0]["failures"] == 5


def test_failures_spread_over_an_hour_are_not_flagged():
    events = make_events("10.0.0.2", [0, 900, 1800, 2700, 3600])   # 5 in 1 hour
    assert detect_bruteforce(events, threshold=5, window_seconds=120) == []


def test_four_failures_are_below_threshold():
    events = make_events("10.0.0.3", [0, 5, 10, 15])
    assert detect_bruteforce(events, threshold=5, window_seconds=120) == []


def test_successful_logins_are_ignored():
    events = make_events("10.0.0.4", [0, 5, 10, 15, 20, 25], status="SUCCESS")
    assert detect_bruteforce(events, threshold=5, window_seconds=120) == []


def test_threshold_and_window_are_configurable():
    events = make_events("10.0.0.5", [0, 100, 200])                # 3 in 200 s
    assert detect_bruteforce(events, threshold=3, window_seconds=300) != []
    assert detect_bruteforce(events, threshold=3, window_seconds=60) == []


def test_unsorted_events_are_handled():
    events = make_events("10.0.0.6", [40, 0, 30, 10, 20])          # out of order
    assert len(detect_bruteforce(events, threshold=5, window_seconds=120)) == 1


def test_only_the_attacking_ip_is_flagged():
    events = make_events("10.0.0.7", [0, 5, 10, 15, 20]) + make_events("10.0.0.8", [0, 600])
    alerts = detect_bruteforce(events, threshold=5, window_seconds=120)
    assert [a["ip"] for a in alerts] == ["10.0.0.7"]


def test_failed_per_ip_counts_correctly():
    events = make_events("10.0.0.9", [0, 1, 2]) + make_events("10.0.0.10", [0])
    assert failed_per_ip(events)["10.0.0.9"] == 3


def test_malformed_line_returns_none():
    assert parse_line("this line is corrupted") is None
