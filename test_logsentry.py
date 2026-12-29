from datetime import datetime
from pathlib import Path

import logsentry


def make_entries(lines):
    entries = []
    for line in lines:
        parsed = logsentry.parse_log_line(line)
        assert parsed is not None, f"Failed to parse line: {line}"
        entries.append(parsed)
    return entries


def test_parse_log_line_converts_timestamp_to_datetime():
    entry = logsentry.parse_log_line(
        "2026-12-28 09:00:10 username=admin ip=192.168.1.10 status=FAILED"
    )
    assert entry is not None
    assert entry["timestamp"] == datetime(2026, 12, 28, 9, 0, 10)
    assert entry["username"] == "admin"
    assert entry["ip"] == "192.168.1.10"
    assert entry["status"] == "FAILED"


def test_parse_log_line_rejects_invalid_timestamp_and_ip():
    assert (
        logsentry.parse_log_line(
            "2026-13-45 09:00:10 username=admin ip=192.168.1.10 status=FAILED"
        )
        is None
    )
    assert (
        logsentry.parse_log_line(
            "2026-12-28 09:00:10 username=admin ip=999.168.1.10 status=FAILED"
        )
        is None
    )
    assert logsentry.parse_log_line("INVALID LOG ENTRY") is None


def test_burst_within_two_minutes_is_flagged():
    entries = make_entries([
        "2026-12-28 10:00:00 username=admin ip=203.0.113.10 status=FAILED",
        "2026-12-28 10:00:25 username=admin ip=203.0.113.10 status=FAILED",
        "2026-12-28 10:00:50 username=admin ip=203.0.113.10 status=FAILED",
        "2026-12-28 10:01:15 username=admin ip=203.0.113.10 status=FAILED",
        "2026-12-28 10:01:59 username=admin ip=203.0.113.10 status=FAILED",
    ])

    flagged_ips = logsentry.detect_bursts(entries, "ip")
    flagged_users = logsentry.detect_bursts(entries, "username")

    assert "203.0.113.10" in flagged_ips
    assert flagged_ips["203.0.113.10"]["count"] == 5
    assert "admin" in flagged_users


def test_exact_window_boundary_is_flagged():
    entries = make_entries([
        "2026-12-28 10:00:00 username=admin ip=203.0.113.20 status=FAILED",
        "2026-12-28 10:00:30 username=admin ip=203.0.113.20 status=FAILED",
        "2026-12-28 10:01:00 username=admin ip=203.0.113.20 status=FAILED",
        "2026-12-28 10:01:30 username=admin ip=203.0.113.20 status=FAILED",
        "2026-12-28 10:02:00 username=admin ip=203.0.113.20 status=FAILED",
    ])

    flagged = logsentry.detect_bursts(entries, "ip")
    assert "203.0.113.20" in flagged


def test_five_failures_just_outside_window_not_flagged():
    entries = make_entries([
        "2026-12-28 10:00:00 username=admin ip=203.0.113.21 status=FAILED",
        "2026-12-28 10:00:30 username=admin ip=203.0.113.21 status=FAILED",
        "2026-12-28 10:01:00 username=admin ip=203.0.113.21 status=FAILED",
        "2026-12-28 10:01:30 username=admin ip=203.0.113.21 status=FAILED",
        "2026-12-28 10:02:01 username=admin ip=203.0.113.21 status=FAILED",
    ])

    flagged = logsentry.detect_bursts(entries, "ip")
    assert "203.0.113.21" not in flagged


def test_five_failures_spread_over_an_hour_not_flagged():
    entries = make_entries([
        "2026-12-28 09:00:00 username=admin ip=192.168.1.99 status=FAILED",
        "2026-12-28 09:15:00 username=admin ip=192.168.1.99 status=FAILED",
        "2026-12-28 09:30:00 username=admin ip=192.168.1.99 status=FAILED",
        "2026-12-28 09:45:00 username=admin ip=192.168.1.99 status=FAILED",
        "2026-12-28 10:00:00 username=admin ip=192.168.1.99 status=FAILED",
    ])

    flagged_ips = logsentry.detect_bursts(entries, "ip")
    flagged_users = logsentry.detect_bursts(entries, "username")

    assert flagged_ips == {}
    assert flagged_users == {}


def test_out_of_order_events_are_sorted_before_detection():
    entries = make_entries([
        "2026-12-28 10:01:20 username=kamal ip=203.0.113.30 status=FAILED",
        "2026-12-28 10:00:05 username=kamal ip=203.0.113.30 status=FAILED",
        "2026-12-28 10:01:00 username=kamal ip=203.0.113.30 status=FAILED",
        "2026-12-28 10:00:20 username=kamal ip=203.0.113.30 status=FAILED",
        "2026-12-28 10:00:40 username=kamal ip=203.0.113.30 status=FAILED",
    ])

    flagged = logsentry.detect_bursts(entries, "ip")
    assert "203.0.113.30" in flagged
    assert flagged["203.0.113.30"]["count"] == 5


def test_successful_logins_are_ignored():
    entries = make_entries([
        "2026-12-28 10:00:00 username=admin ip=203.0.113.40 status=SUCCESS",
        "2026-12-28 10:00:10 username=admin ip=203.0.113.40 status=SUCCESS",
        "2026-12-28 10:00:20 username=admin ip=203.0.113.40 status=SUCCESS",
        "2026-12-28 10:00:30 username=admin ip=203.0.113.40 status=SUCCESS",
        "2026-12-28 10:00:40 username=admin ip=203.0.113.40 status=SUCCESS",
    ])

    failed_ips, failed_users = logsentry.count_failed_logins(entries)
    assert failed_ips == {}
    assert failed_users == {}
    assert logsentry.detect_bursts(entries, "ip") == {}


def test_configurable_threshold_and_window(monkeypatch):
    entries = make_entries([
        "2026-12-28 10:00:00 username=admin ip=203.0.113.50 status=FAILED",
        "2026-12-28 10:02:00 username=admin ip=203.0.113.50 status=FAILED",
        "2026-12-28 10:04:00 username=admin ip=203.0.113.50 status=FAILED",
    ])

    # Default config (5 in 2 min) should not flag
    assert logsentry.detect_bursts(entries, "ip") == {}

    # Lowering threshold and widening window in one place flags it
    monkeypatch.setattr(logsentry, "FAILURE_THRESHOLD", 3)
    monkeypatch.setattr(logsentry, "TIME_WINDOW_MINUTES", 5)
    flagged = logsentry.detect_bursts(entries, "ip")
    assert "203.0.113.50" in flagged


def test_password_spraying_flags_multiple_users_not_repeated_single_user():
    entries = make_entries([
        # Spraying: 4 distinct usernames in 45 seconds
        "2026-12-28 10:00:00 username=alice ip=198.51.100.10 status=FAILED",
        "2026-12-28 10:00:15 username=bob ip=198.51.100.10 status=FAILED",
        "2026-12-28 10:00:30 username=charlie ip=198.51.100.10 status=FAILED",
        "2026-12-28 10:00:45 username=eve ip=198.51.100.10 status=FAILED",
        # Single-user brute force: 6 failures against one user
        "2026-12-28 10:00:00 username=admin ip=203.0.113.60 status=FAILED",
        "2026-12-28 10:00:10 username=admin ip=203.0.113.60 status=FAILED",
        "2026-12-28 10:00:20 username=admin ip=203.0.113.60 status=FAILED",
        "2026-12-28 10:00:30 username=admin ip=203.0.113.60 status=FAILED",
        "2026-12-28 10:00:40 username=admin ip=203.0.113.60 status=FAILED",
        "2026-12-28 10:00:50 username=admin ip=203.0.113.60 status=FAILED",
    ])

    spraying = logsentry.detect_password_spraying(entries)
    assert "198.51.100.10" in spraying
    assert spraying["198.51.100.10"]["distinct_user_count"] == 4
    assert spraying["198.51.100.10"]["usernames"] == ["alice", "bob", "charlie", "eve"]
    assert "203.0.113.60" not in spraying


def test_sample_auth_log_flags_expected_ips():
    sample_path = Path(__file__).parent / "sample_auth.log"
    entries, _ = logsentry.load_logs(sample_path)

    flagged_ips = logsentry.detect_bursts(entries, "ip")
    flagged_users = logsentry.detect_bursts(entries, "username")
    spraying_ips = logsentry.detect_password_spraying(entries)

    assert "203.0.113.45" in flagged_ips
    assert "192.168.1.99" not in flagged_ips
    assert "admin" in flagged_users
    assert "198.51.100.77" in spraying_ips
