"""Tests for the host-level report, its privileged-exposure CSV and the trend snapshot."""

import csv
import json
from pathlib import Path

from blast_radius.report import (
    TREND_SCHEMA_VERSION,
    build_report,
    compute_stats,
    format_ports,
    write_privileged_exposure_csv,
    write_trend_snapshot,
)
from blast_radius.zn_model import service_name

SNAP = {
    "environmentName": "Lab",
    "generatedAt": "2026-12-14T21:11:43+00:00",
    "settings": {},
    "assets": [],
}
INPUT_NAME = "src.example.com-blast-radius-2026-12-14.csv"


def probe(host, status, port, protocol, ok, source="listening", rules=""):
    """One row in the shape cli.py passes to compute_stats (rows_to_dicts)."""
    return {
        "SourceHost": "src.example.com",
        "SourceAssetId": "a:src",
        "SourceAssetStatus": "monitored",
        "DestHost": host,
        "DestAssetId": f"a:{host}",
        "DestAssetStatus": status,
        "DestEnforcementState": "enforcing",
        "Port": port,
        "Protocol": protocol,
        "Succeeded": "TRUE" if ok else "FALSE",
        "Verdict": "allowed" if ok else "blocked",
        "Reason": "allowed_by_rule" if ok else "blocked_by_rule",
        "Uncertain": "FALSE",
        "MatchedRuleIds": rules,
        "PortSource": source,
    }


def scenario_rows():
    return [
        # seg1: segmented; one allow rule opens an ephemeral RPC port.
        probe("seg1", "segmented", 49700, "tcp", True, rules="r1"),
        probe("seg1", "segmented", 445, "tcp", False),
        # seg2: segmented; everything blocked.
        probe("seg2", "segmented", 445, "tcp", False),
        # learn1: learning; SMB and RDP reachable.
        probe("learn1", "learning", 445, "tcp", True),
        probe("learn1", "learning", 3389, "tcp", True),
        # unmon1: unmonitored; ports are assumed.
        probe("unmon1", "unmonitored", 445, "tcp", True, source="assumed"),
        probe("unmon1", "unmonitored", 22, "tcp", True, source="assumed"),
    ]


def stats_for(rows=None):
    return compute_stats(rows if rows is not None else scenario_rows(), SNAP)


def test_host_counts_by_status():
    stats = stats_for()
    assert stats["host_counts"]["segmented"] == 2
    assert stats["host_counts"]["learning"] == 1
    assert stats["host_counts"]["unmonitored"] == 1
    assert stats["dest_host_count"] == 4


def test_reachable_hosts_by_status():
    stats = stats_for()
    assert stats["reachable_hosts_by_status"]["segmented"] == 1
    assert stats["reachable_hosts_by_status"]["learning"] == 1
    assert stats["reachable_hosts_by_status"]["unmonitored"] == 1
    assert stats["reachable_hosts_total"] == 3


def test_privileged_reachable_hosts_by_status():
    stats = stats_for()
    priv = stats["privileged_reachable_hosts_by_status"]
    assert priv["learning"] == 1
    assert priv["unmonitored"] == 1
    assert priv["segmented"] == 0
    assert stats["privileged_reachable_hosts_total"] == 2


def test_privileged_port_445_counts():
    stats = stats_for()
    entry = next(
        p for p in stats["privileged_ports"] if p["port"] == 445 and p["protocol"] == "tcp"
    )
    assert entry["hosts_reachable"] == 2
    assert entry["hosts_listening"] == 4
    assert entry["service"] == "SMB"
    assert entry["assumed"] is True


def test_privileged_blocked_everywhere_lists_fully_blocked_ports():
    rows = scenario_rows() + [probe("seg2", "segmented", 3389, "tcp", False)]
    stats = stats_for(rows)
    assert (3389, "tcp") not in stats["privileged_blocked_everywhere"]
    rows_only_blocked = [probe("seg2", "segmented", 5985, "tcp", False)]
    assert stats_for(rows_only_blocked)["privileged_blocked_everywhere"] == [(5985, "tcp")]


def test_segmented_rule_findings_top_rule_is_r1_with_one_host():
    findings = stats_for()["segmented_rule_findings"]
    assert findings[0]["rule_id"] == "r1"
    assert findings[0]["hosts"] == 1
    assert findings[0]["example_hosts"] == ["seg1"]


def test_format_ports_names_services_and_collapses_dynamic_ports():
    text = format_ports({(49700, "tcp"), (49701, "tcp"), (445, "tcp")})
    assert "445/TCP (SMB)" in text
    assert "dynamic RPC" in text
    assert "49700" not in text


def test_format_ports_single_dynamic_port_and_overflow():
    assert format_ports({(49700, "tcp")}) == "49700/TCP"
    many = {(p, "tcp") for p in range(1, 12)}
    text = format_ports(many)
    assert text.endswith("+3 more")
    assert text.count("/TCP") == 8


def test_service_name_unknown_port_is_empty():
    assert service_name(7900, "tcp") == ""
    assert service_name(445, "tcp") == "SMB"


def test_privileged_exposure_csv_has_four_rows(tmp_path: Path):
    stats = stats_for()
    path = tmp_path / "privileged.csv"
    write_privileged_exposure_csv(stats, path)
    with path.open(encoding="utf-8", newline="") as fh:
        records = list(csv.DictReader(fh))
    assert len(records) == 4
    assert {r["DestHost"] for r in records} == {"learn1", "unmon1"}


def test_report_structure_and_wording(tmp_path: Path):
    text = build_report(stats_for(), INPUT_NAME, tmp_path, SNAP)
    assert "## Summary" in text
    assert "## Privileged Ports This Host Could Reach" in text
    assert "## What to Fix" in text
    assert "probe" not in text.lower()
    assert "Top Listening Ports" not in text
    assert "reduction" not in text.lower()


def test_report_names_the_rule_and_detail_files(tmp_path: Path):
    text = build_report(stats_for(), INPUT_NAME, tmp_path, SNAP)
    assert "| r1 |" in text
    assert "src.example.com-blast-radius-2026-12-14-privileged-exposure.csv" in text
    assert "Snapshot taken: 2026-12-14 21:11 UTC" in text


def test_report_omits_trend_without_prior_runs(tmp_path: Path):
    text = build_report(stats_for(), INPUT_NAME, tmp_path, SNAP)
    assert "## Trend" not in text


def test_trend_round_trip_and_schema_filter(tmp_path: Path):
    stats = stats_for()
    write_trend_snapshot(stats, tmp_path, SNAP, "2000-01-01")
    written = json.loads((tmp_path / "data" / "Lab" / "trend-2000-01-01.json").read_text())
    assert written["schemaVersion"] == TREND_SCHEMA_VERSION
    assert written["reachableHosts"] == 3
    assert written["privilegedReachableHosts"] == 2

    text = build_report(stats, INPUT_NAME, tmp_path, SNAP)
    assert "## Trend" in text
    assert "| 2000-01-01 |" in text

    # A file from the old schema must be ignored.
    old = tmp_path / "data" / "Lab" / "trend-1999-01-01.json"
    old.write_text(json.dumps({"schemaVersion": 1, "reachableHosts": 99}))
    text = build_report(stats, INPUT_NAME, tmp_path, SNAP)
    assert "1999-01-01" not in text


def test_report_pairs_counts_with_percentages(tmp_path: Path):
    """Raw counts always carry a share, so readers can judge severity at a glance."""
    text = build_report(stats_for(), INPUT_NAME, tmp_path, SNAP)
    # Summary: 3 of the 4 destination hosts are reachable.
    assert "**3 of 4 hosts (75.0%)**" in text
    # By port: 445/TCP is reachable on 2 of the 4 hosts listening on it, and on the one
    # learning host that listens on it.
    port_445 = next(line for line in text.splitlines() if line.startswith("| 445/TCP"))
    assert "| 2 (50.0%) |" in port_445
    assert "Learning 1 (100%)" in port_445
    # Fix 1: one of the two segmented hosts is opened, by rule r1.
    assert "1 of 2 (50.0%) segmented hosts" in text
    rule_line = next(line for line in text.splitlines() if line.startswith("| r1 "))
    assert "| 1 (50.0%) |" in rule_line
