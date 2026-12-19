"""Tests for the machine-readable ``-data.json`` output, built on the report's scenario."""

import json
from pathlib import Path

from blast_radius.report import (
    DATA_SCHEMA_VERSION,
    _pct2,
    build_data,
    write_data_json,
)

from test_report import SNAP, stats_for

STATUS_KEYS = ["segmented", "learning_with_blocks", "learning", "monitored", "unmonitored"]


def data_for(rows=None):
    return build_data(stats_for(rows))


def test_summary_counts_and_percentages():
    summary = data_for()["summary"]
    assert summary["total_hosts"] == 4
    assert summary["hosts_reachable"] == 3
    assert summary["hosts_reachable_pct"] == 75.0
    assert summary["segmented_hosts"] == 2
    assert summary["segmented_reachable"] == 1
    assert summary["segmented_fully_blocked"] == 1
    assert summary["not_segmented_hosts"] == 1
    assert summary["not_segmented_reachable"] == 1
    assert summary["not_segmented_reachable_pct"] == 100.0
    assert summary["unmonitored_reachable_pct"] == 100.0


def test_protection_status_has_every_key_and_sums_to_total():
    data = data_for()
    status = data["protection_status"]
    assert status["total"] == 4
    assert sum(status[k]["total"] for k in STATUS_KEYS) == status["total"]
    assert status["segmented"]["reachable"] == 1
    assert status["learning_with_blocks"]["total"] == 0
    assert status["learning_with_blocks"]["reachable_pct"] == 0.0


def test_by_port_445_counts_and_status_breakdown():
    port = data_for()["by_port"]["tcp"]["445"]
    assert port["service"] == "SMB"
    assert port["assumed"] is True
    assert port["hosts_listening"] == 4
    assert port["hosts_reachable"] == 2
    assert port["hosts_unreachable"] == 2
    assert port["by_status"]["learning"]["hosts_reachable"] == 1
    assert set(port["by_status"]) == set(STATUS_KEYS)


def test_hosts_cover_every_destination():
    hosts = data_for()["hosts"]
    assert len(hosts) == 4
    assert hosts["seg2"]["reachable"] is False
    assert hosts["seg2"]["privileged_reachable_ports"] == []
    assert hosts["seg2"]["allow_rule_ids"] == []
    assert hosts["unmon1"]["port_source"] == "assumed"
    assert hosts["seg1"]["allow_rule_ids"] == ["r1"]
    assert hosts["seg1"]["asset_id"] == "a:seg1"
    assert hosts["learn1"]["privileged_reachable_ports"] == ["445/tcp", "3389/tcp"]


def test_segmented_rules_top_entry():
    rules = data_for()["segmented_rules"]
    assert rules[0]["rule_id"] == "r1"
    assert rules[0]["segmented_hosts_opened"] == 1
    assert rules[0]["segmented_hosts_opened_pct"] == 50.0
    assert rules[0]["ports"] == ["49700/tcp"]


def test_summary_reachable_matches_host_entries():
    data = data_for()
    assert data["summary"]["hosts_reachable"] == sum(
        1 for h in data["hosts"].values() if h["reachable"]
    )


def test_caveats_and_top_level_fields():
    data = data_for()
    assert data["schema_version"] == DATA_SCHEMA_VERSION
    assert data["snapshot_taken"] == SNAP["generatedAt"]
    assert data["source"]["host"] == "src.example.com"
    assert data["caveats"]["assumed_hosts"] == 1
    assert data["caveats"]["break_glass_active"] is False
    assert data["caveats"]["ot_switch_rules"] == 0


def test_pct2_handles_zero_denominator_and_rounds():
    assert _pct2(0, 0) == 0.0
    assert _pct2(1, 2478) == 0.04
    assert _pct2(1, 3) == 33.33


def test_write_data_json_round_trips(tmp_path: Path):
    path = tmp_path / "nested" / "out-data.json"
    write_data_json(stats_for(), path)
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded == data_for()
