"""Markdown report, remediation CSVs, and run-over-run trend snapshot.

Deliberately split three ways: :func:`compute_stats` does all the aggregation and
returns one dict; :func:`build_report` renders markdown from that dict; and
:func:`write_trend_snapshot` serialises the same dict to JSON. Because both outputs
read the identical structure, the prose and the trend data cannot drift apart.

All figures in the report are host counts. The per-probe CSV is written elsewhere and
is not affected by anything in this module.
"""

from __future__ import annotations

import csv
import json
import logging
from collections import defaultdict
from collections.abc import Iterable
from datetime import date, datetime, timezone
from pathlib import Path

from .ports import assumed_ports
from .zn_model import (
    COMMON_PRIVILEGED_TCP_PORTS,
    COMMON_PRIVILEGED_UDP_PORTS,
    EPHEMERAL_PORT_FLOOR,
    PROTOCOL_NAMES,
    PROTOCOL_TCP,
    PROTOCOL_UDP,
    STATUS_LEARNING,
    STATUS_LEARNING_WITH_BLOCKS,
    STATUS_MONITORED,
    STATUS_ORDER,
    STATUS_SEGMENTED,
    STATUS_UNMONITORED,
    parse_port_string,
    service_name,
)

log = logging.getLogger("zn.report")

TREND_SCHEMA_VERSION = 2
MAX_TREND_RUNS = 4

# Table limits in the report. The CSVs always hold the complete lists.
RULE_TABLE_LIMIT = 15
HOST_TABLE_LIMIT = 25
UNMONITORED_NAME_LIMIT = 25
FORMAT_PORTS_LIMIT = 8

NO_RULE_LABEL = "(no matching rule recorded)"

# Human labels for protection statuses, in the order the report lists them: least
# protected first. Learning (with blocks) sits above plain learning because it has
# some enforcement in place.
STATUS_LABELS = {
    STATUS_SEGMENTED: "Segmented",
    STATUS_LEARNING_WITH_BLOCKS: "Learning (with blocks)",
    STATUS_LEARNING: "Learning",
    STATUS_MONITORED: "Monitored only",
    STATUS_UNMONITORED: "Unmonitored",
}
REPORT_STATUS_ORDER = [
    STATUS_SEGMENTED,
    STATUS_LEARNING_WITH_BLOCKS,
    STATUS_LEARNING,
    STATUS_MONITORED,
    STATUS_UNMONITORED,
]
# Statuses where nothing blocks the source from the host by default-deny.
NOT_SEGMENTED_STATUSES = (STATUS_LEARNING_WITH_BLOCKS, STATUS_LEARNING, STATUS_MONITORED)

UNMONITORED_MARK = "\\*"


def pct(numerator: int, denominator: int) -> float:
    """Percentage, tolerating a zero denominator."""
    return (numerator / denominator * 100.0) if denominator else 0.0


def _fmt(n: int) -> str:
    return f"{n:,}"


def _count(n: int, noun: str) -> str:
    """'1 host', '2 hosts'."""
    return f"{_fmt(n)} {noun}" + ("" if n == 1 else "s")


def _are(n: int) -> str:
    return "is" if n == 1 else "are"


def _join_and(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _p(n: int, total: int) -> str:
    """'12.9%' -- the share a count represents of its denominator.

    A nonzero count never rounds down to '0.0%' (that would read as no exposure), and
    the exact ends of the scale drop the decimal so a column of '100%' stays readable.
    """
    value = pct(n, total)
    if n and value < 0.1:
        return "<0.1%"
    if n == total and total:
        return "100%"
    if not n:
        return "0%"
    return f"{value:.1f}%"


def _cell(n: int, total: int) -> str:
    """'count (pct%)' for a host-count cell."""
    return f"{_fmt(n)} ({_p(n, total)})"


def _of(n: int, total: int) -> str:
    """'365 of 2,821 (12.9%)' -- a count, its denominator and the share."""
    return f"{_fmt(n)} of {_fmt(total)} ({_p(n, total)})"


def _port_label(port: int, protocol: str) -> str:
    name = service_name(port, protocol)
    base = f"{port}/{protocol.upper()}"
    return f"{base} ({name})" if name else base


def format_ports(ports: Iterable[tuple[int, str]]) -> str:
    """Render (port, protocol) pairs compactly for a table cell.

    Service ports are listed individually, e.g. ``445/TCP (SMB)``. Every port at or
    above the ephemeral floor is collapsed into one item, so a host with dozens of
    dynamic RPC ports does not fill the cell. At most ``FORMAT_PORTS_LIMIT`` items are
    shown, followed by ``+K more``.
    """
    unique = sorted(set(ports))
    items = [_port_label(p, proto) for p, proto in unique if p < EPHEMERAL_PORT_FLOOR]

    dynamic = [(p, proto) for p, proto in unique if p >= EPHEMERAL_PORT_FLOOR]
    if len(dynamic) == 1:
        items.append(_port_label(*dynamic[0]))
    elif dynamic:
        items.append(f"dynamic RPC 49152–65535 ({_fmt(len(dynamic))} ports)")

    if len(items) > FORMAT_PORTS_LIMIT:
        hidden = len(items) - FORMAT_PORTS_LIMIT
        items = items[:FORMAT_PORTS_LIMIT] + [f"+{hidden} more"]
    return ", ".join(items)


def _count_by_status(hosts: Iterable[str], host_status: dict[str, str]) -> dict[str, int]:
    counts = {s: 0 for s in STATUS_ORDER}
    for host in hosts:
        status = host_status[host]
        counts[status] = counts.get(status, 0) + 1
    return counts


def compute_stats(rows: list[dict], snap: dict) -> dict:
    """Aggregate per-probe rows into host- and port-level figures for the report."""
    # Protection status per destination host. A host's status is the same on every row.
    host_status: dict[str, str] = {}
    for row in rows:
        host_status[row["DestHost"]] = row["DestAssetStatus"]

    host_counts = _count_by_status(host_status, host_status)

    reachable_hosts = {r["DestHost"] for r in rows if r["Succeeded"] == "TRUE"}
    reachable_by_status = _count_by_status(reachable_hosts, host_status)

    # Privileged = this environment's configured privileged-port settings unioned with
    # a hard-coded list of common lateral-movement ports. Computed for reporting only;
    # the environment's settings are never modified. Matched on (port, protocol).
    env_privileged = snap.get("settings", {}).get("privilegedPorts") or {}
    tcp_name, udp_name = PROTOCOL_NAMES[PROTOCOL_TCP], PROTOCOL_NAMES[PROTOCOL_UDP]
    privileged_keys = {
        (port, tcp_name)
        for port in set(parse_port_string(env_privileged.get("tcpPorts")))
        | set(COMMON_PRIVILEGED_TCP_PORTS)
    } | {
        (port, udp_name)
        for port in set(parse_port_string(env_privileged.get("udpPorts")))
        | set(COMMON_PRIVILEGED_UDP_PORTS)
    }

    listening: dict[tuple[int, str], set[str]] = defaultdict(set)
    reachable: dict[tuple[int, str], set[str]] = defaultdict(set)
    assumed: set[tuple[int, str]] = set()
    host_privileged: dict[str, set[tuple[int, str]]] = defaultdict(set)
    host_privileged_listening: dict[str, set[tuple[int, str]]] = defaultdict(set)
    privileged_exposure_rows: list[dict] = []

    for row in rows:
        key = (int(row["Port"]), row["Protocol"])
        if key not in privileged_keys:
            continue
        host = row["DestHost"]
        listening[key].add(host)
        host_privileged_listening[host].add(key)
        if row["Succeeded"] != "TRUE":
            continue
        reachable[key].add(host)
        if row["PortSource"] == "assumed":
            assumed.add(key)
        host_privileged[host].add(key)
        privileged_exposure_rows.append({
            "DestHost": host,
            "DestAssetStatus": row["DestAssetStatus"],
            "Port": key[0],
            "Protocol": key[1],
            "Service": service_name(*key),
            "PortSource": row["PortSource"],
            "MatchedRuleIds": row["MatchedRuleIds"],
        })
    privileged_exposure_rows.sort(key=lambda r: (r["DestHost"], r["Port"], r["Protocol"]))

    privileged_ports = []
    for key, hosts in listening.items():
        reached = reachable.get(key, set())
        privileged_ports.append({
            "port": key[0],
            "protocol": key[1],
            "service": service_name(*key),
            "hosts_listening": len(hosts),
            "hosts_reachable": len(reached),
            "reachable_by_status": _count_by_status(reached, host_status),
            "listening_by_status": _count_by_status(hosts, host_status),
            "assumed": key in assumed,
        })
    privileged_ports.sort(key=lambda p: (-p["hosts_reachable"], p["port"], p["protocol"]))
    privileged_blocked_everywhere = sorted(
        (p["port"], p["protocol"]) for p in privileged_ports if p["hosts_reachable"] == 0
    )

    privileged_by_host = {
        host: {
            "status": host_status[host],
            "ports": sorted(keys),
            "listening": len(host_privileged_listening[host]),
        }
        for host, keys in host_privileged.items()
    }
    privileged_reachable_by_status = _count_by_status(privileged_by_host, host_status)

    # Segmented destinations that are still reachable, with their open ports.
    segmented_pairs: dict[str, set[tuple[int, str]]] = defaultdict(set)
    for row in rows:
        if row["DestAssetStatus"] == STATUS_SEGMENTED and row["Succeeded"] == "TRUE":
            segmented_pairs[row["DestHost"]].add((int(row["Port"]), row["Protocol"]))

    segmented_open_ports = {h: sorted({p for p, _ in pairs}) for h, pairs in segmented_pairs.items()}

    # Standing service ports only. Ephemeral RPC churn is reported separately: one
    # permissive rule can leave many segmented hosts reachable on short-lived ports.
    segmented_service_pairs = {
        h: sorted(k for k in pairs if k[0] < EPHEMERAL_PORT_FLOOR)
        for h, pairs in segmented_pairs.items()
    }
    segmented_service_pairs = {h: v for h, v in segmented_service_pairs.items() if v}
    segmented_service_ports = {
        h: sorted({p for p, _ in pairs}) for h, pairs in segmented_service_pairs.items()
    }
    segmented_ephemeral_only = len(segmented_pairs) - len(segmented_service_pairs)

    # Which allow rules let traffic through to segmented hosts. A row can match several
    # rules, so each rule is credited with the host and port.
    rule_map: dict[str, dict] = {}
    for row in rows:
        if row["DestAssetStatus"] != STATUS_SEGMENTED or row["Succeeded"] != "TRUE":
            continue
        rule_ids = [r for r in row["MatchedRuleIds"].split(";") if r] or [NO_RULE_LABEL]
        for rule_id in rule_ids:
            entry = rule_map.setdefault(rule_id, {"hosts": set(), "ports": set()})
            entry["hosts"].add(row["DestHost"])
            entry["ports"].add((int(row["Port"]), row["Protocol"]))
    segmented_rule_findings = sorted(
        (
            {
                "rule_id": rule_id,
                "hosts": len(entry["hosts"]),
                "ports": entry["ports"],
                "example_hosts": sorted(entry["hosts"])[:3],
            }
            for rule_id, entry in rule_map.items()
        ),
        key=lambda f: (-f["hosts"], f["rule_id"]),
    )

    unmonitored_hosts = sorted(h for h, s in host_status.items() if s == STATUS_UNMONITORED)

    # Accuracy caveats.
    uncertain_rows = sum(1 for r in rows if r["Uncertain"] == "TRUE")
    assumed_rows = sum(1 for r in rows if r["PortSource"] == "assumed")
    assumed_hosts = {r["DestHost"] for r in rows if r["PortSource"] == "assumed"}
    assumed_port_list = [
        f"{port}/{PROTOCOL_NAMES.get(protocol, protocol).upper()}"
        for port, protocol in assumed_ports(env_privileged)
    ]

    break_glass = (snap.get("settings", {}).get("breakGlass") or {}).get("agentConfig") or {}

    reason_counts: dict[str, int] = defaultdict(int)
    for row in rows:
        if row["Succeeded"] != "TRUE":
            reason_counts[row["Reason"]] += 1

    # Per-host aggregate for every destination (the machine-readable JSON reads this).
    host_asset_id: dict[str, str] = {}
    host_rows: dict[str, int] = defaultdict(int)
    host_reachable_rows: dict[str, int] = defaultdict(int)
    host_assumed: set[str] = set()
    host_allow_rules: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        host = row["DestHost"]
        host_asset_id.setdefault(host, row["DestAssetId"])
        host_rows[host] += 1
        if row["PortSource"] == "assumed":
            host_assumed.add(host)
        if row["Succeeded"] == "TRUE":
            host_reachable_rows[host] += 1
            host_allow_rules[host].update(r for r in row["MatchedRuleIds"].split(";") if r)
    host_details = {
        host: {
            "asset_id": host_asset_id[host],
            "status": host_status[host],
            "port_source": "assumed" if host in host_assumed else "listening",
            "reachable": host in reachable_hosts,
            "ports_evaluated": host_rows[host],
            "ports_reachable": host_reachable_rows[host],
            "privileged_ports_listening": len(host_privileged_listening.get(host, ())),
            "privileged_ports_reachable": len(host_privileged.get(host, ())),
            "privileged_reachable_ports": [
                f"{port}/{proto}" for port, proto in sorted(host_privileged.get(host, ()))
            ],
            "allow_rule_ids": sorted(host_allow_rules.get(host, ())),
        }
        for host in sorted(host_status)
    }

    return {
        "source_host": rows[0]["SourceHost"] if rows else "",
        "source_asset_id": rows[0]["SourceAssetId"] if rows else "",
        "source_status": rows[0]["SourceAssetStatus"] if rows else "",
        "environment": snap.get("environmentName", ""),
        "snapshot_generated_at": snap.get("generatedAt", ""),
        "dest_host_count": len(host_status),
        "host_counts": host_counts,
        "reachable_hosts_total": len(reachable_hosts),
        "reachable_hosts_by_status": reachable_by_status,
        "privileged_reachable_hosts_total": len(privileged_by_host),
        "privileged_reachable_hosts_by_status": privileged_reachable_by_status,
        "privileged_ports": privileged_ports,
        "privileged_blocked_everywhere": privileged_blocked_everywhere,
        "privileged_by_host": privileged_by_host,
        "privileged_exposure_rows": privileged_exposure_rows,
        "segmented_rule_findings": segmented_rule_findings,
        "segmented_open_ports": segmented_open_ports,
        "segmented_service_pairs": segmented_service_pairs,
        "segmented_service_ports": segmented_service_ports,
        "segmented_ephemeral_only": segmented_ephemeral_only,
        "unmonitored_hosts": unmonitored_hosts,
        "reason_counts": dict(reason_counts),
        "uncertain_rows": uncertain_rows,
        "assumed_rows": assumed_rows,
        "assumed_hosts": len(assumed_hosts),
        "assumed_port_list": assumed_port_list,
        "break_glass": break_glass,
        "switch_rule_counts": {
            k: len(v) for k, v in (snap.get("switchRules") or {}).items()
        },
        "host_details": host_details,
    }


# --------------------------------------------------------------------- trends

def trend_dir(script_dir: Path, snap: dict) -> Path:
    return script_dir / "data" / (snap.get("environmentName") or "unknown")


def load_recent_trends(script_dir: Path, snap: dict, before: str, limit: int = MAX_TREND_RUNS - 1):
    """Load prior trend snapshots, newest first, excluding today's.

    Excluding the current date means a same-day re-run compares against the previous
    run rather than against itself. Files written under an older schema are skipped,
    since their fields do not line up with the current report.
    """
    directory = trend_dir(script_dir, snap)
    if not directory.is_dir():
        return []

    found = []
    for path in directory.glob("trend-*.json"):
        run_date = path.stem.removeprefix("trend-")
        if run_date >= before:
            continue
        try:
            with path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            log.debug("Skipping unreadable trend file %s", path)
            continue
        if not isinstance(data, dict) or data.get("schemaVersion") != TREND_SCHEMA_VERSION:
            log.debug("Skipping trend file with a different schema: %s", path)
            continue
        found.append((run_date, data))
    found.sort(key=lambda kv: kv[0], reverse=True)
    return found[:limit]


def write_trend_snapshot(stats: dict, script_dir: Path, snap: dict, run_date: str) -> None:
    """Persist the aggregation so later runs can show movement over time."""
    directory = trend_dir(script_dir, snap)
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schemaVersion": TREND_SCHEMA_VERSION,
        "runDate": run_date,
        "sourceHost": stats["source_host"],
        "destHostCount": stats["dest_host_count"],
        "hostCounts": stats["host_counts"],
        "reachableHosts": stats["reachable_hosts_total"],
        "privilegedReachableHosts": stats["privileged_reachable_hosts_total"],
        "reachableHostsByStatus": stats["reachable_hosts_by_status"],
        "segmentedStillReachable": len(stats["segmented_open_ports"]),
    }
    path = directory / f"trend-{run_date}.json"
    with path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
    log.info("Wrote trend snapshot %s", path)


# --------------------------------------------------------------------- report

def _snapshot_time(raw: str) -> str:
    try:
        when = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return raw or "unknown"
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _summary(stats: dict) -> str:
    """Two to four sentences that state the finding in plain terms."""
    host = stats["source_host"]
    total = stats["dest_host_count"]
    reach_total = stats["reachable_hosts_total"]
    reach = stats["reachable_hosts_by_status"]
    counts = stats["host_counts"]

    sentences = [
        f"If **{host}** were compromised, it could reach "
        f"**{_fmt(reach_total)} of {_fmt(total)} hosts ({_p(reach_total, total)})** in this "
        "environment."
    ]

    priv_total = stats["privileged_reachable_hosts_total"]
    if priv_total:
        services = [
            p["service"] or f"{p['port']}/{p['protocol'].upper()}"
            for p in stats["privileged_ports"]
            if p["hosts_reachable"]
        ][:3]
        sentences.append(
            f"**{_fmt(priv_total)} ({_p(priv_total, total)} of all hosts)** "
            f"{_are(priv_total)} reachable on privileged ports such as {_join_and(services)}."
        )

    segmented_total = counts.get(STATUS_SEGMENTED, 0)
    segmented_open = reach.get(STATUS_SEGMENTED, 0)
    not_segmented = sum(reach.get(s, 0) for s in NOT_SEGMENTED_STATUSES)
    unmonitored_open = reach.get(STATUS_UNMONITORED, 0)

    not_segmented_total = sum(counts.get(s, 0) for s in NOT_SEGMENTED_STATUSES)
    unmonitored_total = counts.get(STATUS_UNMONITORED, 0)

    remaining = []
    if not_segmented:
        remaining.append(
            f"{_of(not_segmented, not_segmented_total)} hosts that are learning or only "
            "monitored"
        )
    if unmonitored_open:
        remaining.append(f"{_of(unmonitored_open, unmonitored_total)} unmonitored hosts")
    if segmented_open:
        remaining.append(
            f"{_of(segmented_open, segmented_total)} segmented hosts left open by allow rules"
        )

    if segmented_total:
        blocked = segmented_total - segmented_open
        clause = (
            f"Segmentation fully blocks it from **{_of(blocked, segmented_total)} "
            "segmented hosts**"
        )
        if remaining:
            clause += "; the remaining exposure comes from " + _join_and(remaining)
        sentences.append(clause + ".")
    elif remaining:
        sentences.append("The remaining exposure comes from " + _join_and(remaining) + ".")

    return " ".join(sentences)


def build_report(stats: dict, input_name: str, script_dir: Path, snap: dict) -> str:
    """Render the markdown report."""
    run_date = date.today().isoformat()
    priors = load_recent_trends(script_dir, snap, before=run_date)
    stem = input_name.removesuffix(".csv")
    privileged_csv = f"{stem}-privileged-exposure.csv"
    remediation_csv = f"{stem}-segmented-remediation.csv"

    counts = stats["host_counts"]
    reach = stats["reachable_hosts_by_status"]
    priv_reach = stats["privileged_reachable_hosts_by_status"]
    total_hosts = stats["dest_host_count"]
    reach_total = stats["reachable_hosts_total"]
    priv_total = stats["privileged_reachable_hosts_total"]

    out: list[str] = []
    add = out.append

    # ------------------------------------------------------------------ header
    add("# Blast Radius Report")
    add("")
    bg = stats["break_glass"]
    if bg.get("allowInbound") or bg.get("allowOutbound"):
        add(
            "**Warning: break-glass is active in this environment.** Firewall enforcement is "
            "bypassed, so reachability below reflects that bypass rather than the configured "
            "policy. Resolve break-glass before drawing conclusions."
        )
        add("")
    source_label = STATUS_LABELS.get(stats["source_status"], stats["source_status"])
    add(f"Source host: {stats['source_host']} (protection status: {source_label})  ")
    add(f"Environment: {stats['environment']}  ")
    add(f"Snapshot taken: {_snapshot_time(stats['snapshot_generated_at'])}  ")
    add(
        f"Detail files: `{input_name}`, `{privileged_csv}`, `{remediation_csv}`"
    )
    add("")

    # ----------------------------------------------------------------- summary
    add("## Summary")
    add("")
    add(_summary(stats))
    add("")

    # ------------------------------------------------- reachable by status
    add("## Reachable Hosts by Protection Status")
    add("")
    add("| Status | Hosts | Reachable (any port) | Reachable on privileged ports |")
    add("|---|---|---|---|")
    for status in REPORT_STATUS_ORDER:
        n = counts.get(status, 0)
        if not n:
            continue
        label = STATUS_LABELS[status]
        if status == STATUS_UNMONITORED:
            label += UNMONITORED_MARK
        add(
            f"| {label} | {_fmt(n)} | {_cell(reach.get(status, 0), n)} | "
            f"{_cell(priv_reach.get(status, 0), n)} |"
        )
    add(
        f"| **Total** | **{_fmt(total_hosts)}** | **{_cell(reach_total, total_hosts)}** | "
        f"**{_cell(priv_total, total_hosts)}** |"
    )
    if counts.get(STATUS_UNMONITORED, 0):
        add("")
        add(
            f"{UNMONITORED_MARK} Unmonitored hosts have no agent, so their open ports are "
            "unknown; a standard set of high-risk ports is assumed open (see Caveats)."
        )
    add("")

    # ------------------------------------------------ privileged ports
    add("## Privileged Ports This Host Could Reach")
    add("")
    add(
        "Privileged ports are the ports an attacker would use to move laterally: this "
        "environment's privileged-port setting plus a built-in list of common administrative "
        "and database ports."
    )
    add("")

    reachable_ports = [p for p in stats["privileged_ports"] if p["hosts_reachable"]]
    if not reachable_ports:
        add("No privileged port is reachable from this host.")
        add("")
    else:
        add("### By port")
        add("")
        add(
            "| Port | Service | Hosts reachable (of listening) | Hosts listening | "
            "Reachable by status (of listening in that status) |"
        )
        add("|---|---|---|---|---|")
        for p in reachable_ports:
            bits = []
            for status in REPORT_STATUS_ORDER:
                n = p["reachable_by_status"].get(status, 0)
                if not n:
                    continue
                mark = UNMONITORED_MARK if status == STATUS_UNMONITORED else ""
                listening_n = p["listening_by_status"].get(status, 0)
                bits.append(f"{STATUS_LABELS[status]} {_cell(n, listening_n)}{mark}")
            add(
                f"| {p['port']}/{p['protocol'].upper()} | {p['service'] or '—'} | "
                f"{_cell(p['hosts_reachable'], p['hosts_listening'])} | "
                f"{_fmt(p['hosts_listening'])} | "
                f"{' · '.join(bits)} |"
            )
        blocked = stats["privileged_blocked_everywhere"]
        if blocked:
            add("")
            add(f"Blocked on every host: {format_ports(blocked)}")
        add("")

        add("### By host")
        add("")
        # Unmonitored hosts all carry the same assumed port set, so listing them one per
        # row would bury the observed exposure. They get one summary line instead (and
        # are named under What to Fix).
        all_hosts = stats["privileged_by_host"]
        unmonitored_count = sum(
            1 for info in all_hosts.values() if info["status"] == STATUS_UNMONITORED
        )
        ranked = sorted(
            ((h, i) for h, i in all_hosts.items() if i["status"] != STATUS_UNMONITORED),
            key=lambda kv: (-len(kv[1]["ports"]), kv[0]),
        )
        if ranked:
            add(
                "| Host | Status | Privileged ports reachable (of listening) | "
                "Privileged ports reachable |"
            )
            add("|---|---|---|---|")
            for host, info in ranked[:HOST_TABLE_LIMIT]:
                add(
                    f"| {host} | {STATUS_LABELS[info['status']]} | "
                    f"{_of(len(info['ports']), info['listening'])} | "
                    f"{format_ports(info['ports'])} |"
                )
            add("")
            if len(ranked) > HOST_TABLE_LIMIT:
                add(
                    f"Showing {_fmt(HOST_TABLE_LIMIT)} of {_fmt(len(ranked))} monitored hosts."
                )
                add("")
        if unmonitored_count:
            add(
                f"Plus {_count(unmonitored_count, 'unmonitored host')} "
                f"({_p(unmonitored_count, total_hosts)} of all hosts), each assumed reachable "
                "on the standard high-risk port set (listed under Caveats)."
            )
            add("")
        add(f"The full host-by-port list is in `{privileged_csv}`.")
        add("")

    # ------------------------------------------------------------- what to fix
    add("## What to Fix")
    add("")
    fix_count = 0

    rule_findings = stats["segmented_rule_findings"]
    if rule_findings:
        fix_count += 1
        seg_open = reach.get(STATUS_SEGMENTED, 0)
        seg_total = counts.get(STATUS_SEGMENTED, 0)
        add("### 1. Rules that open segmented hosts")
        add("")
        responsible = "These allow rules are" if len(rule_findings) != 1 else "This allow rule is"
        add(
            f"{_of(seg_open, seg_total)} segmented hosts {_are(seg_open)} reachable from "
            "this host. "
            f"{responsible} responsible. Review each in the portal (Rules → search by ID):"
        )
        add("")
        add("| Rule ID | Segmented hosts opened (of all segmented) | Ports | Example hosts |")
        add("|---|---|---|---|")
        for finding in rule_findings[:RULE_TABLE_LIMIT]:
            add(
                f"| {finding['rule_id']} | {_cell(finding['hosts'], seg_total)} | "
                f"{format_ports(finding['ports'])} | {', '.join(finding['example_hosts'])} |"
            )
        if len(rule_findings) > RULE_TABLE_LIMIT:
            add("")
            add(f"Showing {RULE_TABLE_LIMIT} of {_fmt(len(rule_findings))} rules.")
        add("")

    service_pairs = stats["segmented_service_pairs"]
    ephemeral_only = stats["segmented_ephemeral_only"]
    seg_total = counts.get(STATUS_SEGMENTED, 0)
    if service_pairs or ephemeral_only:
        fix_count += 1
        add("### 2. Segmented hosts reachable on service ports")
        add("")
        if service_pairs:
            add(
                f"{_of(len(service_pairs), seg_total)} segmented hosts "
                f"{_are(len(service_pairs))} reachable on a standing service port. The full "
                "list is in "
                f"`{remediation_csv}`."
            )
            add("")
            add("| Host | Service ports reachable |")
            add("|---|---|")
            ranked_service = sorted(service_pairs.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            for host, pairs in ranked_service[:HOST_TABLE_LIMIT]:
                add(f"| {host} | {format_ports(pairs)} |")
            if len(ranked_service) > HOST_TABLE_LIMIT:
                add("")
                add(f"Showing {HOST_TABLE_LIMIT} of {_fmt(len(ranked_service))} hosts.")
        else:
            add("No segmented host is reachable on a standing service port.")
        if ephemeral_only:
            add("")
            add(
                f"{_of(ephemeral_only, seg_total)} segmented hosts {_are(ephemeral_only)} "
                "reachable only on dynamic RPC ports. This usually comes from one permissive rule, "
                "listed under item 1."
            )
        add("")

    not_segmented_open = sum(reach.get(s, 0) for s in NOT_SEGMENTED_STATUSES)
    if not_segmented_open:
        fix_count += 1
        priv_not_segmented = sum(
            1 for info in stats["privileged_by_host"].values()
            if info["status"] in NOT_SEGMENTED_STATUSES
        )
        add("### 3. Complete segmentation")
        add("")
        not_segmented_total = sum(counts.get(s, 0) for s in NOT_SEGMENTED_STATUSES)
        clause = (
            f"{_of(not_segmented_open, not_segmented_total)} hosts that are learning or only "
            "monitored are reachable, and nothing blocks this host from them"
        )
        if priv_not_segmented:
            clause += (
                f"; {_of(priv_not_segmented, not_segmented_open)} of these "
                f"{_are(priv_not_segmented)} reachable on privileged ports"
            )
        add(
            f"{clause}. Moving them to segmented is the largest gain in protection available."
        )
        add("")

    unmonitored = stats["unmonitored_hosts"]
    if unmonitored:
        fix_count += 1
        add("### 4. Bring unmonitored hosts under monitoring")
        add("")
        add(
            f"{_of(len(unmonitored), total_hosts)} destination hosts "
            f"{'is' if len(unmonitored) == 1 else 'are'} not monitored, so nothing is enforced "
            "on them and their open ports are unknown:"
        )
        add("")
        shown = ", ".join(unmonitored[:UNMONITORED_NAME_LIMIT])
        hidden = len(unmonitored) - UNMONITORED_NAME_LIMIT
        if hidden > 0:
            shown += f", +{_fmt(hidden)} more"
        add(shown)
        add("")

    if not fix_count:
        add("No exposure was found that needs action from this host.")
        add("")

    # ------------------------------------------------------------------ trend
    if priors:
        add("## Trend")
        add("")
        add(
            "| Run date | Hosts reachable (of all) | Reachable on privileged ports (of all) | "
            "Segmented hosts still reachable (of segmented) |"
        )
        add("|---|---|---|---|")
        add(
            f"| {run_date} (current) | {_cell(reach_total, total_hosts)} | "
            f"{_cell(priv_total, total_hosts)} | "
            f"{_cell(len(stats['segmented_open_ports']), counts.get(STATUS_SEGMENTED, 0))} |"
        )
        for run, data in priors:
            run_total = data.get("destHostCount", 0)
            run_segmented = (data.get("hostCounts") or {}).get(STATUS_SEGMENTED, 0)
            add(
                f"| {run} | {_cell(data.get('reachableHosts', 0), run_total)} | "
                f"{_cell(data.get('privilegedReachableHosts', 0), run_total)} | "
                f"{_cell(data.get('segmentedStillReachable', 0), run_segmented)} |"
            )
        add("")

    # ---------------------------------------------------------------- caveats
    add("## Caveats")
    add("")
    add(
        "- Simulated from Zero Networks policy only. Other controls, such as network "
        "firewalls, are not accounted for."
    )
    if stats["assumed_rows"]:
        add(
            f"- **Assumed ports:** {_count(stats['assumed_hosts'], 'unmonitored host')} "
            f"({_p(stats['assumed_hosts'], total_hosts)} of all hosts) "
            f"{'has' if stats['assumed_hosts'] == 1 else 'have'} no agent, so their listening "
            "ports are unknown. A standard high-risk port set "
            "plus this environment's privileged ports was evaluated for them instead: "
            f"{', '.join(stats['assumed_port_list'])}. These ports may not actually be open."
        )
    if stats["uncertain_rows"]:
        add(
            f"- **Uncertain verdicts:** some rules use FQDN, domain or cloud service-tag "
            "entities that cannot be resolved offline. Those rows are marked "
            "`Uncertain` = TRUE in the CSV, and their verdict could change on the agent."
        )
    add("- Process scoping is only evaluated for inbound rules.")
    add("- Only the connection-initiating direction is modelled.")
    switch_total = sum(stats["switch_rule_counts"].values())
    if switch_total == 0:
        add(
            "- **OT/IoT:** this environment has no switch rules, so no OT-specific enforcement "
            "was exercised. OT assets were evaluated using host-firewall rules only."
        )
    add("")

    return "\n".join(out) + "\n"


def write_remediation_csv(stats: dict, path: Path) -> None:
    """Write the segmented-but-reachable host list as its own CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    service = stats["segmented_service_ports"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["DestHost", "OpenServicePorts", "OpenEphemeralPorts"])
        # Most-exposed first, so the file is actionable from the top rather than
        # alphabetical with the real findings scattered through it.
        ranked = sorted(
            stats["segmented_open_ports"].items(),
            key=lambda kv: (-len(service.get(kv[0], ())), -len(kv[1]), kv[0]),
        )
        for host, ports in ranked:
            svc = service.get(host, [])
            eph = [p for p in ports if p not in set(svc)]
            writer.writerow([
                host,
                ";".join(str(p) for p in svc),
                ";".join(str(p) for p in eph),
            ])
    log.info("Wrote %s (%d hosts)", path, len(stats["segmented_open_ports"]))


PRIVILEGED_EXPOSURE_COLUMNS = [
    "DestHost", "DestAssetStatus", "Port", "Protocol", "Service", "PortSource", "MatchedRuleIds",
]


def write_privileged_exposure_csv(stats: dict, path: Path) -> None:
    """Write one row per reachable privileged port, for every reachable host."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(PRIVILEGED_EXPOSURE_COLUMNS)
        for row in stats["privileged_exposure_rows"]:
            writer.writerow([row[col] for col in PRIVILEGED_EXPOSURE_COLUMNS])
    log.info("Wrote %s (%d rows)", path, len(stats["privileged_exposure_rows"]))


# ----------------------------------------------------------------------- JSON

DATA_SCHEMA_VERSION = 1

# Snake_case keys for the JSON, one per protection status.
STATUS_KEYS = {
    STATUS_SEGMENTED: "segmented",
    STATUS_LEARNING_WITH_BLOCKS: "learning_with_blocks",
    STATUS_LEARNING: "learning",
    STATUS_MONITORED: "monitored",
    STATUS_UNMONITORED: "unmonitored",
}


def _pct2(n: int, d: int) -> float:
    """Percentage (0-100) rounded to 2 decimals; 0.0 when the denominator is zero."""
    return round(n / d * 100, 2) if d else 0.0


def _port_status_entry(listening: int, reached: int) -> dict:
    return {
        "hosts_listening": listening,
        "hosts_reachable": reached,
        "hosts_reachable_pct": _pct2(reached, listening),
        "hosts_unreachable": listening - reached,
    }


def build_data(stats: dict, run_date: str | None = None) -> dict:
    """Machine-readable figures. Built only from :func:`compute_stats` output, so the
    JSON and the Markdown report cannot disagree."""
    counts = stats["host_counts"]
    reach = stats["reachable_hosts_by_status"]
    priv_reach = stats["privileged_reachable_hosts_by_status"]
    total = stats["dest_host_count"]
    reach_total = stats["reachable_hosts_total"]
    priv_total = stats["privileged_reachable_hosts_total"]
    bg = stats["break_glass"]

    seg_total = counts.get(STATUS_SEGMENTED, 0)
    seg_reach = reach.get(STATUS_SEGMENTED, 0)
    not_seg_total = sum(counts.get(s, 0) for s in NOT_SEGMENTED_STATUSES)
    not_seg_reach = sum(reach.get(s, 0) for s in NOT_SEGMENTED_STATUSES)
    unmon_total = counts.get(STATUS_UNMONITORED, 0)
    unmon_reach = reach.get(STATUS_UNMONITORED, 0)

    summary = {
        "total_hosts": total,
        "hosts_reachable": reach_total,
        "hosts_reachable_pct": _pct2(reach_total, total),
        "privileged_hosts_reachable": priv_total,
        "privileged_hosts_reachable_pct": _pct2(priv_total, total),
        "segmented_hosts": seg_total,
        "segmented_fully_blocked": seg_total - seg_reach,
        "segmented_fully_blocked_pct": _pct2(seg_total - seg_reach, seg_total),
        "segmented_reachable": seg_reach,
        "segmented_reachable_pct": _pct2(seg_reach, seg_total),
        "not_segmented_hosts": not_seg_total,
        "not_segmented_reachable": not_seg_reach,
        "not_segmented_reachable_pct": _pct2(not_seg_reach, not_seg_total),
        "unmonitored_hosts": unmon_total,
        "unmonitored_reachable": unmon_reach,
        "unmonitored_reachable_pct": _pct2(unmon_reach, unmon_total),
    }

    protection_status: dict = {
        "total": total,
        "reachable": reach_total,
        "reachable_pct": _pct2(reach_total, total),
        "privileged_reachable": priv_total,
        "privileged_reachable_pct": _pct2(priv_total, total),
    }
    for status in REPORT_STATUS_ORDER:
        n = counts.get(status, 0)
        r = reach.get(status, 0)
        pr = priv_reach.get(status, 0)
        protection_status[STATUS_KEYS[status]] = {
            "total": n,
            "reachable": r,
            "reachable_pct": _pct2(r, n),
            "privileged_reachable": pr,
            "privileged_reachable_pct": _pct2(pr, n),
        }

    by_port: dict[str, dict] = {
        PROTOCOL_NAMES[PROTOCOL_TCP]: {},
        PROTOCOL_NAMES[PROTOCOL_UDP]: {},
    }
    for p in sorted(stats["privileged_ports"], key=lambda p: (p["protocol"], p["port"])):
        entry = {
            "service": p["service"],
            "assumed": p["assumed"],
            **_port_status_entry(p["hosts_listening"], p["hosts_reachable"]),
            "by_status": {
                STATUS_KEYS[s]: _port_status_entry(
                    p["listening_by_status"].get(s, 0), p["reachable_by_status"].get(s, 0)
                )
                for s in REPORT_STATUS_ORDER
            },
        }
        by_port.setdefault(p["protocol"], {})[str(p["port"])] = entry

    segmented_rules = [
        {
            "rule_id": f["rule_id"],
            "segmented_hosts_opened": f["hosts"],
            "segmented_hosts_opened_pct": _pct2(f["hosts"], seg_total),
            "ports": [f"{port}/{proto}" for port, proto in sorted(f["ports"])],
        }
        for f in stats["segmented_rule_findings"]
    ]

    hosts = {}
    for host, d in stats["host_details"].items():
        listening = d["privileged_ports_listening"]
        priv_reached = d["privileged_ports_reachable"]
        hosts[host] = {
            "asset_id": d["asset_id"],
            "status": STATUS_KEYS.get(d["status"], d["status"]),
            "port_source": d["port_source"],
            "reachable": d["reachable"],
            "ports_evaluated": d["ports_evaluated"],
            "ports_reachable": d["ports_reachable"],
            "ports_reachable_pct": _pct2(d["ports_reachable"], d["ports_evaluated"]),
            "privileged_ports_listening": listening,
            "privileged_ports_reachable": priv_reached,
            "privileged_ports_reachable_pct": _pct2(priv_reached, listening),
            "privileged_reachable_ports": d["privileged_reachable_ports"],
            "allow_rule_ids": d["allow_rule_ids"],
        }

    return {
        "schema_version": DATA_SCHEMA_VERSION,
        "run_date": run_date or date.today().isoformat(),
        "environment": stats["environment"],
        "snapshot_taken": stats["snapshot_generated_at"],
        "source": {
            "host": stats["source_host"],
            "asset_id": stats["source_asset_id"],
            "status": STATUS_KEYS.get(stats["source_status"], stats["source_status"]),
        },
        "summary": summary,
        "protection_status": protection_status,
        "by_port": by_port,
        "segmented_rules": segmented_rules,
        "hosts": hosts,
        "caveats": {
            "assumed_hosts": stats["assumed_hosts"],
            "assumed_ports": [s.lower() for s in stats["assumed_port_list"]],
            "uncertain_rows": stats["uncertain_rows"],
            "break_glass_active": bool(bg.get("allowInbound") or bg.get("allowOutbound")),
            "ot_switch_rules": sum(stats["switch_rule_counts"].values()),
        },
    }


def write_data_json(stats: dict, path: Path, run_date: str | None = None) -> None:
    """Write :func:`build_data` as UTF-8 JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(build_data(stats, run_date), fh, indent=2, ensure_ascii=False)
    log.info("Wrote %s", path)
