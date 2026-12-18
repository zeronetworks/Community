"""Blast Radius Calculator -- what would a network scan from this host find?

Simulates which ports a single host could reach across a Zero Networks environment,
and which of those Zero Networks would block. Reachability is derived by evaluating
the protection rules actually in effect on each asset, using only the Zero Networks
API. No packets are sent and no host is contacted.

  uv run blast_radius_calculator.py --sourceHost SERVER01.corp.example.com
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from .analyze import (
    CSV_COLUMNS,
    SourceHostAmbiguous,
    SourceHostNotFound,
    analyze,
    asset_display_name,
    explain_destination,
    resolve_source_host,
    rows_to_dicts,
)
from .ports import PortPolicy
from .report import (
    build_report,
    compute_stats,
    write_data_json,
    write_privileged_exposure_csv,
    write_remediation_csv,
    write_trend_snapshot,
)
from .snapshot import (
    SnapshotVersionError,
    build_snapshot,
    ensure_outbound_rules,
    load_snapshot,
    partial_path,
    rules_for_asset,
    save_snapshot,
    snapshot_path,
)
from ._paths import project_root
from .zn_client import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_REQUEST_DELAY,
    build_client,
    configure_logging,
)
from .zn_model import classify_asset, parse_port_string

log = logging.getLogger("zn.main")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--sourceHost", required=True, metavar="HOST",
        help="Hostname or FQDN to simulate the scan from. Must exist in Zero Networks.",
    )
    parser.add_argument(
        "--ports", metavar="LIST",
        help="Only evaluate these ports, e.g. '445,3389,8000-8010'. "
             "Default: every port the destination is listening on.",
    )
    parser.add_argument(
        "--excludeUdp", action="store_true",
        help="Skip UDP listening ports.",
    )
    parser.add_argument(
        "--excludeEphemeral", action="store_true",
        help="Skip ports at or above 49152 (per-boot dynamic RPC ports rather than services).",
    )
    parser.add_argument(
        "--includeInactive", action="store_true",
        help="Include assets marked inactive in the platform (stale AD objects and the like).",
    )
    parser.add_argument(
        "--includePendingRules", action="store_true",
        help="Treat AI-suggested rules awaiting review as if they were already enforced.",
    )
    parser.add_argument(
        "--refresh", action="store_true",
        help="Re-fetch the environment snapshot even if today's is already cached.",
    )
    parser.add_argument(
        "--snapshot", metavar="PATH",
        help="Analyze an existing snapshot file instead of fetching (fully offline).",
    )
    parser.add_argument(
        "--debugLogicAgainstTargetHost", metavar="HOST",
        help="Print a detailed reachability trace for this one destination and exit "
             "without writing any output files. Use it to verify a result against the portal.",
    )
    parser.add_argument(
        "--outputDir", metavar="DIR",
        help="Root directory to write results under. Default: ./output/. "
             "Results are written into a <environment>/<date> subfolder of this directory.",
    )
    parser.add_argument(
        "--batchSize", type=int, default=DEFAULT_BATCH_SIZE, metavar="N",
        help=f"Max concurrent API requests while fetching (default: {DEFAULT_BATCH_SIZE}). "
             "The Zero Networks API does not rate-limit clients, so keep this modest on "
             "production environments; raise it only to speed up a first fetch on a large estate.",
    )
    parser.add_argument(
        "--requestDelay", type=float, default=DEFAULT_REQUEST_DELAY, metavar="SECONDS",
        help="Pause each concurrent worker this long after every API request (default: "
             f"{DEFAULT_REQUEST_DELAY}). With --batchSize this caps request rate at roughly "
             "batchSize / requestDelay per second. Set 0 to disable.",
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Log HTTP requests and rule-matching detail as well as progress.",
    )
    parser.add_argument(
        "--envFile", metavar="PATH",
        help="Path to the .env file to load (default: .env in the project root).",
    )
    args = parser.parse_args(argv)
    if args.requestDelay < 0:
        parser.error("--requestDelay must be zero or positive")
    if args.batchSize < 1:
        parser.error("--batchSize must be at least 1")
    return args


async def obtain_snapshot(args, script_dir: Path):
    """Load a cached snapshot, or fetch a fresh one, returning it with its client.

    The client is returned because the source's outbound rules are fetched lazily and
    may still need it. It is None in the fully-offline ``--snapshot`` case.
    """
    if args.snapshot:
        path = Path(args.snapshot).expanduser()
        if not path.is_file():
            log.error("Snapshot file not found: %s", path)
            sys.exit(1)
        try:
            return load_snapshot(path), None, path
        except SnapshotVersionError as exc:
            # The user named this file explicitly; silently ignoring it would be wrong.
            log.error("%s", exc)
            sys.exit(1)

    env_file = Path(args.envFile).expanduser() if args.envFile else None
    client, env_name = build_client(
        script_dir, args.batchSize, env_file, request_delay=args.requestDelay
    )
    path = snapshot_path(script_dir, env_name)

    if path.is_file() and not args.refresh:
        try:
            cached = load_snapshot(path)
        except SnapshotVersionError:
            log.info("Cached snapshot is an older format; re-fetching.")
        else:
            log.info("Reusing today's cached snapshot (pass --refresh to re-fetch)")
            return cached, client, path

    log.info("Fetching environment snapshot for %s...", env_name)
    snap = await build_snapshot(
        client, env_name, include_inactive=args.includeInactive,
        resume_path=partial_path(path),
    )
    save_snapshot(snap, path)
    return snap, client, path


def write_csv(rows, path: Path) -> None:
    """Write the per-probe results."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows_to_dicts(rows))
    log.info("Wrote %s (%d rows)", path, len(rows))


async def async_main() -> int:
    args = parse_args()
    configure_logging(args.verbose)

    if args.batchSize < 1:
        log.error("--batchSize must be at least 1")
        return 1

    script_dir = project_root()
    snap, client, snap_path = await obtain_snapshot(args, script_dir)

    try:
        # ---------------------------------------------------------- source host
        try:
            source_asset = resolve_source_host(snap["assets"], args.sourceHost)
        except SourceHostAmbiguous as exc:
            log.error("%s", exc)
            log.error("Pass the full FQDN to disambiguate.")
            return 1
        except SourceHostNotFound as exc:
            log.error("%s", exc)
            return 1

        source_status = classify_asset(source_asset)
        log.info(
            "Source: %s (%s, %s)",
            asset_display_name(source_asset), source_asset.get("id"), source_status,
        )
        if source_status == "unmonitored":
            log.info(
                "Source is unmonitored, so it has no outbound enforcement; "
                "only destination inbound policy can block."
            )

        # The source's own outbound rules are the one source-specific fetch.
        if client is not None:
            source_outbound = await ensure_outbound_rules(client, snap, source_asset)
            save_snapshot(snap, snap_path)
        else:
            source_outbound = rules_for_asset(snap, source_asset["id"], "outbound")
            if not source_outbound and source_asset["id"] not in snap.get("assetOutboundRuleSet", {}):
                log.warning(
                    "Offline snapshot has no outbound rules for this source; "
                    "outbound enforcement will be under-counted. Re-run without --snapshot "
                    "to fetch them."
                )

        policy = PortPolicy(
            explicit_ports=tuple(parse_port_string(args.ports)) if args.ports else None,
            exclude_udp=args.excludeUdp,
            exclude_ephemeral=args.excludeEphemeral,
        )

        if args.debugLogicAgainstTargetHost:
            try:
                print(explain_destination(
                    snap, source_asset, source_outbound, args.debugLogicAgainstTargetHost, policy,
                    include_pending=args.includePendingRules,
                ))
            except SourceHostAmbiguous as exc:
                log.error("%s", exc)
                log.error("Pass the full FQDN to disambiguate.")
                return 1
            except SourceHostNotFound as exc:
                log.error("%s", exc)
                return 1
            return 0

        # ------------------------------------------------------------- analysis
        rows = analyze(
            snap, source_asset, source_outbound, policy,
            include_pending=args.includePendingRules,
        )
        if not rows:
            log.error("No probes were generated - check --ports and the destination set.")
            return 1

        # -------------------------------------------------------------- outputs
        run_date = datetime.now(timezone.utc).date().isoformat()
        output_root = Path(args.outputDir).expanduser() if args.outputDir else (
            script_dir / "output"
        )
        env_name = _safe(snap.get("environmentName") or "unknown")
        out_dir = output_root / env_name / run_date
        stem = f"{_safe(asset_display_name(source_asset))}-blast-radius-{run_date}"

        csv_path = out_dir / f"{stem}.csv"
        write_csv(rows, csv_path)

        stats = compute_stats(rows_to_dicts(rows), snap)
        report_path = out_dir / f"{stem}-report.md"
        report_path.write_text(
            build_report(stats, csv_path.name, script_dir, snap), encoding="utf-8"
        )
        log.info("Wrote %s", report_path)

        remediation_path = out_dir / f"{stem}-segmented-remediation.csv"
        write_remediation_csv(stats, remediation_path)

        privileged_path = out_dir / f"{stem}-privileged-exposure.csv"
        write_privileged_exposure_csv(stats, privileged_path)

        data_path = out_dir / f"{stem}-data.json"
        write_data_json(stats, data_path, run_date)

        write_trend_snapshot(stats, script_dir, snap, run_date)

        print()
        print(f"  CSV:         {csv_path}")
        print(f"  Report:      {report_path}")
        print(f"  Remediation: {remediation_path}")
        print(f"  Privileged:  {privileged_path}")
        print(f"  Data:        {data_path}")
        return 0
    finally:
        if client is not None:
            await client.aclose()


def _safe(name: str) -> str:
    """Make a hostname safe to use as a filename."""
    import re

    return re.sub(r"[^A-Za-z0-9._-]", "_", name) or "source"


def main() -> None:
    sys.exit(asyncio.run(async_main()))


if __name__ == "__main__":
    main()
