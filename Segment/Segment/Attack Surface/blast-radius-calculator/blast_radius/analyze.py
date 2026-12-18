"""Turn a snapshot plus a source host into per-probe reachability rows.

Pure computation over a snapshot -- no network access. Separated from the CLI so the
same logic can be re-run offline against a stored snapshot.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass

from .evaluate import PreparedRule, evaluate_reachability, prepare_rules, prepare_switch_rules
from .ports import Candidate, PortPolicy, assumed_ports, candidates_for_destination
from .snapshot import rules_for_asset
from .zn_model import (
    LEARNING_WITH_BLOCKS_PROTECTION_STATES,
    PROTOCOL_ANY,
    PROTOCOL_NAMES,
    RULE_ACTION_ALLOW,
    classify_asset,
    is_enforcing,
    is_ot_asset,
)

log = logging.getLogger("zn.analyze")


class SourceHostNotFound(LookupError):
    """The requested --sourceHost does not exist in this environment."""


class SourceHostAmbiguous(LookupError):
    """Several assets match the requested --sourceHost."""


@dataclass
class ProbeRow:
    """One simulated probe: source -> destination on one port."""

    SourceHost: str
    SourceAssetId: str
    SourceAssetStatus: str
    DestHost: str
    DestAssetId: str
    DestAssetStatus: str
    DestEnforcementState: str
    Port: int
    Protocol: str
    Succeeded: str
    Verdict: str
    Reason: str
    Uncertain: str
    MatchedRuleIds: str
    PortSource: str


CSV_COLUMNS = list(ProbeRow.__annotations__)


def asset_display_name(asset: dict) -> str:
    """Prefer the FQDN, which is what a scan target list would contain."""
    return asset.get("fqdn") or asset.get("name") or asset.get("id") or ""


def resolve_source_host(assets: list[dict], source_host: str) -> dict:
    """Find the asset matching ``--sourceHost``.

    Matches FQDN first, then short name, then the short part of an FQDN, so a user can
    pass either form. An unmonitored match is fine -- the host still has an identity and
    IPs that destination rules can match against; it simply has no outbound enforcement.
    A host absent from the platform cannot be matched by any rule, so it is an error
    rather than a silently empty result.
    """
    needle = source_host.strip().lower()
    if not needle:
        raise SourceHostNotFound("--sourceHost was empty")

    short = needle.split(".", 1)[0]

    for key in ("fqdn", "name"):
        matches = [a for a in assets if (a.get(key) or "").lower() == needle]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise SourceHostAmbiguous(
                f"{source_host!r} matches {len(matches)} assets by {key}: "
                + ", ".join(a.get("id", "?") for a in matches[:10])
            )

    # Fall back to the short hostname, which is how scan target lists often name hosts.
    matches = [
        a for a in assets
        if (a.get("name") or "").lower() == short
        or (a.get("fqdn") or "").lower().split(".", 1)[0] == short
    ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise SourceHostAmbiguous(
            f"{source_host!r} matches {len(matches)} assets: "
            + ", ".join(f"{asset_display_name(a)}({a.get('id')})" for a in matches[:10])
        )

    raise SourceHostNotFound(
        f"{source_host!r} was not found in this Zero Networks environment. "
        "Reachability cannot be simulated for a host the platform has never seen, "
        "because no rule can reference it."
    )


def _prepare_rule_sets(
    definitions: dict[str, dict],
    sets: dict[str, list[str]],
    group_members: dict[str, list[str]],
    *,
    include_pending: bool,
    cache: dict,
    switch: bool,
) -> dict[int, list[PreparedRule]]:
    """Prepare every distinct rule set exactly once, keyed by its set index.

    On a typical estate this is a few dozen preparations instead of thousands -- the sets
    are shared by construction (see snapshot.intern_rule_sets), so preparing per set
    index rather than per asset is what turns the earlier O(assets) work into O(sets).
    """
    prepare = prepare_switch_rules if switch else prepare_rules
    return {
        int(index): prepare(
            [definitions[r] for r in ids if r in definitions],
            group_members, include_pending=include_pending, cache=cache,
        )
        for index, ids in sets.items()
    }


def analyze(
    snap: dict,
    source_asset: dict,
    source_outbound_rules: list[dict],
    policy: PortPolicy,
    *,
    include_pending: bool = False,
) -> list[ProbeRow]:
    """Evaluate reachability from one source to every other active asset."""
    assets = snap["assets"]
    group_members = snap.get("groupMembers", {})
    listening = snap.get("listeningPorts", {})
    process_names = snap.get("processNames", [])

    break_glass = (snap.get("settings", {}).get("breakGlass") or {}).get("agentConfig") or {}
    bg_in = bool(break_glass.get("allowInbound"))
    bg_out = bool(break_glass.get("allowOutbound"))

    fallback = assumed_ports(snap.get("settings", {}).get("privilegedPorts") or {})

    # One cache for the whole run: remote entity sets repeat across thousands of rules.
    resolution_cache: dict = {}

    source_prepared = prepare_rules(
        source_outbound_rules, group_members,
        include_pending=include_pending, cache=resolution_cache,
    )
    source_host = asset_display_name(source_asset)
    source_status = classify_asset(source_asset)
    source_id = source_asset.get("id", "")

    asset_inbound_set = snap.get("assetInboundRuleSet", {})
    asset_switch_set = snap.get("assetSwitchRuleSet", {})

    prepared_inbound = _prepare_rule_sets(
        snap.get("ruleDefinitions", {}), snap.get("inboundRuleSets", {}), group_members,
        include_pending=include_pending, cache=resolution_cache, switch=False,
    )
    prepared_switch = _prepare_rule_sets(
        snap.get("switchRuleDefinitions", {}), snap.get("switchRuleSets", {}), group_members,
        include_pending=include_pending, cache=resolution_cache, switch=True,
    )
    log.info(
        "Prepared %d distinct inbound rule sets from %d rule definitions",
        len(prepared_inbound), len(snap.get("ruleDefinitions", {})),
    )

    destinations = [a for a in assets if a.get("id") != source_id]
    log.info("Evaluating %d destinations from %s...", len(destinations), source_host)

    rows: list[ProbeRow] = []
    step = max(200, len(destinations) // 10)

    for index, dest in enumerate(destinations, start=1):
        dest_id = dest.get("id", "")
        candidates = candidates_for_destination(
            listening.get(dest_id), process_names, fallback, policy
        )
        if not candidates:
            continue

        dest_prepared = prepared_inbound.get(asset_inbound_set.get(dest_id, -1), [])
        if is_ot_asset(dest):
            # An OT asset is filtered by switch ACLs as well as any host rules, so its
            # inbound policy is the union of the two.
            switch_prepared = prepared_switch.get(asset_switch_set.get(dest_id, -1), [])
            if switch_prepared:
                dest_prepared = dest_prepared + switch_prepared
        dest_status = classify_asset(dest)
        dest_host = asset_display_name(dest)
        enforcement = _enforcement_label(dest)

        for candidate in candidates:
            result = evaluate_reachability(
                source_asset, source_prepared, dest, dest_prepared,
                candidate.port, candidate.protocol,
                process_name=candidate.process_name,
                break_glass_inbound=bg_in, break_glass_outbound=bg_out,
            )
            rows.append(
                ProbeRow(
                    SourceHost=source_host,
                    SourceAssetId=source_id,
                    SourceAssetStatus=source_status,
                    DestHost=dest_host,
                    DestAssetId=dest_id,
                    DestAssetStatus=dest_status,
                    DestEnforcementState=enforcement,
                    Port=candidate.port,
                    Protocol=PROTOCOL_NAMES.get(candidate.protocol, str(candidate.protocol)),
                    Succeeded="TRUE" if result.reachable else "FALSE",
                    Verdict=result.verdict,
                    Reason=result.reason,
                    Uncertain="TRUE" if result.uncertain else "FALSE",
                    MatchedRuleIds=";".join(result.rule_ids),
                    PortSource=candidate.source,
                )
            )

        if index % step == 0 or index == len(destinations):
            log.info("Evaluated %d/%d destinations (%d probes)", index, len(destinations), len(rows))

    return rows


def _enforcement_label(asset: dict) -> str:
    """Say plainly whether this destination's firewall is actually filtering."""
    if not is_enforcing(asset):
        return "not-enforcing"
    if asset.get("protectionState") in LEARNING_WITH_BLOCKS_PROTECTION_STATES:
        return "blocks-only"
    return "enforcing"


def rows_to_dicts(rows: list[ProbeRow]) -> list[dict]:
    return [asdict(r) for r in rows]


# Presentation-only display names (not used for any evaluation decision).
_OUTBOUND_RESTRICTION_NAMES = {
    1: "NO_RESTRICTION",
    2: "RESTRICTED_INTERNAL",
    3: "RESTRICTED_EXTERNAL",
    4: "RESTRICTED_INTERNAL_EXTERNAL",
}
_RULE_ACTION_NAMES = {RULE_ACTION_ALLOW: "ALLOW", 2: "BLOCK"}

EXPLAIN_PORT_TABLE_LIMIT = 40


def _process_basename(name: str | None) -> str:
    """Render a listening-port process name as just its file name.

    A raw process name can be a full path, sometimes followed by a parenthetical
    service annotation (e.g. ``C:\\Windows\\System32\\svchost.exe (RpcEptMapper)``);
    the path is stripped down to the executable while the annotation is kept.
    """
    if not name:
        return "-"
    path_part, _, suffix = name.partition(" (")
    base = path_part.replace("/", "\\").rsplit("\\", 1)[-1]
    return f"{base} ({suffix}" if suffix else base


def _render_port_specs(port_specs) -> str:
    """Render a PreparedRule's port_specs as e.g. ``53/tcp,53/udp`` or ``any/any``."""
    parts = []
    for protocol, ports in port_specs:
        proto_name = "any" if protocol == PROTOCOL_ANY else PROTOCOL_NAMES.get(protocol, str(protocol))
        port_part = "any" if ports is None else ",".join(str(p) for p in sorted(ports))
        parts.append(f"{port_part}/{proto_name}")
    return ",".join(parts) if parts else "any/any"


def _render_processes(processes: tuple[str, ...]) -> str:
    """Render a PreparedRule's process-name patterns, or ``*`` when unconstrained."""
    return ",".join(processes) if processes else "*"


def explain_destination(
    snap: dict,
    source_asset: dict,
    source_outbound_rules: list[dict],
    dest_host: str,
    policy: PortPolicy,
    *,
    include_pending: bool = False,
) -> str:
    """Build a human-readable trace of why each port on one destination resolved as it did.

    Aggregate numbers can look entirely reasonable while the matcher is wrong, so this
    exists to make single-host verification against the portal cheap.
    """
    try:
        dest_asset = resolve_source_host(snap["assets"], dest_host)
    except SourceHostNotFound as exc:
        raise SourceHostNotFound(f"--debugLogicAgainstTargetHost: {exc}") from exc
    except SourceHostAmbiguous as exc:
        raise SourceHostAmbiguous(f"--debugLogicAgainstTargetHost: {exc}") from exc

    group_members = snap.get("groupMembers", {})
    process_names = snap.get("processNames", [])
    listening = snap.get("listeningPorts", {})
    fallback = assumed_ports(snap.get("settings", {}).get("privilegedPorts") or {})
    break_glass = (snap.get("settings", {}).get("breakGlass") or {}).get("agentConfig") or {}
    bg_in = bool(break_glass.get("allowInbound"))
    bg_out = bool(break_glass.get("allowOutbound"))

    resolution_cache: dict = {}
    source_prepared = prepare_rules(
        source_outbound_rules, group_members,
        include_pending=include_pending, cache=resolution_cache,
    )

    dest_id = dest_asset.get("id", "")
    dest_host_rules = rules_for_asset(snap, dest_id, "inbound")
    dest_prepared = prepare_rules(
        dest_host_rules, group_members, include_pending=include_pending, cache=resolution_cache,
    )
    dest_is_ot = is_ot_asset(dest_asset)
    if dest_is_ot:
        dest_switch_rules = rules_for_asset(snap, dest_id, "switch")
        dest_prepared = dest_prepared + prepare_switch_rules(
            dest_switch_rules, group_members, include_pending=include_pending, cache=resolution_cache,
        )

    rule_set_index = snap.get("assetInboundRuleSet", {}).get(dest_id)
    rule_set_label = f"(rule set #{rule_set_index})" if rule_set_index is not None else "(no active rule set)"

    lines: list[str] = []

    # --- source block ---------------------------------------------------------
    restriction_value = source_asset.get("outboundRestriction")
    restriction_name = _OUTBOUND_RESTRICTION_NAMES.get(restriction_value, "UNKNOWN")
    lines.append(f"Source:      {asset_display_name(source_asset)} ({source_asset.get('id')})")
    lines.append(f"  status:    {classify_asset(source_asset)}   enforcement: {_enforcement_label(source_asset)}")
    lines.append(f"  IPs:       {', '.join(source_asset.get('ipV4Addresses') or []) or '-'}")
    lines.append(f"  outbound:  {restriction_name} ({restriction_value})")
    lines.append(f"  outbound rules in effect: {len(source_outbound_rules)}")
    lines.append("")

    # --- destination block ------------------------------------------------------
    lines.append(f"Destination: {asset_display_name(dest_asset)} ({dest_id})")
    lines.append(
        f"  status:    {classify_asset(dest_asset)}   "
        f"protectionState: {dest_asset.get('protectionState')}   "
        f"enforcement: {_enforcement_label(dest_asset)}"
    )
    lines.append(f"  inbound rules in effect: {len(dest_host_rules)}   {rule_set_label}")
    lines.append(f"  OT asset:  {'yes' if dest_is_ot else 'no'}")
    lines.append("")

    # --- rules whose remote side covers the source ------------------------------
    covering = [r for r in dest_prepared if r.remote.covers(source_asset)]
    lines.append(f"Rules whose remote side covers the source ({len(covering)}):")
    for rule in covering:
        action_name = _RULE_ACTION_NAMES.get(rule.action, str(rule.action))
        lines.append(
            f"  {rule.rule_id}  {action_name:<5}  ports={_render_port_specs(rule.port_specs):<18}"
            f"processes={_render_processes(rule.processes)}"
        )
    lines.append("")

    # --- ports evaluated ---------------------------------------------------------
    candidates = sorted(
        candidates_for_destination(listening.get(dest_id), process_names, fallback, policy),
        key=lambda c: (c.port, c.protocol),
    )
    shown = candidates[:EXPLAIN_PORT_TABLE_LIMIT]
    lines.append(f"Ports evaluated ({len(shown)} shown of {len(candidates)}):")
    lines.append(f"  {'PORT':<8}{'PROTO':<7}{'VERDICT':<9}{'REASON':<18}{'RULE':<38}PROCESS")
    for candidate in shown:
        result = evaluate_reachability(
            source_asset, source_prepared, dest_asset, dest_prepared,
            candidate.port, candidate.protocol,
            process_name=candidate.process_name,
            break_glass_inbound=bg_in, break_glass_outbound=bg_out,
        )
        verdict = "ALLOW" if result.reachable else "BLOCK"
        rule_ids = ";".join(result.rule_ids) or "-"
        proto_name = PROTOCOL_NAMES.get(candidate.protocol, str(candidate.protocol))
        lines.append(
            f"  {candidate.port:<8}{proto_name:<7}{verdict:<9}{result.reason:<18}"
            f"{rule_ids:<38}{_process_basename(candidate.process_name)}"
        )
    if len(candidates) > EXPLAIN_PORT_TABLE_LIMIT:
        lines.append(
            f"  ... and {len(candidates) - EXPLAIN_PORT_TABLE_LIMIT} more not shown "
            "(narrow with --ports or --excludeEphemeral to see them, "
            "or run without --debugLogicAgainstTargetHost for the full per-port CSV)"
        )

    return "\n".join(lines) + "\n"
