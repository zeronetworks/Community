"""Fetch and persist a Zero Networks environment snapshot.

The snapshot is everything the reachability evaluation needs, pulled once and cached
on disk so that re-running the analysis for a different ``--sourceHost`` costs nothing.
It is deliberately source-independent: the only per-source data (the source's own
outbound rules) is fetched lazily and folded back into the same file.

Rules are stored slimmed. The API returns each rule with a fully enriched
``remoteEntityInfos`` block -- useful for a UI, but it would multiply the snapshot size
several-fold, and we can resolve every remote asset id against the asset list we
already hold. Only the fields that affect a verdict are kept.

Rule storage is also interned. A real estate applies a small number of distinct rules
to a large number of assets -- thousands of enforcing assets typically carry only a few hundred distinct
rule definitions forming a few dozen distinct rule *sets*, with most assets sharing one
identical set. Storing each asset's expanded rule list would cost tens of megabytes and force the evaluator to rebuild the same objects thousands of times, so
rules are stored once in ``ruleDefinitions``/``switchRuleDefinitions`` and each distinct
combination once in ``inboundRuleSets``/``outboundRuleSets``/``switchRuleSets``; assets
merely point at a set index. See :func:`intern_rule_sets` and :func:`rules_for_asset`.

Listening ports are normalised the same way: the raw API nests ports under each bound
IP address (so the same port repeats for 0.0.0.0, ::, and every specific address), but
evaluation only ever needs ``(port, protocol, processName)`` triples. Process names are
interned into ``processNames`` and referenced by index. See :func:`_fetch_listening_ports`.

The fetch itself is resumable: after each stage (assets, settings, listeningPorts,
inboundRules, switchRules, groupMembers) completes, the accumulated raw data is written
to a ``.partial.json`` sidecar so an interrupted run can pick up where it left off
instead of paying for the whole fetch again. See :func:`build_snapshot`.
"""

from __future__ import annotations

import json
import logging
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .zn_client import ZnClient
from .zn_model import (
    ENFORCING_PROTECTION_STATES,
    MONITORED_ASSET_STATUSES,
    PROTOCOL_TCP,
    PROTOCOL_UDP,
    RULE_DIRECTION_INBOUND,
    RULE_DIRECTION_OUTBOUND,
    is_enforcing,
    is_ot_asset,
    parse_port_string,
)

log = logging.getLogger("zn.snapshot")

SCHEMA_VERSION = 2

# Fetch stages, in the order build_snapshot executes them. Later stages depend on
# earlier ones (rule/listening-port fetches are scoped by the asset list; group
# expansion is scoped by whichever groups the fetched rules reference), so this order
# is not arbitrary and resumability relies on it staying fixed.
STAGE_ORDER = ("assets", "settings", "listeningPorts", "inboundRules", "switchRules", "groupMembers")

# Fields worth keeping from the full asset object. Everything else is UI metadata.
ASSET_FIELDS = (
    "id", "name", "fqdn", "domain", "assetStatus", "protectionState", "assetType",
    "ipV4Addresses", "ipV6Addresses", "operatingSystem", "source",
    "outboundRestriction", "breakGlassActivated", "isQuarantined",
)

# Fields on a switch (OT/IoT) rule that can change a verdict. Note the different
# remote-side key and the protocol list shape compared with a host rule.
SWITCH_RULE_FIELDS = (
    "id", "action", "state", "direction",
    "switchProtocols", "protocolsList", "remoteEntitiesIdList", "remoteEntityIdsList",
)

# Fields on a host rule that can change a verdict.
RULE_FIELDS = (
    "id", "action", "state", "direction", "ruleclass",
    "portsList", "remoteEntityIdsList", "localProcessesList",
)

# The /groups/{groupType}/{groupId}/successors path does not validate groupType against
# the group's real subtype, so a single value works for every group. This matters because
# real rules reference g:u: (OU) and g:i: (inactive) subtypes that the documented
# ^g:[acsot]:$ regex does not cover.
GROUP_TYPE_FOR_SUCCESSORS = "ad"

# The rules and switch-rules endpoints default to ordering by "name" -- a field that
# does not exist on either the `rule` or `switchRule` schema. With every row tied on a
# nonexistent sort key, the server has no deterministic tiebreaker, so its internal
# ordering is not guaranteed stable between two separate offset-paginated requests: a
# row can shift across a page boundary and be returned on two different pages (or, in
# principle, skipped). Verified live: default ordering intermittently produced a
# duplicate rule id across pages; pinning the sort to `createdAt` (which does exist on
# both schemas) collected the full set with zero duplicates across many small pages.
# `id` and several other candidate columns are not valid sort columns and return
# HTTP 500, so this is the one field confirmed to both exist and be accepted.
STABLE_ORDER_PARAMS = {"order": "asc", "orderColumns[]": "createdAt"}


class SnapshotVersionError(RuntimeError):
    """A snapshot file uses a schema version this build does not support."""


def snapshot_path(script_dir: Path, env_name: str, run_date: date | None = None) -> Path:
    """Return the on-disk location for a given environment and date."""
    run_date = run_date or datetime.now(timezone.utc).date()
    return script_dir / "data" / env_name / f"snapshot-{run_date.isoformat()}.json"


def partial_path(path: Path) -> Path:
    """Sidecar file holding a fetch that has not finished yet."""
    return path.with_suffix(".partial.json")


def _slim(record: dict, fields: tuple[str, ...]) -> dict:
    """Project a record down to the fields that matter, dropping absent keys."""
    return {k: record[k] for k in fields if k in record}


async def _fetch_assets(client: ZnClient, include_inactive: bool) -> list[dict]:
    """List the destination universe: every asset, monitored or not.

    Unmonitored assets matter -- Zero Networks discovers assets from repositories like
    AD, and only those in the monitoring control group are actually managed. The rest
    are still real hosts an attacker can reach.
    """
    params: dict[str, Any] = {}
    if include_inactive:
        params["showInactive"] = "true"

    assets = await client.get_all_cursor("assets", params)
    log.info("Fetched %d IT assets", len(assets))

    # OT/IoT assets are served by a separate endpoint and do NOT appear in /assets.
    # Omitting this would silently drop the entire OT estate from the destination set.
    ot_assets = await client.get_all_cursor("assets/ot", params)
    log.info("Fetched %d OT/IoT assets", len(ot_assets))

    by_id: dict[str, dict] = {}
    for asset in list(assets) + list(ot_assets):
        asset_id = asset.get("id")
        if asset_id:
            by_id.setdefault(asset_id, asset)

    return [_slim(a, ASSET_FIELDS) for a in by_id.values()]


async def _fetch_settings(client: ZnClient) -> dict:
    """Environment-wide posture that changes how verdicts are computed."""
    privileged = await client.get("settings/inbound/privileged-ports", allow_missing=True) or {}
    break_glass = await client.get("settings/break-glass", allow_missing=True) or {}

    bg = break_glass.get("agentConfig") or {}
    if bg.get("allowInbound") or bg.get("allowOutbound"):
        # Break-glass short-circuits the firewall entirely; a clean-looking report
        # would be actively misleading, so make it loud at fetch time too.
        log.warning(
            "BREAK-GLASS IS ACTIVE (inbound=%s outbound=%s) - enforcement is bypassed "
            "environment-wide and reachability results reflect that",
            bg.get("allowInbound"), bg.get("allowOutbound"),
        )

    return {
        "privilegedPorts": (privileged or {}).get("item") or {},
        "breakGlass": break_glass,
    }


async def _fetch_listening_ports(
    client: ZnClient, assets: list[dict]
) -> tuple[list[str], dict[str, list[list[int]]]]:
    """Fetch listening ports for monitored assets, normalised into compact triples.

    Only monitored assets have an agent reporting ports; unmonitored ones return
    nothing, so they are skipped and handled later with an assumed port list.

    The raw API nests ports under each bound IP address, so the same port repeats for
    0.0.0.0, ::, and every specific address. Evaluation only ever needs
    (port, protocol, processName), and process names repeat heavily across the
    estate, so they are interned. Measured on a reference environment: 13.1 MB -> 2.3 MB.

    Returns (processNames, {assetId: [[port, protocol, processNameIndex], ...]}).
    """
    monitored = [a for a in assets if a.get("assetStatus") in MONITORED_ASSET_STATUSES]
    log.info("Fetching listening ports for %d monitored assets...", len(monitored))

    async def fetch(asset: dict) -> tuple[str, list]:
        data = await client.get(
            f"assets/{asset['id']}/listening-ports", allow_missing=True
        )
        return asset["id"], (data or {}).get("items") or []

    results = await client.gather(monitored, fetch, progress_label="Listening ports")
    raw = {asset_id: items for asset_id, items in results if items}

    process_indices: dict[str, int] = {}
    normalised: dict[str, list[list[int]]] = {}

    for asset_id, entries in raw.items():
        seen: dict[tuple[int, int], int] = {}
        for entry in entries:
            name = entry.get("processName") or ""
            name_index = process_indices.setdefault(name, len(process_indices))
            for address in entry.get("listeningAddressesList") or []:
                for port in parse_port_string(address.get("tcpPorts")):
                    seen.setdefault((port, PROTOCOL_TCP), name_index)
                for port in parse_port_string(address.get("udpPorts")):
                    seen.setdefault((port, PROTOCOL_UDP), name_index)
        if seen:
            normalised[asset_id] = [[p, proto, idx] for (p, proto), idx in seen.items()]

    process_names = [""] * len(process_indices)
    for name, index in process_indices.items():
        process_names[index] = name
    return process_names, normalised


async def _fetch_effective_rules(
    client: ZnClient, assets: list[dict], direction: int
) -> dict[str, list]:
    """Fetch the rules actually in effect on each enforcing asset.

    ``_add_builtins`` and ``_add_ancestors`` are what make this the *effective* rule
    set: the server resolves builtin local-entity groups (b:110002 and friends) and
    walks the asset's AD/OU ancestry, so we never have to reconstruct which rules
    target a host. Without both flags this endpoint returns almost nothing.

    Only assets that actually enforce are queried -- an unprotected or purely-learning
    asset applies no rules, so its rule list cannot change a verdict.
    """
    enforcing = [a for a in assets if is_enforcing(a)]
    name = "inbound" if direction == RULE_DIRECTION_INBOUND else "outbound"
    log.info("Fetching effective %s rules for %d enforcing assets...", name, len(enforcing))

    async def fetch(asset: dict) -> tuple[str, list]:
        prefix = "assets/ot" if is_ot_asset(asset) else "assets"
        rules = await client.get_all_offset(
            f"{prefix}/{asset['id']}/protection/rules/{name}",
            {
                "direction": direction,
                "_add_builtins": "true",
                "_add_ancestors": "true",
                **STABLE_ORDER_PARAMS,
            },
        )
        return asset["id"], [_slim(r, RULE_FIELDS) for r in rules]

    results = await client.gather(enforcing, fetch, progress_label=f"Effective {name} rules")
    return {asset_id: rules for asset_id, rules in results if rules}


async def _fetch_switch_rules(client: ZnClient, assets: list[dict]) -> dict[str, list]:
    """Fetch the effective inbound switch ACLs for each enforcing OT/IoT asset.

    OT enforcement happens on network switches rather than host firewalls, so these
    rules live in a separate table and carry ``switchProtocolsList`` (with its own
    local/remote port split) instead of ``portsList``. As with host rules, the
    per-asset endpoint plus the builtins/ancestors flags gives the effective set.

    Environments with no OT estate return nothing here.
    """
    ot_enforcing = [a for a in assets if is_ot_asset(a) and is_enforcing(a)]
    if not ot_enforcing:
        log.info("No enforcing OT/IoT assets; skipping switch rules")
        return {}

    log.info("Fetching effective switch rules for %d OT/IoT assets...", len(ot_enforcing))

    async def fetch(asset: dict) -> tuple[str, list]:
        rules = await client.get_all_offset(
            f"assets/ot/{asset['id']}/protection/switch-rules/inbound",
            {"_add_builtins": "true", "_add_ancestors": "true", **STABLE_ORDER_PARAMS},
        )
        return asset["id"], [_slim(r, SWITCH_RULE_FIELDS) for r in rules]

    results = await client.gather(ot_enforcing, fetch, progress_label="Switch rules")
    return {asset_id: rules for asset_id, rules in results if rules}


async def _fetch_group_members(client: ZnClient, group_ids: set[str]) -> dict[str, list[str]]:
    """Expand every group referenced by a rule into its member asset ids.

    ``includeNestedMembers=true`` flattens nested groups server-side, so no recursion
    is needed here. Members may be assets, users or groups; only asset ids affect
    reachability.
    """
    ids = sorted(group_ids)
    log.info("Expanding %d groups referenced by rules...", len(ids))

    async def fetch(group_id: str) -> tuple[str, list[str]]:
        members = await client.get_all_offset(
            f"groups/{GROUP_TYPE_FOR_SUCCESSORS}/{group_id}/successors",
            {"includeNestedMembers": "true"},
        )
        return group_id, [
            m["id"] for m in members if isinstance(m.get("id"), str) and m["id"].startswith("a:")
        ]

    results = await client.gather(ids, fetch, progress_label="Group expansion")
    return dict(results)


def _referenced_group_ids(*rule_maps: dict[str, list]) -> set[str]:
    """Collect every ``g:`` entity id appearing on the remote side of any rule."""
    found: set[str] = set()
    for rule_map in rule_maps:
        for rules in rule_map.values():
            for rule in rules:
                remote = (
                    rule.get("remoteEntityIdsList")
                    or rule.get("remoteEntitiesIdList")
                    or []
                )
                for entity_id in remote:
                    if isinstance(entity_id, str) and entity_id.startswith("g:"):
                        found.add(entity_id)
    return found


def intern_rule_sets(
    per_asset: dict[str, list[dict]],
    definitions: dict[str, dict],
    sets: dict[str, list[str]],
) -> dict[str, int]:
    """Fold per-asset rule lists into a shared definition table and set table.

    A real estate applies a small number of rules to a large number of assets -- typically
    a few hundred distinct rules form only a few dozen distinct sets across thousands of
    assets. Storing the expanded lists costs tens of megabytes and makes the evaluator rebuild the
    same objects thousands of times, so both the definitions and the sets are interned.

    ``definitions`` and ``sets`` are mutated in place so several calls (inbound,
    outbound, switch) can share one definition table. Returns {assetId: setIndex}.
    """
    signature_to_index: dict[tuple[str, ...], int] = {
        tuple(ids): int(index) for index, ids in sets.items()
    }
    asset_to_set: dict[str, int] = {}

    for asset_id, rules in per_asset.items():
        if not rules:
            continue
        for rule in rules:
            rule_id = rule.get("id")
            if rule_id:
                # Definitions are identical wherever a rule appears; first write wins.
                definitions.setdefault(rule_id, rule)
        signature = tuple(sorted(r["id"] for r in rules if r.get("id")))
        if not signature:
            continue
        index = signature_to_index.get(signature)
        if index is None:
            index = len(signature_to_index)
            signature_to_index[signature] = index
            sets[str(index)] = list(signature)
        asset_to_set[asset_id] = index

    return asset_to_set


def rules_for_asset(snap: dict, asset_id: str, kind: str) -> list[dict]:
    """Return an asset's rule definitions for ``kind`` in {'inbound','outbound','switch'}.

    Rehydrates from the interned tables. Prefer resolving a set index once and reusing
    the prepared result (see analyze.py) over calling this per asset in a hot loop.
    """
    set_key = {
        "inbound": ("assetInboundRuleSet", "inboundRuleSets", "ruleDefinitions"),
        "outbound": ("assetOutboundRuleSet", "outboundRuleSets", "ruleDefinitions"),
        "switch": ("assetSwitchRuleSet", "switchRuleSets", "switchRuleDefinitions"),
    }[kind]
    asset_map, sets_map, defs_map = (snap.get(k) or {} for k in set_key)

    index = asset_map.get(asset_id)
    if index is None:
        return []
    return [defs_map[rid] for rid in sets_map.get(str(index), []) if rid in defs_map]


async def build_snapshot(
    client: ZnClient,
    env_name: str,
    *,
    include_inactive: bool = False,
    resume_path: Path | None = None,
) -> dict:
    """Pull a complete environment snapshot, resumably.

    Fetching runs in the fixed stages named by STAGE_ORDER. After each stage completes,
    the accumulated raw data is written to ``resume_path`` (if given) so an interrupted
    run can resume instead of re-fetching everything. Rule interning happens only after
    every stage has finished -- it needs every asset's rules present to build the shared
    set index -- so the partial file always holds raw per-asset maps, never the compact
    schema, and is never mistaken for a finished snapshot (it carries no schemaVersion
    and is marked ``"_partial": True``).
    """
    stages: dict[str, Any] = {}

    if resume_path is not None and resume_path.is_file():
        try:
            with resume_path.open(encoding="utf-8") as fh:
                saved = json.load(fh)
        except (OSError, ValueError):
            saved = None
        if (
            saved is not None
            and saved.get("_partial") is True
            and saved.get("environmentName") == env_name
            and saved.get("includeInactive") == include_inactive
        ):
            stages = {k: saved[k] for k in STAGE_ORDER if k in saved}
            log.info(
                "Resuming interrupted fetch (completed stages: %s)",
                ", ".join(stages.keys()) or "none",
            )

    def save_partial() -> None:
        if resume_path is None:
            return
        payload = {
            "_partial": True,
            "environmentName": env_name,
            "includeInactive": include_inactive,
            **stages,
        }
        resume_path.parent.mkdir(parents=True, exist_ok=True)
        with resume_path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh)

    # Each stage is saved to the partial file as soon as it completes, so an
    # interruption during any later stage's await still leaves the prior stages on
    # disk for the next run to resume from -- no extra exception handling needed here.
    if "assets" not in stages:
        stages["assets"] = await _fetch_assets(client, include_inactive)
        save_partial()
    assets = stages["assets"]

    if "settings" not in stages:
        stages["settings"] = await _fetch_settings(client)
        save_partial()
    settings = stages["settings"]

    if "listeningPorts" not in stages:
        process_names, listening_ports = await _fetch_listening_ports(client, assets)
        stages["listeningPorts"] = {"processNames": process_names, "ports": listening_ports}
        save_partial()
    process_names = stages["listeningPorts"]["processNames"]
    listening_ports = stages["listeningPorts"]["ports"]

    if "inboundRules" not in stages:
        stages["inboundRules"] = await _fetch_effective_rules(client, assets, RULE_DIRECTION_INBOUND)
        save_partial()
    inbound_rules = stages["inboundRules"]

    if "switchRules" not in stages:
        stages["switchRules"] = await _fetch_switch_rules(client, assets)
        save_partial()
    switch_rules = stages["switchRules"]

    # Interning must happen before group expansion: expansion is driven by whichever
    # groups the rule *definitions* reference, so the definition tables must exist first.
    rule_definitions: dict[str, dict] = {}
    switch_rule_definitions: dict[str, dict] = {}
    inbound_sets: dict[str, list[str]] = {}
    switch_sets: dict[str, list[str]] = {}

    asset_inbound_set = intern_rule_sets(inbound_rules, rule_definitions, inbound_sets)
    asset_switch_set = intern_rule_sets(switch_rules, switch_rule_definitions, switch_sets)

    log.info(
        "Interned %d inbound rule applications into %d definitions and %d distinct sets",
        sum(len(v) for v in inbound_rules.values()), len(rule_definitions), len(inbound_sets),
    )

    if "groupMembers" not in stages:
        stages["groupMembers"] = await _fetch_group_members(
            client,
            _referenced_group_ids(
                {"_defs": list(rule_definitions.values())},
                {"_defs": list(switch_rule_definitions.values())},
            ),
        )
        save_partial()
    group_members = stages["groupMembers"]

    if resume_path is not None:
        resume_path.unlink(missing_ok=True)

    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "environmentName": env_name,
        "includeInactive": include_inactive,
        "settings": settings,
        "assets": assets,
        "ruleDefinitions": rule_definitions,
        "switchRuleDefinitions": switch_rule_definitions,
        "inboundRuleSets": inbound_sets,
        # Populated lazily per source host by ensure_outbound_rules().
        "outboundRuleSets": {},
        "switchRuleSets": switch_sets,
        "assetInboundRuleSet": dict(asset_inbound_set),
        "assetOutboundRuleSet": {},
        "assetSwitchRuleSet": dict(asset_switch_set),
        "processNames": process_names,
        "listeningPorts": listening_ports,
        "groupMembers": group_members,
    }


async def ensure_outbound_rules(
    client: ZnClient, snap: dict, asset: dict
) -> list[dict]:
    """Return the source asset's effective outbound rules, fetching them if needed.

    Outbound rules only matter for the one host traffic originates from, so fetching
    them for every asset at snapshot time would be wasted work. They are interned into
    the snapshot's shared rule cache on first use, which keeps repeat runs for the same
    source fully offline.
    """
    asset_id = asset["id"]
    if asset_id in snap.get("assetOutboundRuleSet", {}):
        return rules_for_asset(snap, asset_id, "outbound")

    if not is_enforcing(asset):
        # No enforcement point on this host: nothing can be blocked on the way out.
        # An absent key already means "no rules" -- do not invent an empty set entry.
        return []

    rules = await client.get_all_offset(
        f"assets/{asset_id}/protection/rules/outbound",
        {
            "direction": RULE_DIRECTION_OUTBOUND,
            "_add_builtins": "true",
            "_add_ancestors": "true",
            **STABLE_ORDER_PARAMS,
        },
    )
    slim = [_slim(r, RULE_FIELDS) for r in rules]
    log.info("Fetched %d effective outbound rules for the source asset", len(slim))

    snap.setdefault("assetOutboundRuleSet", {}).update(
        intern_rule_sets(
            {asset_id: slim},
            snap.setdefault("ruleDefinitions", {}),
            snap.setdefault("outboundRuleSets", {}),
        )
    )

    # Newly referenced groups must be expanded too, or the outbound remote side
    # would silently fail to match.
    known = set(snap.get("groupMembers", {}))
    new_groups = _referenced_group_ids({asset_id: slim}) - known
    if new_groups:
        snap.setdefault("groupMembers", {}).update(
            await _fetch_group_members(client, new_groups)
        )

    return slim


def save_snapshot(snap: dict, path: Path) -> None:
    """Write the snapshot, creating the environment directory as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(snap, fh)
    log.info("Wrote snapshot %s (%.1f MB)", path, path.stat().st_size / 1_048_576)


def load_snapshot(path: Path) -> dict:
    """Read a snapshot written by :func:`save_snapshot`.

    Raises :class:`SnapshotVersionError` for a snapshot from an older schema version --
    silently analyzing one would mean the rule cache tables are simply absent, which
    would read as "nothing is enforced" and produce a dangerously optimistic report.
    """
    with path.open(encoding="utf-8") as fh:
        snap = json.load(fh)

    version = snap.get("schemaVersion")
    if version != SCHEMA_VERSION:
        raise SnapshotVersionError(
            f"{path} uses snapshot schema v{version}, but this build requires "
            f"v{SCHEMA_VERSION}. Re-run with --refresh to rebuild it."
        )

    log.info(
        "Loaded snapshot %s (generated %s, %d assets)",
        path, snap.get("generatedAt", "?"), len(snap.get("assets", [])),
    )
    return snap
