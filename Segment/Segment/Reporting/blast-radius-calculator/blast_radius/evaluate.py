"""Reachability evaluation: would traffic from one asset reach a port on another?

Pure computation -- no I/O, no API calls. Everything it needs comes from a snapshot.

The model, grounded in how the platform enforces policy:

  * A rule is installed on exactly one host (its *local* entity) and filters one
    direction. Traffic therefore has to survive two independent checks: the source's
    outbound policy and the destination's inbound policy.
  * Within one side, BLOCK always beats ALLOW. There is no priority or ordering.
  * What happens when nothing matches depends on the host's protection state:
    a segmented host defaults to deny inbound; a learning-with-blocks host enforces
    its block rules but has no default deny; anything else enforces nothing at all.

Because the snapshot stores each asset's *effective* rules -- the API resolved builtin
local-entity groups and AD ancestry server-side -- this module never has to work out
which rules target a host. It only decides whether a rule's *remote* side covers the
other party, and whether the port and protocol match.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field

from .entities import RemoteEntitySet, resolve_remote_entities
from .zn_model import (
    parse_port_string,
    LEARNING_WITH_BLOCKS_PROTECTION_STATES,
    OUTBOUND_RESTRICTS_INTERNAL,
    PROTOCOL_ANY,
    RULE_ACTION_ALLOW,
    RULE_ACTION_BLOCK,
    RULE_STATE_DISABLED,
    RULE_STATE_ENABLED,
    is_enforcing,
)

# Verdict values used in the CSV.
VERDICT_ALLOWED = "allowed"
VERDICT_BLOCKED = "blocked"
VERDICT_UNRESOLVABLE = "unresolvable"

# Why a verdict came out the way it did.
REASON_NO_ENFORCEMENT = "no_enforcement"
REASON_ALLOWED_BY_RULE = "allowed_by_rule"
REASON_BLOCKED_BY_RULE = "blocked_by_rule"
REASON_NO_ALLOW_RULE = "no_allow_rule"
REASON_NO_DEFAULT_DENY = "no_default_deny"
REASON_OUTBOUND_DEFAULT_ALLOW = "outbound_default_allow"
REASON_OUTBOUND_RESTRICTED = "outbound_restricted"
REASON_BREAK_GLASS = "break_glass"


@dataclass
class SideVerdict:
    """The outcome of evaluating one host's policy in one direction."""

    allowed: bool
    reason: str
    rule_ids: list[str] = field(default_factory=list)
    # True when an entity we could not resolve might have changed this answer.
    uncertain: bool = False


@dataclass
class PreparedRule:
    """A rule with its remote side resolved and ports indexed, ready to test.

    Preparing is done once per rule; a rule is then tested against every candidate
    port and peer, which is where the run's time actually goes.
    """

    rule_id: str
    action: int
    remote: RemoteEntitySet
    # (protocolType, frozenset(ports) or None-for-any) pairs.
    port_specs: tuple[tuple[int, frozenset[int] | None], ...]
    processes: tuple[str, ...]

    def matches_port(self, port: int, protocol: int) -> bool:
        """True when this rule governs the given port/protocol.

        A protocol of 256 is the platform's "any protocol" sentinel, and an empty port
        string means "any port" for the named protocol.
        """
        for rule_protocol, ports in self.port_specs:
            if rule_protocol != PROTOCOL_ANY and rule_protocol != protocol:
                continue
            if ports is None or port in ports:
                return True
        return False

    def matches_process(self, process_name: str | None) -> bool:
        """True when this rule's local-process constraint admits the given process.

        Rules scope themselves to the listening process, e.g. ``*\\SPOOLSV.EXE``. When
        the process is unknown -- as it is for an assumed port on an unmonitored host --
        the constraint is treated as satisfied, so a missing fact never manufactures
        protection that may not exist.
        """
        if not self.processes:
            return True
        if not process_name:
            return True
        target = process_name.lower()
        for pattern in self.processes:
            if pattern in ("", "*"):
                return True
            if fnmatch.fnmatch(target, pattern.lower()):
                return True
        return False


def _resolve_cached(
    entity_ids: list[str],
    group_members: dict[str, list[str]],
    cache: dict[tuple[str, ...], RemoteEntitySet] | None,
) -> RemoteEntitySet:
    """Resolve a remote-entity list, reusing an earlier result when identical."""
    if cache is None:
        return resolve_remote_entities(entity_ids, group_members)
    key = tuple(entity_ids)
    hit = cache.get(key)
    if hit is None:
        hit = resolve_remote_entities(entity_ids, group_members)
        cache[key] = hit
    return hit


def prepare_rules(
    rules: list[dict],
    group_members: dict[str, list[str]],
    *,
    include_pending: bool = False,
    cache: dict[tuple[str, ...], RemoteEntitySet] | None = None,
) -> list[PreparedRule]:
    """Resolve and index a host's effective rules for repeated evaluation.

    Only ENABLED rules are enforced. Pending (AI-suggested, not yet approved) rules are
    stored DISABLED and are included only when explicitly asked for, as a what-if.

    ``cache`` memoises remote-entity resolution across assets. The same remote side --
    a management group, a subnet -- appears on thousands of rules in a real estate, and
    resolving it means expanding groups and decoding subnets every time. Pass a dict
    that lives for the whole run.
    """
    accepted_states = {RULE_STATE_ENABLED}
    if include_pending:
        accepted_states.add(RULE_STATE_DISABLED)

    prepared: list[PreparedRule] = []
    for rule in rules:
        if rule.get("state") not in accepted_states:
            continue
        action = rule.get("action")
        if action not in (RULE_ACTION_ALLOW, RULE_ACTION_BLOCK):
            # Unknown action: skip rather than guess which way it would fall.
            continue

        port_specs: list[tuple[int, frozenset[int] | None]] = []
        for entry in rule.get("portsList") or []:
            protocol = entry.get("protocolType")
            if not isinstance(protocol, int):
                continue
            ports = parse_port_string(entry.get("ports"))
            port_specs.append((protocol, frozenset(ports) if ports else None))

        if not port_specs:
            # No port list at all behaves as "any protocol, any port".
            port_specs.append((PROTOCOL_ANY, None))

        prepared.append(
            PreparedRule(
                rule_id=rule.get("id") or "",
                action=action,
                remote=_resolve_cached(
                    rule.get("remoteEntityIdsList") or [], group_members, cache
                ),
                port_specs=tuple(port_specs),
                processes=tuple(rule.get("localProcessesList") or []),
            )
        )
    return prepared


def prepare_switch_rules(
    rules: list[dict],
    group_members: dict[str, list[str]],
    *,
    include_pending: bool = False,
    cache: dict[tuple[str, ...], RemoteEntitySet] | None = None,
) -> list[PreparedRule]:
    """Prepare OT/IoT switch ACLs for evaluation.

    Switch rules differ from host rules in three ways that matter here:

      * ports live in ``switchProtocols``/``protocolsList`` entries that split
        ``localPorts`` from ``remotePorts``; for inbound traffic the destination port
        is the *local* one;
      * the remote side is spelled ``remoteEntitiesIdList``, not ``remoteEntityIdsList``;
      * alongside ALLOW and BLOCK there is a ``BLOCK_IF_NOT_ALLOWED`` action used by the
        synthetic catch-all applied to every segmented OT asset. That action only
        restates default-deny, which a segmented host already applies, so it is not
        treated as an explicit block -- doing so would deny everything outright.
    """
    accepted_states = {RULE_STATE_ENABLED}
    if include_pending:
        accepted_states.add(RULE_STATE_DISABLED)

    prepared: list[PreparedRule] = []
    for rule in rules:
        if rule.get("state") not in accepted_states:
            continue
        action = rule.get("action")
        if action not in (RULE_ACTION_ALLOW, RULE_ACTION_BLOCK):
            # BLOCK_IF_NOT_ALLOWED and friends: default-deny semantics, already covered.
            continue

        port_specs: list[tuple[int, frozenset[int] | None]] = []
        entries = rule.get("switchProtocols") or rule.get("protocolsList") or []
        for entry in entries:
            protocol = entry.get("protocolType")
            if not isinstance(protocol, int):
                continue
            ports = parse_port_string(entry.get("localPorts"))
            port_specs.append((protocol, frozenset(ports) if ports else None))

        if not port_specs:
            port_specs.append((PROTOCOL_ANY, None))

        remote_ids = (
            rule.get("remoteEntitiesIdList") or rule.get("remoteEntityIdsList") or []
        )
        prepared.append(
            PreparedRule(
                rule_id=rule.get("id") or "",
                action=action,
                remote=_resolve_cached(remote_ids, group_members, cache),
                port_specs=tuple(port_specs),
                # Switch ACLs are enforced on the wire; they carry no process scoping.
                processes=(),
            )
        )
    return prepared


def evaluate_side(
    local_asset: dict,
    prepared: list[PreparedRule],
    remote_asset: dict,
    port: int,
    protocol: int,
    *,
    is_outbound: bool,
    process_name: str | None = None,
) -> SideVerdict:
    """Decide whether one host's policy permits this flow.

    The cascade is: no enforcement -> pass; an applicable BLOCK -> deny; an applicable
    ALLOW -> pass; otherwise the host's default posture decides.
    """
    if not is_enforcing(local_asset):
        # No agent, unprotected, or purely learning: nothing is filtered here.
        return SideVerdict(True, REASON_NO_ENFORCEMENT)

    applicable = [
        rule
        for rule in prepared
        if rule.matches_port(port, protocol) and rule.matches_process(process_name)
    ]

    # BLOCK unconditionally beats ALLOW, so it is tested first.
    blocking = [r for r in applicable if r.action == RULE_ACTION_BLOCK and r.remote.covers(remote_asset)]
    if blocking:
        return SideVerdict(False, REASON_BLOCKED_BY_RULE, [r.rule_id for r in blocking])

    allowing = [r for r in applicable if r.action == RULE_ACTION_ALLOW and r.remote.covers(remote_asset)]

    # A rule that did not match but contains entities we could not resolve might have
    # matched in reality, so the verdict below is flagged as uncertain.
    unresolved_block = any(
        r.action == RULE_ACTION_BLOCK and r.remote.has_unresolvable() for r in applicable
    )
    unresolved_allow = any(
        r.action == RULE_ACTION_ALLOW and r.remote.has_unresolvable() for r in applicable
    )

    if allowing:
        return SideVerdict(
            True, REASON_ALLOWED_BY_RULE, [r.rule_id for r in allowing], uncertain=unresolved_block
        )

    # Nothing matched: the host's default posture decides.
    if local_asset.get("protectionState") in LEARNING_WITH_BLOCKS_PROTECTION_STATES:
        # Block rules are live, but there is no default deny -- unmatched traffic passes.
        return SideVerdict(True, REASON_NO_DEFAULT_DENY, uncertain=unresolved_block)

    if is_outbound:
        # Outbound defaults to allow unless this asset is explicitly restricted.
        if local_asset.get("outboundRestriction") not in OUTBOUND_RESTRICTS_INTERNAL:
            return SideVerdict(True, REASON_OUTBOUND_DEFAULT_ALLOW, uncertain=unresolved_block)
        return SideVerdict(False, REASON_OUTBOUND_RESTRICTED, uncertain=unresolved_allow)

    # Segmented inbound: default deny.
    return SideVerdict(False, REASON_NO_ALLOW_RULE, uncertain=unresolved_allow)


@dataclass
class Reachability:
    """The combined two-sided verdict for one (source, destination, port) probe."""

    reachable: bool
    verdict: str
    reason: str
    rule_ids: list[str] = field(default_factory=list)
    uncertain: bool = False


def evaluate_reachability(
    source_asset: dict,
    source_outbound: list[PreparedRule],
    dest_asset: dict,
    dest_inbound: list[PreparedRule],
    port: int,
    protocol: int,
    *,
    process_name: str | None = None,
    break_glass_inbound: bool = False,
    break_glass_outbound: bool = False,
) -> Reachability:
    """Combine the source's outbound policy and the destination's inbound policy.

    Traffic must survive both. Break-glass bypasses the firewall wholesale, so when it
    is active the corresponding side cannot block anything.
    """
    if break_glass_inbound and break_glass_outbound:
        return Reachability(True, VERDICT_ALLOWED, REASON_BREAK_GLASS)

    if not break_glass_outbound:
        outbound = evaluate_side(
            source_asset, source_outbound, dest_asset, port, protocol,
            is_outbound=True, process_name=None,
        )
    else:
        outbound = SideVerdict(True, REASON_BREAK_GLASS)

    if not outbound.allowed:
        return Reachability(
            False, VERDICT_BLOCKED, outbound.reason, outbound.rule_ids, outbound.uncertain
        )

    if not break_glass_inbound:
        inbound = evaluate_side(
            dest_asset, dest_inbound, source_asset, port, protocol,
            is_outbound=False, process_name=process_name,
        )
    else:
        inbound = SideVerdict(True, REASON_BREAK_GLASS)

    uncertain = outbound.uncertain or inbound.uncertain

    if not inbound.allowed:
        return Reachability(False, VERDICT_BLOCKED, inbound.reason, inbound.rule_ids, uncertain)

    # Both sides permit. The destination's reason is the informative one -- it says
    # whether an explicit rule allowed this or nothing was enforcing in the first place.
    return Reachability(True, VERDICT_ALLOWED, inbound.reason, inbound.rule_ids, uncertain)
