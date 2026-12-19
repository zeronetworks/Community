"""Resolution of Zero Networks entity ids into concrete coverage tests.

A protection rule names its remote side as a list of opaque entity ids. Deciding
whether a rule applies to a particular source asset means answering: does any of
those ids cover this asset? The ids come in several flavours:

  ``a:<subtype>:<id8>``   a specific asset (subtype ``t`` means OT/IoT)
  ``g:<subtype>:<id8>``   a group, expanded to members via the API
  ``b:1100xx``            a builtin group with fixed semantics, computed locally
  ``b:1<type><data>``     an encoded subnet, IP range or single IP
  ``u:a:<id8>``           a user -- irrelevant to network reachability

Builtin encoding is ``b:`` + version + type + payload. Type ``2`` is an IPv4 subnet
whose payload is 8 hex characters of address followed by 2 hex characters of prefix
length, so ``b:120a01020320`` is ``10.1.2.3/32``. Types ``7`` (FQDN), ``8``
(domain pattern) and ``a`` (Azure service tag) resolve dynamically on the agent at
enforcement time and cannot be evaluated statically -- they are reported rather than
guessed at.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field

from .zn_model import (
    ASSET_TYPE_CLIENT,
    BUILTIN_ALL_AD,
    BUILTIN_ALL_IPS,
    BUILTIN_ALL_SEGMENTED,
    BUILTIN_ALL_SEGMENTED_OT,
    BUILTIN_ANY,
    BUILTIN_LEARNING_WITH_BLOCKS,
    BUILTIN_MONITORED,
    BUILTIN_SEGMENTED_CLIENTS,
    BUILTIN_SEGMENTED_SERVERS,
    BUILTIN_UNMONITORED,
    LEARNING_WITH_BLOCKS_PROTECTION_STATES,
    MONITORED_ASSET_STATUSES,
    STATUS_SEGMENTED,
    classify_asset,
    is_ot_asset,
)

log = logging.getLogger("zn.entities")

# Builtin payload type codes (the character after the version digit).
BUILTIN_TYPE_GROUP = "1"
BUILTIN_TYPE_IPV4_SUBNET = "2"
BUILTIN_TYPE_IPV4_RANGE = "4"
BUILTIN_TYPE_IPV6_SUBNET = "5"
BUILTIN_TYPE_IPV6_RANGE = "6"
BUILTIN_TYPE_FQDN = "7"
BUILTIN_TYPE_DOMAIN_PATTERN = "8"
BUILTIN_TYPE_AZURE_SERVICE_TAG = "a"

# Builtin types whose membership only the agent can determine, at enforcement time.
DYNAMIC_BUILTIN_TYPES = frozenset(
    {BUILTIN_TYPE_FQDN, BUILTIN_TYPE_DOMAIN_PATTERN, BUILTIN_TYPE_AZURE_SERVICE_TAG}
)


def decode_builtin_subnet(entity_id: str) -> ipaddress.IPv4Network | None:
    """Decode an encoded IPv4-subnet builtin id into a network, or None.

    ``b:120a01020320`` -> ``10.1.2.3/32``: ``b:`` then version ``1``, type ``2``,
    then ``0a010203`` (the address) and ``20`` (prefix length 32).
    """
    if not entity_id.startswith("b:"):
        return None
    payload = entity_id[2:]
    if len(payload) < 2 or payload[1] != BUILTIN_TYPE_IPV4_SUBNET:
        return None

    data = payload[2:]
    if len(data) != 10:
        return None
    try:
        addr = ipaddress.IPv4Address(int(data[:8], 16))
        prefix = int(data[8:], 16)
    except ValueError:
        return None
    if not 0 <= prefix <= 32:
        return None
    try:
        return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    except ValueError:
        return None


def decode_builtin_ip_range(entity_id: str) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address] | None:
    """Decode an encoded IPv4-range builtin id into (start, end), or None.

    The payload is two 8-hex-character addresses back to back.
    """
    if not entity_id.startswith("b:"):
        return None
    payload = entity_id[2:]
    if len(payload) < 2 or payload[1] != BUILTIN_TYPE_IPV4_RANGE:
        return None

    data = payload[2:]
    if len(data) != 16:
        return None
    try:
        start = ipaddress.IPv4Address(int(data[:8], 16))
        end = ipaddress.IPv4Address(int(data[8:], 16))
    except ValueError:
        return None
    return (start, end) if start <= end else (end, start)


def builtin_type_of(entity_id: str) -> str | None:
    """Return the single-character builtin type code, or None if not a builtin."""
    if not entity_id.startswith("b:"):
        return None
    payload = entity_id[2:]
    return payload[1] if len(payload) >= 2 else None


@dataclass
class RemoteEntitySet:
    """A rule's remote side, pre-resolved into things we can test an asset against.

    Built once per distinct remote-entity list and reused across every port and
    destination, since rule remote sides repeat heavily across an estate.
    """

    # Matches every asset unconditionally (builtin "Any", or "All IPs").
    matches_any: bool = False
    # Explicit asset ids, including those pulled in by expanding groups.
    asset_ids: set[str] = field(default_factory=set)
    # Builtin group ids whose membership is computed from asset attributes.
    builtin_groups: set[str] = field(default_factory=set)
    subnets: list[ipaddress.IPv4Network] = field(default_factory=list)
    ip_ranges: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = field(default_factory=list)
    # Entity ids that cannot be resolved without the agent (FQDN/domain/service tag).
    unresolvable: set[str] = field(default_factory=set)

    def covers(self, asset: dict) -> bool:
        """True when this remote side includes the given asset.

        Mirrors the tiered check the platform performs: an explicit "any" match, then
        direct membership, then builtin-group semantics, then IP containment.
        """
        if self.matches_any:
            return True

        if asset.get("id") in self.asset_ids:
            return True

        for builtin_id in self.builtin_groups:
            if builtin_group_covers(builtin_id, asset):
                return True

        if self.subnets or self.ip_ranges:
            for raw_ip in asset.get("ipV4Addresses") or []:
                try:
                    ip = ipaddress.IPv4Address(raw_ip)
                except ValueError:
                    continue
                if any(ip in net for net in self.subnets):
                    return True
                if any(start <= ip <= end for start, end in self.ip_ranges):
                    return True

        return False

    def has_unresolvable(self) -> bool:
        """True when the verdict could be wrong because part of this set is dynamic."""
        return bool(self.unresolvable)


def builtin_group_covers(builtin_id: str, asset: dict) -> bool:
    """Evaluate a builtin group's membership against an asset's attributes.

    These groups cannot be expanded through the API -- their ids do not match the
    public ``/groups`` path pattern -- so their meanings are implemented here.
    """
    if builtin_id in (BUILTIN_ANY, BUILTIN_ALL_IPS):
        return True

    status = classify_asset(asset)
    monitored = asset.get("assetStatus") in MONITORED_ASSET_STATUSES

    if builtin_id == BUILTIN_MONITORED:
        return monitored
    if builtin_id == BUILTIN_UNMONITORED:
        return not monitored
    if builtin_id == BUILTIN_ALL_SEGMENTED:
        return status == STATUS_SEGMENTED
    if builtin_id == BUILTIN_ALL_SEGMENTED_OT:
        return status == STATUS_SEGMENTED and is_ot_asset(asset)
    if builtin_id == BUILTIN_SEGMENTED_CLIENTS:
        return status == STATUS_SEGMENTED and asset.get("assetType") == ASSET_TYPE_CLIENT
    if builtin_id == BUILTIN_SEGMENTED_SERVERS:
        # "Servers" here is everything segmented that is not a client, matching how
        # the platform splits its client/server builtin pair.
        return status == STATUS_SEGMENTED and asset.get("assetType") != ASSET_TYPE_CLIENT
    if builtin_id == BUILTIN_LEARNING_WITH_BLOCKS:
        return asset.get("protectionState") in LEARNING_WITH_BLOCKS_PROTECTION_STATES
    if builtin_id == BUILTIN_ALL_AD:
        # source 3 == Active Directory.
        return asset.get("source") == 3

    # An unrecognised builtin group: do not silently match, but say so once so a new
    # platform builtin shows up as a known gap rather than a wrong answer.
    log.debug("Unrecognised builtin group %s treated as non-matching", builtin_id)
    return False


def resolve_remote_entities(
    entity_ids: list[str], group_members: dict[str, list[str]]
) -> RemoteEntitySet:
    """Turn a rule's ``remoteEntityIdsList`` into a testable :class:`RemoteEntitySet`."""
    resolved = RemoteEntitySet()

    for entity_id in entity_ids or []:
        if not isinstance(entity_id, str):
            continue

        if entity_id.startswith("a:"):
            resolved.asset_ids.add(entity_id)
            continue

        if entity_id.startswith("g:"):
            # Group membership was flattened server-side with includeNestedMembers.
            members = group_members.get(entity_id)
            if members is None:
                # Never expanded: treat as unresolvable rather than as empty, so the
                # row is flagged instead of silently reported as not covered.
                resolved.unresolvable.add(entity_id)
            else:
                resolved.asset_ids.update(members)
            continue

        if entity_id.startswith("u:"):
            # Users constrain who may initiate, not which hosts are reachable.
            continue

        if entity_id.startswith("b:"):
            if entity_id in (BUILTIN_ANY, BUILTIN_ALL_IPS):
                resolved.matches_any = True
                continue

            btype = builtin_type_of(entity_id)
            if btype == BUILTIN_TYPE_GROUP:
                resolved.builtin_groups.add(entity_id)
            elif btype == BUILTIN_TYPE_IPV4_SUBNET:
                net = decode_builtin_subnet(entity_id)
                if net is not None:
                    resolved.subnets.append(net)
                else:
                    resolved.unresolvable.add(entity_id)
            elif btype == BUILTIN_TYPE_IPV4_RANGE:
                rng = decode_builtin_ip_range(entity_id)
                if rng is not None:
                    resolved.ip_ranges.append(rng)
                else:
                    resolved.unresolvable.add(entity_id)
            elif btype in DYNAMIC_BUILTIN_TYPES:
                # FQDN / domain pattern / Azure service tag: only the agent can say.
                resolved.unresolvable.add(entity_id)
            else:
                # IPv6 subnets and ranges land here; reachability analysis is IPv4-only.
                resolved.unresolvable.add(entity_id)
            continue

        resolved.unresolvable.add(entity_id)

    return resolved
