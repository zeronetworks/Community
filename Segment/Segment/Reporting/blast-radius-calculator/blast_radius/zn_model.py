"""Zero Networks domain constants and small pure helpers.

Kept separate from the client and the evaluator so the enum meanings live in exactly
one place. Every value here is grounded in the ZN source; see the comments for the
authoritative definition of each set.
"""

from __future__ import annotations

# --------------------------------------------------------------------- statuses

# assetStatus values that mean Zero Networks actively manages the asset and can
# therefore control its host firewall. Source: ts/common/src/utils/entity.ts
# (isMonitoredAsset): STALKED(2), AGENT(7), LIGHTWEIGHT_AGENT(14).
MONITORED_ASSET_STATUSES = frozenset({2, 7, 14})

# protectionState buckets. Source: proto/cloud/protection/v1/types.proto and the
# bucketing in ts/common/src/utils/protectionState.ts.
#
# Enforcing: rules are live on the host firewall, with default-deny inbound.
# 3/8 = PROTECTED (+due to policy). 4/9 = APPLYING_PROTECTION, mid-rollout and not yet
# actually enforcing a default deny, so these fall through to monitored.
SEGMENTED_PROTECTION_STATES = frozenset({3, 8})

# Pure learning: the platform is observing and building rules, enforcing nothing.
LEARNING_PROTECTION_STATES = frozenset({5, 10, 11, 12})

# Learning-with-blocks: BLOCK rules are enforced, but there is no default deny --
# anything not explicitly blocked still gets through. Assets in this state gain the
# builtin group b:110009 in their local-entity set. 13/14 are the applying/transitional
# states for this bucket (mirroring how 4/9 relate to 3/8); 15-18 are the settled states.
LEARNING_WITH_BLOCKS_PROTECTION_STATES = frozenset({13, 14, 15, 16, 17, 18})

# Explicitly not protected: UNPROTECTED(1), REMOVING(2), FORCED_UNPROTECTED(6),
# FORCED_REMOVING(7).
UNPROTECTED_PROTECTION_STATES = frozenset({1, 2, 6, 7})

# The states in which any rule is actually enforced on the host. Used to decide
# whether it is worth fetching a destination's rules at all.
ENFORCING_PROTECTION_STATES = SEGMENTED_PROTECTION_STATES | LEARNING_WITH_BLOCKS_PROTECTION_STATES

# Classification labels used throughout the CSV and report.
STATUS_UNMONITORED = "unmonitored"
STATUS_MONITORED = "monitored"
STATUS_LEARNING = "learning"
STATUS_LEARNING_WITH_BLOCKS = "learning-with-blocks"
STATUS_SEGMENTED = "segmented"

# Report ordering: least protected first, so the reader moves from risk to control.
STATUS_ORDER = [
    STATUS_UNMONITORED,
    STATUS_MONITORED,
    STATUS_LEARNING,
    STATUS_LEARNING_WITH_BLOCKS,
    STATUS_SEGMENTED,
]


def classify_asset(asset: dict) -> str:
    """Bucket an asset by what Zero Networks actually enforces on it.

    Monitoring and segmentation are independent axes: an asset must be monitored
    before it can learn or be segmented, but a monitored asset may be neither.
    """
    if asset.get("assetStatus") not in MONITORED_ASSET_STATUSES:
        return STATUS_UNMONITORED

    state = asset.get("protectionState")
    if state in SEGMENTED_PROTECTION_STATES:
        return STATUS_SEGMENTED
    if state in LEARNING_WITH_BLOCKS_PROTECTION_STATES:
        return STATUS_LEARNING_WITH_BLOCKS
    if state in LEARNING_PROTECTION_STATES:
        return STATUS_LEARNING
    return STATUS_MONITORED


def is_enforcing(asset: dict) -> bool:
    """True when rules are actually applied to this asset's firewall."""
    if asset.get("assetStatus") not in MONITORED_ASSET_STATUSES:
        return False
    return asset.get("protectionState") in ENFORCING_PROTECTION_STATES


# ------------------------------------------------------------------------ rules

RULE_ACTION_ALLOW = 1
RULE_ACTION_BLOCK = 2

RULE_STATE_ENABLED = 1
RULE_STATE_DISABLED = 2

RULE_DIRECTION_INBOUND = 1
RULE_DIRECTION_OUTBOUND = 2

# ZN uses 256 as an "any protocol" sentinel; it is outside the IANA protocol range
# that the OpenAPI spec documents. Paired with an empty `ports` string it means
# "any port, any protocol".
PROTOCOL_ANY = 256
PROTOCOL_ICMP = 1
PROTOCOL_TCP = 6
PROTOCOL_UDP = 17

PROTOCOL_NAMES = {PROTOCOL_TCP: "tcp", PROTOCOL_UDP: "udp", PROTOCOL_ICMP: "icmp"}

# --------------------------------------------------------------------- entities

# Builtin group ids with fixed meanings. These do not match the public /groups path
# regex and cannot be expanded via the API, so their membership is computed locally
# from asset attributes. Source: go/common/pkg/entities/builtin/consts.go.
BUILTIN_ANY = "b:110001"
BUILTIN_ALL_SEGMENTED = "b:110002"
BUILTIN_ALL_AD = "b:110003"
BUILTIN_SEGMENTED_SERVERS = "b:110004"
BUILTIN_SEGMENTED_CLIENTS = "b:110005"
BUILTIN_UNMONITORED = "b:110006"
BUILTIN_ANY_VPN = "b:110008"
BUILTIN_LEARNING_WITH_BLOCKS = "b:110009"
BUILTIN_MONITORED = "b:110010"
BUILTIN_ALL_SEGMENTED_OT = "b:114002"
BUILTIN_ALL_IPS = "b:120000000000"

# assetType: 0-3 are IT (Unknown/Client/Server/VirtualCluster); everything from 4 up to
# the OT_IOT_DEVICES_END_MARKER sentinel is an OT/IoT device class.
ASSET_TYPE_CLIENT = 1
ASSET_TYPE_SERVER = 2
OT_ASSET_TYPE_FLOOR = 4
OT_ASSET_TYPE_END_MARKER = 1000


def is_ot_asset(asset: dict) -> bool:
    """True for OT/IoT assets.

    Two independent signals: the entity id subtype `a:t:...`, and an assetType in the
    OT/IoT device-class range. Either is sufficient.
    """
    asset_id = asset.get("id") or ""
    if asset_id.startswith("a:t:"):
        return True
    asset_type = asset.get("assetType")
    if isinstance(asset_type, int):
        return OT_ASSET_TYPE_FLOOR <= asset_type < OT_ASSET_TYPE_END_MARKER
    return False


# Outbound restriction levels (setOutboundRestriction). Anything other than
# NO_RESTRICTION means outbound traffic is subject to default-deny in some scope.
OUTBOUND_NO_RESTRICTION = 1
OUTBOUND_RESTRICTED_INTERNAL = 2
OUTBOUND_RESTRICTED_EXTERNAL = 3
OUTBOUND_RESTRICTED_BOTH = 4

# Restrictions that cause internal (east-west) outbound traffic to be default-denied.
# External-only restriction does not affect asset-to-asset reachability inside the estate.
OUTBOUND_RESTRICTS_INTERNAL = frozenset({OUTBOUND_RESTRICTED_INTERNAL, OUTBOUND_RESTRICTED_BOTH})


# ------------------------------------------------------------------------ ports

# High-risk lateral-movement ports, the fixed probe list a typical lateral-movement scan uses.
# Used for destinations where Zero Networks has no listening-port data (unmonitored
# assets have no agent), unioned with the environment's configured privileged ports.
LATERAL_MOVEMENT_PORTS = (22, 23, 445, 1433, 2701, 3389, 5900, 5985, 5986, 7900)

# Commonly-attacked / lateral-movement-relevant ports across an enterprise estate,
# independent of any one environment's configured privileged-port settings. Unioned
# with the environment's own settings (never written back) to decide what counts as
# "privileged" for reporting purposes only.
COMMON_PRIVILEGED_TCP_PORTS = (
    21, 22, 23, 25, 53, 88, 110, 111, 135, 139, 143, 389, 443, 445, 464,
    512, 513, 514, 636, 1433, 1521, 2049, 2701, 3268, 3269, 3306, 3389,
    5432, 5900, 5985, 5986, 6379, 7900, 27017,
)
COMMON_PRIVILEGED_UDP_PORTS = (53, 88, 111, 137, 138, 161, 389, 464, 2049)

# IANA dynamic/ephemeral range floor. Ports at or above this are per-boot RPC churn
# rather than stable services, so --excludeEphemeral drops them.
EPHEMERAL_PORT_FLOOR = 49152


def parse_port_string(ports: str | None) -> list[int]:
    """Expand a ZN port string like ``"22,443,8000-8010"`` into individual ports.

    Returns an empty list for None/empty input. Malformed chunks are skipped rather
    than raising -- a single bad entry should not abort a run over thousands of assets.
    """
    if not ports:
        return []

    result: list[int] = []
    for chunk in str(ports).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, _, end_s = chunk.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError:
                continue
            if start <= end and end - start <= 65535:
                result.extend(range(start, end + 1))
        else:
            try:
                result.append(int(chunk))
            except ValueError:
                continue
    return result


# ------------------------------------------------------------------- services

# Well-known service names for the privileged and lateral-movement ports, keyed by
# (port, protocol) using the same protocol strings as the CSV's Protocol column
# (see PROTOCOL_NAMES). Only widely recognised names are listed; anything absent
# (e.g. 7900) resolves to "" via service_name().
SERVICE_NAMES: dict[tuple[int, str], str] = {
    (21, "tcp"): "FTP",
    (22, "tcp"): "SSH",
    (23, "tcp"): "Telnet",
    (25, "tcp"): "SMTP",
    (53, "tcp"): "DNS",
    (53, "udp"): "DNS",
    (80, "tcp"): "HTTP",
    (88, "tcp"): "Kerberos",
    (88, "udp"): "Kerberos",
    (110, "tcp"): "POP3",
    (111, "tcp"): "RPCbind",
    (111, "udp"): "RPCbind",
    (135, "tcp"): "RPC Endpoint Mapper",
    (137, "udp"): "NetBIOS Name",
    (138, "udp"): "NetBIOS Datagram",
    (139, "tcp"): "NetBIOS Session",
    (143, "tcp"): "IMAP",
    (161, "udp"): "SNMP",
    (389, "tcp"): "LDAP",
    (389, "udp"): "LDAP",
    (443, "tcp"): "HTTPS",
    (445, "tcp"): "SMB",
    (464, "tcp"): "Kerberos Password",
    (464, "udp"): "Kerberos Password",
    (512, "tcp"): "rexec",
    (513, "tcp"): "rlogin",
    (514, "tcp"): "rsh",
    (514, "udp"): "Syslog",
    (636, "tcp"): "LDAPS",
    (1433, "tcp"): "MSSQL",
    (1521, "tcp"): "Oracle",
    (2049, "tcp"): "NFS",
    (2049, "udp"): "NFS",
    (2701, "tcp"): "SCCM Remote Control",
    (3268, "tcp"): "Global Catalog",
    (3269, "tcp"): "Global Catalog SSL",
    (3306, "tcp"): "MySQL",
    (3389, "tcp"): "RDP",
    (5432, "tcp"): "PostgreSQL",
    (5900, "tcp"): "VNC",
    (5985, "tcp"): "WinRM",
    (5986, "tcp"): "WinRM HTTPS",
    (6379, "tcp"): "Redis",
    (8080, "tcp"): "HTTP-alt",
    (9389, "tcp"): "AD Web Services",
    (27017, "tcp"): "MongoDB",
}


def service_name(port: int, protocol: str) -> str:
    """Well-known service name for a port/protocol pair, or "" if unknown."""
    return SERVICE_NAMES.get((port, protocol), "")
