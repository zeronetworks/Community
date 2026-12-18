"""Deciding which ports to evaluate against each destination.

For a monitored destination the answer is its observed listening ports -- what the
agent reports is actually accepting connections. Unmonitored destinations have no
agent and therefore no port data, so a fixed assumption is used instead: the
high-risk lateral-movement set unioned with whatever ports this environment treats
as privileged. Those rows are marked ``assumed`` so an assumption is never mistaken
for an observation.
"""

from __future__ import annotations

from dataclasses import dataclass

from .zn_model import (
    EPHEMERAL_PORT_FLOOR,
    LATERAL_MOVEMENT_PORTS,
    PROTOCOL_TCP,
    PROTOCOL_UDP,
    parse_port_string,
)

PORT_SOURCE_LISTENING = "listening"
PORT_SOURCE_ASSUMED = "assumed"


@dataclass(frozen=True)
class Candidate:
    """One port to evaluate against a destination."""

    port: int
    protocol: int
    # Listening process, when known -- rules can scope themselves to a process.
    process_name: str | None
    source: str


@dataclass(frozen=True)
class PortPolicy:
    """How the CLI flags narrow the candidate set."""

    explicit_ports: tuple[int, ...] | None = None
    exclude_udp: bool = False
    exclude_ephemeral: bool = False

    def keep(self, port: int, protocol: int) -> bool:
        if self.explicit_ports is not None and port not in self.explicit_ports:
            return False
        if self.exclude_udp and protocol == PROTOCOL_UDP:
            return False
        if self.exclude_ephemeral and port >= EPHEMERAL_PORT_FLOOR:
            return False
        return True


def assumed_ports(privileged_settings: dict) -> tuple[tuple[int, int], ...]:
    """Build the (port, protocol) set used for destinations with no port data.

    Combines the fixed lateral-movement list with the environment's own privileged
    ports, so an environment that treats an unusual port as sensitive still gets it
    evaluated.
    """
    tcp = set(LATERAL_MOVEMENT_PORTS)
    tcp.update(parse_port_string((privileged_settings or {}).get("tcpPorts")))
    udp = set(parse_port_string((privileged_settings or {}).get("udpPorts")))

    out = [(p, PROTOCOL_TCP) for p in sorted(tcp)]
    out += [(p, PROTOCOL_UDP) for p in sorted(udp)]
    return tuple(out)


def candidates_for_destination(
    triples: list[list[int]] | None,
    process_names: list[str],
    fallback: tuple[tuple[int, int], ...],
    policy: PortPolicy,
) -> list[Candidate]:
    """Return the ports to evaluate against one destination.

    ``triples`` are ``[port, protocol, processNameIndex]`` rows as stored in the
    snapshot. A destination with none -- an unmonitored host, which has no agent --
    falls back to the assumed port set.
    """
    candidates: list[Candidate] = []

    for port, protocol, name_index in triples or []:
        if not policy.keep(port, protocol):
            continue
        name = process_names[name_index] if 0 <= name_index < len(process_names) else None
        candidates.append(
            Candidate(port, protocol, name or None, PORT_SOURCE_LISTENING)
        )

    if not candidates and not triples:
        for port, protocol in fallback:
            if policy.keep(port, protocol):
                candidates.append(Candidate(port, protocol, None, PORT_SOURCE_ASSUMED))

    return candidates
