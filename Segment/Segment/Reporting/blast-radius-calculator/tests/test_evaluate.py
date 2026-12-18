"""Unit tests for the reachability evaluator.

These cover the rules that are easy to get subtly wrong and impossible to notice in
aggregate output: block-beats-allow, the three different default postures, group and
subnet coverage, and how unresolvable entities are surfaced rather than guessed.

Run with:  uv run pytest -q
"""

from blast_radius.entities import (
    decode_builtin_ip_range,
    decode_builtin_subnet,
    resolve_remote_entities,
)
from blast_radius.evaluate import (
    REASON_ALLOWED_BY_RULE,
    REASON_BLOCKED_BY_RULE,
    REASON_NO_ALLOW_RULE,
    REASON_NO_DEFAULT_DENY,
    REASON_NO_ENFORCEMENT,
    REASON_OUTBOUND_DEFAULT_ALLOW,
    REASON_OUTBOUND_RESTRICTED,
    evaluate_reachability,
    evaluate_side,
    prepare_rules,
)
from blast_radius.zn_model import PROTOCOL_ANY, PROTOCOL_TCP, classify_asset

# --------------------------------------------------------------------- fixtures

SEGMENTED = {"id": "a:a:dst00001", "assetStatus": 7, "protectionState": 3, "assetType": 2,
             "ipV4Addresses": ["10.0.0.10"], "fqdn": "dst.example.com"}
LEARNING = {**SEGMENTED, "id": "a:a:learn001", "protectionState": 5}
LEARN_BLOCKS = {**SEGMENTED, "id": "a:a:lwb00001", "protectionState": 15}
UNMONITORED = {"id": "a:a:unmon001", "assetStatus": 1, "protectionState": 1,
               "ipV4Addresses": ["10.0.0.99"]}
SOURCE = {"id": "a:a:src00001", "assetStatus": 7, "protectionState": 3, "assetType": 1,
          "ipV4Addresses": ["10.0.0.5"], "outboundRestriction": 1, "fqdn": "src.example.com"}


def rule(rule_id, action, remote, ports="3389", protocol=PROTOCOL_TCP, state=1, processes=None):
    """Build a rule in the shape the snapshot stores."""
    return {
        "id": rule_id, "action": action, "state": state,
        "portsList": [{"ports": ports, "protocolType": protocol}],
        "remoteEntityIdsList": remote,
        "localProcessesList": processes if processes is not None else ["*"],
    }


def inbound(rules, groups=None, **kw):
    return prepare_rules(rules, groups or {}, **kw)


# ------------------------------------------------------------------ precedence

def test_block_beats_allow_regardless_of_order():
    """A BLOCK must win even when an ALLOW also matches, and in either list order."""
    allow = rule("allow-1", 1, ["a:a:src00001"])
    block = rule("block-1", 2, ["a:a:src00001"])
    for rules in ([allow, block], [block, allow]):
        v = evaluate_side(SEGMENTED, inbound(rules), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
        assert not v.allowed
        assert v.reason == REASON_BLOCKED_BY_RULE
        assert v.rule_ids == ["block-1"]


def test_allow_rule_permits_matching_source():
    v = evaluate_side(SEGMENTED, inbound([rule("a1", 1, ["a:a:src00001"])]),
                      SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert v.allowed and v.reason == REASON_ALLOWED_BY_RULE


def test_allow_rule_for_a_different_source_does_not_help():
    v = evaluate_side(SEGMENTED, inbound([rule("a1", 1, ["a:a:other999"])]),
                      SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed and v.reason == REASON_NO_ALLOW_RULE


# ------------------------------------------------------------ default postures

def test_segmented_inbound_defaults_to_deny():
    v = evaluate_side(SEGMENTED, inbound([]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed and v.reason == REASON_NO_ALLOW_RULE


def test_outbound_defaults_to_allow_when_unrestricted():
    v = evaluate_side(SOURCE, inbound([]), SEGMENTED, 3389, PROTOCOL_TCP, is_outbound=True)
    assert v.allowed and v.reason == REASON_OUTBOUND_DEFAULT_ALLOW


def test_outbound_denies_when_internally_restricted():
    restricted = {**SOURCE, "outboundRestriction": 2}
    v = evaluate_side(restricted, inbound([]), SEGMENTED, 3389, PROTOCOL_TCP, is_outbound=True)
    assert not v.allowed and v.reason == REASON_OUTBOUND_RESTRICTED


def test_external_only_restriction_does_not_block_east_west():
    """RESTRICTED_EXTERNAL(3) constrains internet egress, not asset-to-asset traffic."""
    restricted = {**SOURCE, "outboundRestriction": 3}
    v = evaluate_side(restricted, inbound([]), SEGMENTED, 3389, PROTOCOL_TCP, is_outbound=True)
    assert v.allowed


def test_pure_learning_enforces_nothing_even_with_a_block_rule():
    v = evaluate_side(LEARNING, inbound([rule("b1", 2, ["a:a:src00001"])]),
                      SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert v.allowed and v.reason == REASON_NO_ENFORCEMENT


def test_learning_with_blocks_enforces_blocks():
    v = evaluate_side(LEARN_BLOCKS, inbound([rule("b1", 2, ["a:a:src00001"])]),
                      SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed and v.reason == REASON_BLOCKED_BY_RULE


def test_learning_with_blocks_has_no_default_deny():
    """The defining difference from segmented: unmatched traffic still passes."""
    v = evaluate_side(LEARN_BLOCKS, inbound([]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert v.allowed and v.reason == REASON_NO_DEFAULT_DENY


def test_unmonitored_destination_enforces_nothing():
    v = evaluate_side(UNMONITORED, inbound([rule("b1", 2, ["a:a:src00001"])]),
                      SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert v.allowed and v.reason == REASON_NO_ENFORCEMENT


# ------------------------------------------------------------- port / protocol

def test_port_outside_the_rule_does_not_match():
    v = evaluate_side(SEGMENTED, inbound([rule("a1", 1, ["a:a:src00001"], ports="445")]),
                      SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed


def test_protocol_any_with_empty_ports_matches_everything():
    r = rule("a1", 1, ["a:a:src00001"], ports="", protocol=PROTOCOL_ANY)
    for port in (22, 3389, 65000):
        v = evaluate_side(SEGMENTED, inbound([r]), SOURCE, port, PROTOCOL_TCP, is_outbound=False)
        assert v.allowed, port


def test_udp_rule_does_not_cover_the_same_tcp_port():
    r = rule("a1", 1, ["a:a:src00001"], ports="3389", protocol=17)
    v = evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed


def test_port_ranges_are_expanded():
    r = rule("a1", 1, ["a:a:src00001"], ports="8000-8002")
    assert evaluate_side(SEGMENTED, inbound([r]), SOURCE, 8001, PROTOCOL_TCP, is_outbound=False).allowed
    assert not evaluate_side(SEGMENTED, inbound([r]), SOURCE, 8003, PROTOCOL_TCP, is_outbound=False).allowed


def test_process_constraint_is_honoured_but_lenient_when_unknown():
    r = rule("a1", 1, ["a:a:src00001"], processes=["*\\SPOOLSV.EXE"])
    prepared = inbound([r])
    assert evaluate_side(SEGMENTED, prepared, SOURCE, 3389, PROTOCOL_TCP,
                         is_outbound=False, process_name="C:\\Windows\\System32\\spoolsv.exe").allowed
    assert not evaluate_side(SEGMENTED, prepared, SOURCE, 3389, PROTOCOL_TCP,
                             is_outbound=False, process_name="C:\\nginx.exe").allowed
    # Unknown process must not invent protection that may not exist.
    assert evaluate_side(SEGMENTED, prepared, SOURCE, 3389, PROTOCOL_TCP,
                         is_outbound=False, process_name=None).allowed


def test_disabled_rules_are_not_enforced_unless_pending_requested():
    r = rule("a1", 1, ["a:a:src00001"], state=2)
    assert not evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False).allowed
    assert evaluate_side(SEGMENTED, inbound([r], include_pending=True), SOURCE, 3389,
                         PROTOCOL_TCP, is_outbound=False).allowed


# ----------------------------------------------------------- entity resolution

def test_group_membership_covers_the_source():
    r = rule("a1", 1, ["g:s:group001"])
    prepared = inbound([r], {"g:s:group001": ["a:a:src00001", "a:a:other"]})
    assert evaluate_side(SEGMENTED, prepared, SOURCE, 3389, PROTOCOL_TCP, is_outbound=False).allowed


def test_builtin_any_covers_everything():
    r = rule("a1", 1, ["b:110001"])
    assert evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False).allowed


def test_builtin_segmented_clients_matches_only_segmented_clients():
    r = rule("a1", 1, ["b:110005"])
    prepared = inbound([r])
    assert evaluate_side(SEGMENTED, prepared, SOURCE, 3389, PROTOCOL_TCP, is_outbound=False).allowed
    server_src = {**SOURCE, "assetType": 2}
    assert not evaluate_side(SEGMENTED, prepared, server_src, 3389, PROTOCOL_TCP, is_outbound=False).allowed


def test_subnet_coverage_by_ip():
    # 10.0.0.0/24 -> b:1 2 0a000000 18
    r = rule("a1", 1, ["b:120a00000018"])
    assert decode_builtin_subnet("b:120a00000018").compressed == "10.0.0.0/24"
    assert evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False).allowed
    off_subnet = {**SOURCE, "ipV4Addresses": ["192.168.1.5"]}
    assert not evaluate_side(SEGMENTED, inbound([r]), off_subnet, 3389, PROTOCOL_TCP, is_outbound=False).allowed


def test_ip_range_decoding_and_coverage():
    # 10.0.0.1 - 10.0.0.20
    rng = decode_builtin_ip_range("b:140a0000010a000014")
    assert (str(rng[0]), str(rng[1])) == ("10.0.0.1", "10.0.0.20")
    r = rule("a1", 1, ["b:140a0000010a000014"])
    assert evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False).allowed


def test_unresolvable_entity_flags_uncertainty_rather_than_guessing():
    """An FQDN remote cannot be resolved statically, so a deny must be marked uncertain."""
    r = rule("a1", 1, ["b:17somefqdn"])
    v = evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed
    assert v.uncertain, "a deny that an unresolved allow-rule might have overturned must be flagged"


def test_unexpanded_group_is_unresolvable_not_empty():
    r = rule("a1", 1, ["g:s:never-expanded"])
    resolved = resolve_remote_entities(["g:s:never-expanded"], {})
    assert resolved.has_unresolvable()
    v = evaluate_side(SEGMENTED, inbound([r]), SOURCE, 3389, PROTOCOL_TCP, is_outbound=False)
    assert v.uncertain


# ---------------------------------------------------------------- both sides

def test_traffic_must_survive_both_directions():
    """An inbound allow is not enough if the source's outbound policy denies."""
    restricted_src = {**SOURCE, "outboundRestriction": 2}
    r = evaluate_reachability(
        restricted_src, inbound([]), SEGMENTED, inbound([rule("a1", 1, ["a:a:src00001"])]),
        3389, PROTOCOL_TCP,
    )
    assert not r.reachable and r.reason == REASON_OUTBOUND_RESTRICTED


def test_both_sides_permitting_is_reachable():
    r = evaluate_reachability(
        SOURCE, inbound([]), SEGMENTED, inbound([rule("a1", 1, ["a:a:src00001"])]),
        3389, PROTOCOL_TCP,
    )
    assert r.reachable and r.rule_ids == ["a1"]


def test_break_glass_bypasses_enforcement():
    r = evaluate_reachability(
        SOURCE, inbound([]), SEGMENTED, inbound([rule("b1", 2, ["a:a:src00001"])]),
        3389, PROTOCOL_TCP, break_glass_inbound=True, break_glass_outbound=True,
    )
    assert r.reachable


# ----------------------------------------------------------- classification

def test_classification_buckets():
    assert classify_asset({"assetStatus": 7, "protectionState": 3}) == "segmented"
    assert classify_asset({"assetStatus": 7, "protectionState": 8}) == "segmented"
    assert classify_asset({"assetStatus": 7, "protectionState": 4}) == "monitored"
    assert classify_asset({"assetStatus": 7, "protectionState": 9}) == "monitored"
    assert classify_asset({"assetStatus": 7, "protectionState": 13}) == "learning-with-blocks"
    assert classify_asset({"assetStatus": 7, "protectionState": 14}) == "learning-with-blocks"
    assert classify_asset({"assetStatus": 7, "protectionState": 15}) == "learning-with-blocks"
    assert classify_asset({"assetStatus": 7, "protectionState": 5}) == "learning"
    assert classify_asset({"assetStatus": 7, "protectionState": 1}) == "monitored"
    assert classify_asset({"assetStatus": 1, "protectionState": 3}) == "unmonitored"
    assert classify_asset({"assetStatus": 13, "protectionState": 3}) == "unmonitored"


# ------------------------------------------------------------------ OT / switch

# No OT estate existed in the environment used during development, so these tests are
# the only thing exercising the switch-rule path. Treat them as the contract.

OT_DEST = {"id": "a:t:ot000001", "assetStatus": 7, "protectionState": 3, "assetType": 13,
           "ipV4Addresses": ["10.0.5.10"], "fqdn": "plc1.plant.example.com"}


def switch_rule(rule_id, action, remote, local_ports="502", protocol=PROTOCOL_TCP, state=1):
    """Build an OT switch ACL, which uses a different shape from a host rule."""
    return {
        "id": rule_id, "action": action, "state": state, "direction": 1,
        "switchProtocols": [
            {"localPorts": local_ports, "remotePorts": "", "protocolType": protocol}
        ],
        "remoteEntitiesIdList": remote,
    }


def test_ot_asset_detection():
    from blast_radius.zn_model import is_ot_asset
    assert is_ot_asset(OT_DEST)
    assert is_ot_asset({"id": "a:a:x", "assetType": 13})   # PLC by type
    assert not is_ot_asset({"id": "a:a:x", "assetType": 2})


def test_switch_rule_allows_matching_local_port():
    from blast_radius.evaluate import prepare_switch_rules
    prepared = prepare_switch_rules([switch_rule("s1", 1, ["a:a:src00001"])], {})
    v = evaluate_side(OT_DEST, prepared, SOURCE, 502, PROTOCOL_TCP, is_outbound=False)
    assert v.allowed and v.reason == REASON_ALLOWED_BY_RULE


def test_switch_rule_matches_on_local_not_remote_ports():
    """For inbound traffic the destination port is localPorts; remotePorts is the peer's."""
    from blast_radius.evaluate import prepare_switch_rules
    r = switch_rule("s1", 1, ["a:a:src00001"], local_ports="502")
    r["switchProtocols"][0]["remotePorts"] = "44818"
    prepared = prepare_switch_rules([r], {})
    assert evaluate_side(OT_DEST, prepared, SOURCE, 502, PROTOCOL_TCP, is_outbound=False).allowed
    assert not evaluate_side(OT_DEST, prepared, SOURCE, 44818, PROTOCOL_TCP, is_outbound=False).allowed


def test_switch_block_beats_switch_allow():
    from blast_radius.evaluate import prepare_switch_rules
    prepared = prepare_switch_rules(
        [switch_rule("s-allow", 1, ["a:a:src00001"]), switch_rule("s-block", 2, ["a:a:src00001"])], {}
    )
    v = evaluate_side(OT_DEST, prepared, SOURCE, 502, PROTOCOL_TCP, is_outbound=False)
    assert not v.allowed and v.rule_ids == ["s-block"]


def test_block_if_not_allowed_catchall_does_not_deny_everything():
    """The synthetic OT catch-all restates default-deny; treating it as an explicit
    block would wrongly override a legitimate allow rule."""
    from blast_radius.evaluate import prepare_switch_rules
    catchall = switch_rule("s-catchall", 4, ["b:110001"], local_ports="")
    allow = switch_rule("s-allow", 1, ["a:a:src00001"])
    prepared = prepare_switch_rules([catchall, allow], {})
    assert evaluate_side(OT_DEST, prepared, SOURCE, 502, PROTOCOL_TCP, is_outbound=False).allowed
    # With nothing else matching, a segmented OT asset still defaults to deny.
    only_catchall = prepare_switch_rules([catchall], {})
    assert not evaluate_side(OT_DEST, only_catchall, SOURCE, 502, PROTOCOL_TCP, is_outbound=False).allowed


def test_switch_rules_have_no_process_scoping():
    """Switch ACLs act on the wire, so a process name must not affect the match."""
    from blast_radius.evaluate import prepare_switch_rules
    prepared = prepare_switch_rules([switch_rule("s1", 1, ["a:a:src00001"])], {})
    v = evaluate_side(OT_DEST, prepared, SOURCE, 502, PROTOCOL_TCP,
                      is_outbound=False, process_name="C:\\anything.exe")
    assert v.allowed


def test_switch_rule_group_expansion():
    from blast_radius.evaluate import prepare_switch_rules
    prepared = prepare_switch_rules(
        [switch_rule("s1", 1, ["g:o:otgroup1"])], {"g:o:otgroup1": ["a:a:src00001"]}
    )
    assert evaluate_side(OT_DEST, prepared, SOURCE, 502, PROTOCOL_TCP, is_outbound=False).allowed


# ---------------------------------------------------------------- rule interning
#
# These cover the central rule cache (snapshot.intern_rule_sets / rules_for_asset):
# rule definitions and rule *sets* must be stored once and shared, never duplicated
# per asset, and reading them back must reproduce exactly what was interned.

from blast_radius.snapshot import intern_rule_sets, rules_for_asset


def _rule(rule_id, **extra):
    return {"id": rule_id, "action": 1, "state": 1, **extra}


def test_intern_rule_sets_identical_lists_share_one_set_index():
    per_asset = {
        "a:a:1": [_rule("r1"), _rule("r2")],
        "a:a:2": [_rule("r2"), _rule("r1")],  # same rules, different order
    }
    definitions: dict = {}
    sets: dict = {}
    mapping = intern_rule_sets(per_asset, definitions, sets)

    assert mapping["a:a:1"] == mapping["a:a:2"]
    assert len(sets) == 1
    assert len(definitions) == 2
    assert set(definitions) == {"r1", "r2"}


def test_intern_rule_sets_different_lists_get_different_set_indices():
    per_asset = {
        "a:a:1": [_rule("r1")],
        "a:a:2": [_rule("r1"), _rule("r2")],
    }
    definitions: dict = {}
    sets: dict = {}
    mapping = intern_rule_sets(per_asset, definitions, sets)

    assert mapping["a:a:1"] != mapping["a:a:2"]
    assert len(sets) == 2


def test_rules_for_asset_round_trips_through_interning():
    original = [_rule("r1", portsList=[{"ports": "445", "protocolType": 6}]), _rule("r2")]
    per_asset = {"a:a:1": original}
    definitions: dict = {}
    sets: dict = {}
    mapping = intern_rule_sets(per_asset, definitions, sets)

    snap = {
        "assetInboundRuleSet": mapping,
        "inboundRuleSets": sets,
        "ruleDefinitions": definitions,
    }
    rehydrated = rules_for_asset(snap, "a:a:1", "inbound")
    assert sorted(rehydrated, key=lambda r: r["id"]) == sorted(original, key=lambda r: r["id"])


def test_rules_for_asset_returns_empty_for_unknown_asset():
    snap = {"assetInboundRuleSet": {}, "inboundRuleSets": {}, "ruleDefinitions": {}}
    assert rules_for_asset(snap, "a:a:does-not-exist", "inbound") == []


def test_intern_rule_sets_skips_assets_with_no_rules():
    per_asset = {"a:a:1": []}
    definitions: dict = {}
    sets: dict = {}
    mapping = intern_rule_sets(per_asset, definitions, sets)
    assert mapping == {}
    assert sets == {}


# ----------------------------------------------------------- port normalisation
#
# candidates_for_destination now reads pre-normalised [port, protocol, nameIndex]
# triples (snapshot.py builds these) instead of the raw nested API shape.

from blast_radius.ports import PortPolicy, candidates_for_destination


def test_candidates_for_destination_none_triples_uses_fallback():
    fallback = ((445, PROTOCOL_TCP), (3389, PROTOCOL_TCP))
    result = candidates_for_destination(None, [], fallback, PortPolicy())
    assert {(c.port, c.protocol) for c in result} == {(445, 6), (3389, 6)}
    assert all(c.source == "assumed" for c in result)


def test_candidates_for_destination_filtered_to_empty_does_not_fall_back():
    """A host whose real ports are all excluded by policy must yield nothing --
    falling back to the assumed set here would invent probes the user excluded."""
    triples = [[445, PROTOCOL_TCP, 0]]
    fallback = ((445, PROTOCOL_TCP), (3389, PROTOCOL_TCP))
    policy = PortPolicy(explicit_ports=(9999,))
    result = candidates_for_destination(triples, ["System"], fallback, policy)
    assert result == []


def test_candidates_for_destination_uses_real_triples_when_present():
    triples = [[445, PROTOCOL_TCP, 0], [3389, PROTOCOL_TCP, 1]]
    fallback = ((22, PROTOCOL_TCP),)
    result = candidates_for_destination(triples, ["System", "TermService"], fallback, PortPolicy())
    assert {(c.port, c.process_name, c.source) for c in result} == {
        (445, "System", "listening"),
        (3389, "TermService", "listening"),
    }


# --------------------------------------------------------------------- paginator

def test_get_all_offset_ignores_null_next_offset():
    """Some endpoints (notably /protection/rules/*) always report nextOffset: null
    even when more pages exist; the paginator must keep going while full pages
    come back rather than stopping after the first."""
    import asyncio

    from blast_radius.zn_client import MAX_PAGE_SIZE, ZnClient

    pages = [
        {"items": [{"id": i} for i in range(MAX_PAGE_SIZE)], "count": MAX_PAGE_SIZE + 10, "nextOffset": None},
        {"items": [{"id": i} for i in range(MAX_PAGE_SIZE, MAX_PAGE_SIZE + 10)], "count": MAX_PAGE_SIZE + 10, "nextOffset": None},
    ]

    class StubClient(ZnClient):
        def __init__(self):
            self.calls = 0

        async def get(self, path, params=None, *, allow_missing=False):
            page = pages[self.calls]
            self.calls += 1
            return page

    stub = StubClient()
    items = asyncio.run(stub.get_all_offset("some/path"))
    assert len(items) == MAX_PAGE_SIZE + 10
    assert stub.calls == 2
