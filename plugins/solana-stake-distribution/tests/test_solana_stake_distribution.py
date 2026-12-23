"""Offline unit and Hermes SDK tests for solana-stake-distribution."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
from hermes_sdk import ToolError
from hermes_sdk.testing import TestHost

PLUGIN_DIR = Path(__file__).resolve().parents[1]
SAMPLE_RPC_PATH = PLUGIN_DIR / "examples" / "sample_get_vote_accounts.json"
SAMPLE_EDGE_PATH = PLUGIN_DIR / "examples" / "sample_edge_cases.json"


def _load_plugin_module():
    pkg_name = "solana_stake_distribution_testpkg"
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(PLUGIN_DIR)],
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = module
    spec.loader.exec_module(module)
    return module


PLUGIN_MOD = _load_plugin_module()
ANALYZER_MOD = sys.modules["solana_stake_distribution_testpkg.analyzer"]

summarize_vote_accounts_json = ANALYZER_MOD.summarize_vote_accounts_json
StakeDistributionError = ANALYZER_MOD.StakeDistributionError
format_share_percent = ANALYZER_MOD.format_share_percent
U64_MAX = ANALYZER_MOD.U64_MAX


def test_sample_rpc_envelope_example_and_js_safe_strings():
    raw_json = SAMPLE_RPC_PATH.read_text(encoding="utf-8")
    res = summarize_vote_accounts_json(raw_json, top_n=5)

    assert res["input_format"] == "rpc_envelope"
    assert res["counts"]["raw_total_entries"] == 9
    assert res["counts"]["included_vote_accounts"] == 9
    assert res["counts"]["included_current_vote_accounts"] == 7
    assert res["counts"]["included_delinquent_vote_accounts"] == 2
    assert res["counts"]["zero_stake_vote_accounts"] == 1
    assert res["counts"]["distinct_node_identities"] == 7
    assert res["counts"]["zero_stake_node_identities"] == 1
    assert res["counts"]["multi_vote_account_node_identities"] == 2
    assert res["counts"]["duplicate_vote_entries_skipped"] == 0
    assert res["counts"]["bad_entries_skipped"] == 0

    expected_current = (
        12_000_000_000_000_123
        + 3_000_000_000_000_007
        + 11_000_000_000_000_000
        + 9_500_000_000_000_000
        + 8_000_000_000_000_000
        + 4_500_000_000_000_000
    )
    expected_delinquent = 1_500_000_000_000_000 + 2_500_000_000_000_000
    expected_total = expected_current + expected_delinquent

    assert res["stake_totals"]["current_active_stake_lamports"] == expected_current
    assert res["stake_totals"]["current_active_stake_lamports_str"] == str(expected_current)
    assert res["stake_totals"]["delinquent_active_stake_lamports"] == expected_delinquent
    assert res["stake_totals"]["delinquent_active_stake_lamports_str"] == str(expected_delinquent)
    assert res["stake_totals"]["total_active_stake_lamports"] == expected_total
    assert res["stake_totals"]["total_active_stake_lamports_str"] == str(expected_total)

    top0 = res["top_nodes"]["nodes"][0]
    assert top0["node_pubkey"] == "Node11111111111111111111111111111111111111A"
    assert top0["active_stake_lamports"] == 15_000_000_000_000_130
    assert top0["active_stake_lamports_str"] == "15000000000000130"
    assert top0["current_stake_lamports_str"] == "15000000000000130"
    assert top0["delinquent_stake_lamports_str"] == "0"
    assert top0["vote_account_count"] == 2
    assert res["top_nodes"]["truncated"] is True
    assert res["top_nodes"]["returned"] == 5

    top4 = res["top_nodes"]["nodes"][4]
    assert top4["node_pubkey"] == "Node55555555555555555555555555555555555555E"
    assert top4["active_stake_lamports"] == 6_000_000_000_000_000
    assert top4["current_vote_account_count"] == 1
    assert top4["delinquent_vote_account_count"] == 1

    ot = res["one_third_threshold"]
    assert ot["defined"] is True
    expected_threshold = (expected_total + 2) // 3
    assert ot["threshold_lamports"] == expected_threshold
    assert ot["threshold_lamports_str"] == str(expected_threshold)
    assert ot["min_distinct_node_identities"] == 2
    assert ot["cumulative_stake_lamports"] == 26_000_000_000_000_130
    assert ot["cumulative_stake_lamports_str"] == "26000000000000130"
    assert ot["node_identities"] == [
        "Node11111111111111111111111111111111111111A",
        "Node22222222222222222222222222222222222222B",
    ]


def test_readme_python_projection_preserves_exact_metrics():
    # Mirrors the exact README projection logic (keeping votePubkey, nodePubkey, activatedStake, commission)
    raw = json.loads(SAMPLE_RPC_PATH.read_text(encoding="utf-8"))
    result_part = raw.get("result", raw)
    keep = ("votePubkey", "nodePubkey", "activatedStake", "commission")
    projected = json.dumps(
        {k: [{f: e[f] for f in keep if f in e} for e in result_part.get(k, [])] for k in ("current", "delinquent")},
        separators=(",", ":"),
    )
    full_res = summarize_vote_accounts_json(SAMPLE_RPC_PATH.read_text(encoding="utf-8"), top_n=10)
    proj_res = summarize_vote_accounts_json(projected, top_n=10)
    assert proj_res["stake_totals"] == full_res["stake_totals"]
    assert proj_res["one_third_threshold"] == full_res["one_third_threshold"]
    assert proj_res["top_nodes"] == full_res["top_nodes"]


def test_sample_edge_cases_ties_nonconflicting_duplicates_and_bad_values():
    raw_json = SAMPLE_EDGE_PATH.read_text(encoding="utf-8")
    res = summarize_vote_accounts_json(raw_json, top_n=10)

    assert res["input_format"] == "result_object"
    assert res["counts"]["included_vote_accounts"] == 3
    assert res["counts"]["duplicate_vote_entries_skipped"] == 1
    assert res["counts"]["bad_entries_skipped"] == 3

    nodes = res["top_nodes"]["nodes"]
    assert [n["node_pubkey"] for n in nodes] == [
        "NodeTieAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1",
        "NodeTieBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB1",
        "NodeDup111111111111111111111111111111111111",
    ]
    assert res["stake_totals"]["total_active_stake_lamports"] == 1_200_000_000_000
    assert res["one_third_threshold"]["min_distinct_node_identities"] == 1
    assert res["one_third_threshold"]["node_identities"] == [
        "NodeTieAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1"
    ]

    dup = res["anomalies"]["duplicate_vote_pubkeys"][0]
    assert dup["vote_pubkey"] == "VoteDup111111111111111111111111111111111111"
    assert dup["occurrences"] == 2
    assert dup["cross_status"] is True
    assert dup["conflicting_stake"] is False
    assert dup["conflicting_node_pubkey"] is False

    bad_reasons = {item["reason"] for item in res["anomalies"]["bad_entries"]}
    assert bad_reasons == {
        "negative_activated_stake",
        "non_integer_activated_stake",
        "boolean_activated_stake",
    }
    assert res["anomalies"]["field_warning_count"] == 1
    assert res["anomalies"]["field_warnings"][0]["field"] == "commission"


def test_fail_closed_on_conflicting_duplicates_regardless_of_order():
    # Conflicting activatedStake across two entries -> fails closed in both orders
    e1 = {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100}
    e2 = {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 900}
    for ordered in ([e1, e2], [e2, e1]):
        with pytest.raises(StakeDistributionError) as exc_info:
            summarize_vote_accounts_json(json.dumps({"current": ordered, "delinquent": []}))
        assert exc_info.value.code == "conflicting_duplicate_vote_pubkey"
        assert exc_info.value.details["conflicting_vote_pubkey_count"] == 1
        assert exc_info.value.details["sample_vote_pubkey"] == "V1"

    # Conflicting nodePubkey across current and delinquent -> fails closed
    with pytest.raises(StakeDistributionError) as exc_info:
        summarize_vote_accounts_json(
            json.dumps(
                {
                    "current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100}],
                    "delinquent": [{"votePubkey": "V1", "nodePubkey": "N2", "activatedStake": 100}],
                }
            )
        )
    assert exc_info.value.code == "conflicting_duplicate_vote_pubkey"


def test_skipped_duplicate_does_not_emit_included_commission_warning():
    payload = {
        "current": [
            {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100, "commission": 5},
            {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100, "commission": 150},
        ],
        "delinquent": [],
    }
    res = summarize_vote_accounts_json(json.dumps(payload))
    assert res["counts"]["duplicate_vote_entries_skipped"] == 1
    assert res["anomalies"]["field_warning_count"] == 0


def test_exact_one_third_beyond_float64_precision():
    payload = {
        "current": [
            {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100_000_000_000_000_000},
            {"votePubkey": "V2", "nodePubkey": "N2", "activatedStake": 100_000_000_000_000_000},
            {"votePubkey": "V3", "nodePubkey": "N3", "activatedStake": 100_000_000_000_000_000},
            {"votePubkey": "V4", "nodePubkey": "N4", "activatedStake": 1},
        ],
        "delinquent": [],
    }
    res = summarize_vote_accounts_json(json.dumps(payload))
    total = 300_000_000_000_000_001
    assert res["stake_totals"]["total_active_stake_lamports"] == total
    assert res["stake_totals"]["total_active_stake_lamports_str"] == str(total)
    assert res["one_third_threshold"]["threshold_lamports"] == 100_000_000_000_000_001
    assert res["one_third_threshold"]["threshold_lamports_str"] == "100000000000000001"
    assert res["one_third_threshold"]["min_distinct_node_identities"] == 2
    assert res["one_third_threshold"]["node_identities"] == ["N1", "N2"]

    payload_exact = {
        "current": [
            {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100_000_000_000_000_000},
            {"votePubkey": "V2", "nodePubkey": "N2", "activatedStake": 100_000_000_000_000_000},
            {"votePubkey": "V3", "nodePubkey": "N3", "activatedStake": 100_000_000_000_000_000},
        ],
        "delinquent": [],
    }
    res_exact = summarize_vote_accounts_json(json.dumps(payload_exact))
    assert res_exact["one_third_threshold"]["min_distinct_node_identities"] == 1
    assert res_exact["one_third_threshold"]["node_identities"] == ["N1"]


def test_zero_stake_and_empty_snapshots():
    empty_res = summarize_vote_accounts_json(json.dumps({"current": [], "delinquent": []}))
    assert empty_res["counts"]["distinct_node_identities"] == 0
    assert empty_res["stake_totals"]["total_active_stake_lamports"] == 0
    assert empty_res["stake_totals"]["total_active_stake_lamports_str"] == "0"
    assert empty_res["one_third_threshold"]["defined"] is False
    assert empty_res["one_third_threshold"]["min_distinct_node_identities"] is None
    assert empty_res["one_third_threshold"]["reason"] == "total_supplied_stake_is_zero"

    zero_only = {
        "current": [{"votePubkey": "V0", "nodePubkey": "N0", "activatedStake": 0}],
        "delinquent": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 0}],
    }
    zero_res = summarize_vote_accounts_json(json.dumps(zero_only))
    assert zero_res["counts"]["included_vote_accounts"] == 2
    assert zero_res["counts"]["zero_stake_vote_accounts"] == 2
    assert zero_res["counts"]["distinct_node_identities"] == 2
    assert zero_res["counts"]["zero_stake_node_identities"] == 2
    assert zero_res["one_third_threshold"]["defined"] is False
    assert zero_res["one_third_threshold"]["min_distinct_node_identities"] is None


def test_u64_max_and_multi_u64_sum_without_overflow():
    payload = {
        "current": [
            {"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": U64_MAX},
            {"votePubkey": "V2", "nodePubkey": "N2", "activatedStake": U64_MAX},
            {"votePubkey": "V3", "nodePubkey": "N3", "activatedStake": U64_MAX + 1},
        ],
        "delinquent": [],
    }
    res = summarize_vote_accounts_json(json.dumps(payload))
    assert res["counts"]["included_vote_accounts"] == 2
    assert res["counts"]["bad_entries_skipped"] == 1
    assert res["anomalies"]["bad_entries"][0]["reason"] == "activated_stake_exceeds_u64"
    assert res["stake_totals"]["total_active_stake_lamports"] == 2 * U64_MAX
    assert res["stake_totals"]["total_active_stake_lamports_str"] == str(2 * U64_MAX)
    assert res["one_third_threshold"]["min_distinct_node_identities"] == 1


def test_bounded_outputs_for_large_one_third_set_and_many_anomalies():
    entries = [
        {"votePubkey": f"V{i:03d}", "nodePubkey": f"N{i:03d}", "activatedStake": 1000}
        for i in range(90)
    ]
    entries.extend([{"votePubkey": f"BAD{i}", "nodePubkey": "NBAD", "activatedStake": -1} for i in range(25)])
    res = summarize_vote_accounts_json(json.dumps({"current": entries, "delinquent": []}), top_n=10)
    assert res["one_third_threshold"]["min_distinct_node_identities"] == 30
    assert res["one_third_threshold"]["identities_truncated"] is True
    assert len(res["one_third_threshold"]["node_identities"]) == 25
    assert res["anomalies"]["bad_entry_count"] == 25
    assert res["anomalies"]["bad_entry_samples_truncated"] is True
    assert len(res["anomalies"]["bad_entries"]) == 20


@pytest.mark.parametrize(
    ("raw_input", "expected_code"),
    [
        ("", "empty_input"),
        ("{bad json", "malformed_json"),
        ("[]", "invalid_root_type"),
        ('{"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "rpc down"}}', "rpc_error_envelope"),
        ('{"jsonrpc": "2.0", "id": 1, "result": null}', "invalid_rpc_result"),
        ('{"other": []}', "missing_vote_account_lists"),
        ('{"current": "not-a-list", "delinquent": []}', "invalid_current_list"),
        ('{"current": [], "delinquent": {}}', "invalid_delinquent_list"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": NaN}], "delinquent": []}', "non_finite_json"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": Infinity}], "delinquent": []}', "non_finite_json"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 1e400}], "delinquent": []}', "non_finite_json"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": -1e400}], "delinquent": []}', "non_finite_json"),
        ('{"current": [], "current": [], "delinquent": []}', "duplicate_json_key"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 1, "activatedStake": 2}], "delinquent": []}', "duplicate_json_key"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "\\uD800", "activatedStake": 1}], "delinquent": []}', "invalid_unicode_surrogate"),
        ('{"\\uD800": [], "current": [], "delinquent": []}', "invalid_unicode_surrogate"),
        ('{"current": [], "delinquent": [], "extra": "\ud800"}', "invalid_unicode_surrogate"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": ' + ("9" * 65) + '}], "delinquent": []}', "oversize_integer_literal"),
        ('{"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": ' + ("9" * 4305) + '}], "delinquent": []}', "oversize_integer_literal"),
    ],
)
def test_rejects_malformed_and_hostile_json_inputs(raw_input: str, expected_code: str):
    with pytest.raises(StakeDistributionError) as exc_info:
        summarize_vote_accounts_json(raw_input)
    assert exc_info.value.code == expected_code


def test_rejects_deep_nesting():
    # Depth 20 (> MAX_JSON_DEPTH = 16)
    nested_20 = '{"current": [], "delinquent": [], "x": ' + ("[" * 20) + "0" + ("]" * 20) + "}"
    with pytest.raises(StakeDistributionError) as exc_info:
        summarize_vote_accounts_json(nested_20)
    assert exc_info.value.code == "excessive_nesting"

    # Very deep nesting triggering C/Python RecursionError
    nested_deep = ("[" * 2000) + ("]" * 2000)
    with pytest.raises(StakeDistributionError) as exc_info2:
        summarize_vote_accounts_json(nested_deep)
    assert exc_info2.value.code == "excessive_nesting"


def test_rejects_oversize_input_and_invalid_top_n():
    oversize = '{"current": [], "delinquent": [], "pad": "' + ("x" * 2_000_100) + '"}'
    with pytest.raises(StakeDistributionError) as exc_info:
        summarize_vote_accounts_json(oversize)
    assert exc_info.value.code == "oversize_input"

    for bad_top_n in (0, -1, 51, True):
        with pytest.raises(StakeDistributionError) as exc_info:
            summarize_vote_accounts_json('{"current": [], "delinquent": []}', top_n=bad_top_n)  # type: ignore[arg-type]
        assert exc_info.value.code == "invalid_parameter"


def test_format_share_percent_exact():
    assert format_share_percent(0, 0) is None
    assert format_share_percent(1, 3) == "33.3333%"
    assert format_share_percent(2, 3) == "66.6667%"
    assert format_share_percent(1, 1) == "100.0000%"


def test_partial_lists_omission_warnings():
    only_current = summarize_vote_accounts_json(
        json.dumps({"current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 10}]})
    )
    assert any("missing_delinquent_list" in w for w in only_current["warnings"])
    assert only_current["stake_totals"]["total_active_stake_lamports"] == 10

    only_delinq = summarize_vote_accounts_json(
        json.dumps({"delinquent": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 10}]})
    )
    assert any("missing_current_list" in w for w in only_delinq["warnings"])
    assert only_delinq["stake_totals"]["total_active_stake_lamports"] == 10


def test_hermes_sdk_registration_schema_and_tool_calls():
    plugin = PLUGIN_MOD.plugin
    assert [tool.name for tool in plugin.tools] == ["summarize_solana_stake_distribution"]
    schema = plugin.tools[0].schema
    assert schema["parameters"]["required"] == ["vote_accounts_json"]
    assert set(schema["parameters"]["properties"].keys()) == {"vote_accounts_json", "top_n"}
    assert len(json.dumps(schema)) < 1500

    sample_raw = SAMPLE_RPC_PATH.read_text(encoding="utf-8")
    with TestHost(plugin) as host:
        ok_res = host.call_tool(
            "summarize_solana_stake_distribution",
            {"vote_accounts_json": sample_raw, "top_n": 3},
        )
        assert isinstance(ok_res, dict)
        assert ok_res["top_nodes"]["returned"] == 3
        assert ok_res["one_third_threshold"]["min_distinct_node_identities"] == 2
        assert ok_res["stake_totals"]["total_active_stake_lamports_str"] == "52000000000000130"
        assert any("nodePubkey" in note for note in ok_res["methodology_notes"])

        # Controlled ToolError on oversized integer literal (>4300 digits)
        huge_int = '{"current":[{"votePubkey":"V1","nodePubkey":"N1","activatedStake":' + ("9" * 4305) + '}],"delinquent":[]}'
        huge_err = host.call_tool("summarize_solana_stake_distribution", {"vote_accounts_json": huge_int})
        assert isinstance(huge_err, ToolError)
        assert huge_err.details["code"] == "oversize_integer_literal"

        # Controlled ToolError on conflicting duplicate votePubkey
        conflict_json = json.dumps(
            {
                "current": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 100}],
                "delinquent": [{"votePubkey": "V1", "nodePubkey": "N1", "activatedStake": 200}],
            }
        )
        conflict_err = host.call_tool("summarize_solana_stake_distribution", {"vote_accounts_json": conflict_json})
        assert isinstance(conflict_err, ToolError)
        assert conflict_err.details["code"] == "conflicting_duplicate_vote_pubkey"
        assert conflict_err.details["conflicting_vote_pubkey_count"] == 1

        # Strict schema rejects unknown keys and wrong primitive types
        with pytest.raises(TypeError):
            host.call_tool(
                "summarize_solana_stake_distribution",
                {"vote_accounts_json": sample_raw, "extra_key": True},
            )
        with pytest.raises(TypeError):
            host.call_tool(
                "summarize_solana_stake_distribution",
                {"vote_accounts_json": sample_raw, "top_n": "10"},
            )
