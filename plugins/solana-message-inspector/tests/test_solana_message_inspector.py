"""Offline unit and Hermes SDK tests for solana-message-inspector."""

from __future__ import annotations

import base64
import importlib.util
import json
import struct
import sys
from pathlib import Path

import pytest
from hermes_sdk import ToolError
from hermes_sdk.testing import TestHost

PLUGIN_DIR = Path(__file__).resolve().parents[1]
FIXTURES_PATH = PLUGIN_DIR / "examples" / "fixtures.json"


def _load_plugin_module():
    pkg_name = "solana_message_inspector_testpkg"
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
INSPECTOR_MOD = sys.modules["solana_message_inspector_testpkg.inspector"]

inspect_solana_message_bytes = INSPECTOR_MOD.inspect_solana_message_bytes
MessageInspectionError = INSPECTOR_MOD.MessageInspectionError
encode_base58 = INSPECTOR_MOD.encode_base58
format_lamports_as_sol = INSPECTOR_MOD.format_lamports_as_sol
_read_shortvec = INSPECTOR_MOD._read_shortvec


def _shortvec(n: int) -> bytes:
    out = bytearray()
    rem = n
    while True:
        elem = rem & 0x7F
        rem >>= 7
        if rem == 0:
            out.append(elem)
            return bytes(out)
        out.append(elem | 0x80)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _build_legacy_message(
    *,
    header: tuple[int, int, int],
    keys: list[bytes],
    blockhash: bytes = b"\x11" * 32,
    instructions: list[tuple[int, list[int], bytes]] | None = None,
) -> bytes:
    ixs = instructions or []
    parts = [bytes(header), _shortvec(len(keys)), *keys, blockhash, _shortvec(len(ixs))]
    for prog_idx, accts, data in ixs:
        parts.extend([bytes([prog_idx]), _shortvec(len(accts)), bytes(accts), _shortvec(len(data)), data])
    return b"".join(parts)


def _build_v0_message(
    *,
    header: tuple[int, int, int],
    keys: list[bytes],
    blockhash: bytes = b"\x11" * 32,
    instructions: list[tuple[int, list[int], bytes]] | None = None,
    lookups: list[tuple[bytes, list[int], list[int]]] | None = None,
) -> bytes:
    ixs = instructions or []
    lks = lookups or []
    parts = [b"\x80", bytes(header), _shortvec(len(keys)), *keys, blockhash, _shortvec(len(ixs))]
    for prog_idx, accts, data in ixs:
        parts.extend([bytes([prog_idx]), _shortvec(len(accts)), bytes(accts), _shortvec(len(data)), data])
    parts.append(_shortvec(len(lks)))
    for table_key, w_idxs, r_idxs in lks:
        parts.extend([table_key, _shortvec(len(w_idxs)), bytes(w_idxs), _shortvec(len(r_idxs)), bytes(r_idxs)])
    return b"".join(parts)


def test_base58_and_sol_formatting():
    assert encode_base58(bytes(32)) == "11111111111111111111111111111111"
    assert encode_base58(b"\x00\x01") == "12"
    assert format_lamports_as_sol(0) == "0.000000000"
    assert format_lamports_as_sol(1_500_000_000) == "1.500000000"
    assert format_lamports_as_sol(18_446_744_073_709_551_615) == "18446744073.709551615"


@pytest.mark.parametrize("value", [0, 1, 127, 128, 255, 16383, 16384, 65535])
def test_shortvec_canonical_roundtrip(value: int):
    encoded = _shortvec(value)
    decoded, next_offset = _read_shortvec(encoded, 0, 65535, "test")
    assert decoded == value
    assert next_offset == len(encoded)


@pytest.mark.parametrize(
    ("raw", "expected_code"),
    [
        (b"", "truncated_shortvec"),
        (b"\x80", "truncated_shortvec"),
        (b"\x80\x80", "truncated_shortvec"),
        (b"\x80\x00", "non_canonical_shortvec"),
        (b"\x81\x00", "non_canonical_shortvec"),
        (b"\x80\x80\x00", "non_canonical_shortvec"),
        (b"\x80\x80\x04", "shortvec_overflow"),
        (b"\x80\x80\x80", "shortvec_overflow"),
    ],
)
def test_shortvec_rejects_malformed(raw: bytes, expected_code: str):
    with pytest.raises(MessageInspectionError) as exc_info:
        _read_shortvec(raw, 0, 65535, "test")
    assert exc_info.value.code == expected_code


def test_shortvec_enforces_bound():
    with pytest.raises(MessageInspectionError) as exc_info:
        _read_shortvec(_shortvec(300), 0, 256, "accounts")
    assert exc_info.value.code == "shortvec_bound_exceeded"


def test_deterministic_fixtures_file():
    fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    assert len(fixtures["valid"]) >= 4
    assert len(fixtures["invalid"]) >= 10

    for item in fixtures["valid"]:
        result = inspect_solana_message_bytes(item["message_base64"])
        assert result["message_version"] in {"legacy", "v0"}
        assert result["validation_scope"] == {
            "serialized_structure_valid": True,
            "agave_message_sanitized": True,
            "runtime_validity_checked": False,
            "signatures_verified": False,
            "lookup_tables_resolved": False,
        }
        assert result["audit_limitations"]

    for item in fixtures["invalid"]:
        with pytest.raises(MessageInspectionError) as exc_info:
            inspect_solana_message_bytes(item["message_base64"])
        assert exc_info.value.code == item["expected_code"]


def test_agave_sanitization_rejects_fee_payer_and_program_zero_in_both_versions():
    k1 = b"\x01" * 32
    k2 = b"\x02" * 32

    for builder in (_build_legacy_message, _build_v0_message):
        # 0 required signatures -> invalid_header
        with pytest.raises(MessageInspectionError) as exc0:
            inspect_solana_message_bytes(_b64(builder(header=(0, 0, 1), keys=[k1])))
        assert exc0.value.code == "invalid_header"

        # num_readonly_signed == num_required_signatures -> invalid_header
        with pytest.raises(MessageInspectionError) as exc1:
            inspect_solana_message_bytes(_b64(builder(header=(1, 1, 0), keys=[k1, k2])))
        assert exc1.value.code == "invalid_header"

        # program_id_index == 0 -> program_id_cannot_be_fee_payer
        with pytest.raises(MessageInspectionError) as exc2:
            inspect_solana_message_bytes(
                _b64(builder(header=(1, 0, 0), keys=[k1, k2], instructions=[(0, [1], b"")]))
            )
        assert exc2.value.code == "program_id_cannot_be_fee_payer"


def test_legacy_transfer_roles_qualifications_and_exact_lamports():
    k_from = b"\x01" * 32
    k_to = b"\x02" * 32
    sys_prog = bytes(32)
    raw = _build_legacy_message(
        header=(1, 0, 1),
        keys=[k_from, k_to, sys_prog],
        instructions=[(2, [0, 1], struct.pack("<IQ", 2, 1_500_000_000))],
    )
    res = inspect_solana_message_bytes(_b64(raw))
    assert res["message_version"] == "legacy"
    assert res["fee_payer"] == encode_base58(k_from)
    assert res["recent_blockhash"] == encode_base58(b"\x11" * 32)
    assert len(res["static_signers"]) == 1
    assert res["static_accounts"][0]["role"] == "writable_signer"
    assert res["static_accounts"][1]["role"] == "writable_unsigned"
    assert res["static_accounts"][2]["role"] == "readonly_unsigned"
    assert res["recognized_system_transfer_count"] == 1

    transfer = res["recognized_system_transfers"][0]
    assert transfer["lamports"] == 1_500_000_000
    assert transfer["lamports_str"] == "1500000000"
    assert transfer["sol_decimal"] == "1.500000000"
    assert transfer["trailing_data_bytes"] == 0
    assert transfer["qualifications"] == {
        "from_is_signer": True,
        "from_is_writable": True,
        "from_is_writable_signer": True,
        "from_is_resolved": True,
        "to_is_writable": True,
        "to_is_resolved": True,
        "has_exact_two_accounts": True,
        "has_no_trailing_data": True,
        "meets_runtime_account_requirements": True,
    }
    assert "warnings" not in transfer


def test_system_transfer_with_trailing_bytes_decoded_and_not_echoed():
    k_from = b"\x01" * 32
    k_to = b"\x02" * 32
    sys_prog = bytes(32)
    trailing_marker = b"TRAILING_SECRET_BYTES"
    payload = struct.pack("<IQ", 2, 750_000_000) + trailing_marker
    raw = _build_legacy_message(
        header=(1, 0, 1),
        keys=[k_from, k_to, sys_prog],
        instructions=[(2, [0, 1], payload)],
    )
    res = inspect_solana_message_bytes(_b64(raw))
    assert res["recognized_system_transfer_count"] == 1
    transfer = res["recognized_system_transfers"][0]
    assert transfer["lamports"] == 750_000_000
    assert transfer["lamports_str"] == "750000000"
    assert transfer["trailing_data_bytes"] == len(trailing_marker)
    assert transfer["qualifications"]["has_no_trailing_data"] is False
    assert f"trailing_instruction_data_bytes:{len(trailing_marker)}" in transfer["warnings"]
    assert any("trailing_instruction_data_bytes:21" in w for w in res["warnings"])

    serialized = json.dumps(res)
    assert "TRAILING_SECRET_BYTES" not in serialized
    assert trailing_marker.hex() not in serialized


def test_v0_both_unresolved_lookup_sides_repeated_pairs_and_opaque_payload():
    k_payer = b"\x01" * 32
    sys_prog = bytes(32)
    custom_prog = b"\x09" * 32
    alt_a = b"\xaa" * 32
    alt_b = b"\xbb" * 32
    opaque_marker = b"OPAQUE_PAYLOAD_MARKER_9999"
    huge_lamports = (1 << 64) - 1

    # Slots:
    # 0..2 static;
    # writable lookups: 3=(alt_a, 12), 4=(alt_b, 2);
    # readonly lookups: 5=(alt_a, 12) [REPEATED (alt_a, 12)!], 6=(alt_b, 8)
    raw = _build_v0_message(
        header=(1, 0, 2),
        keys=[k_payer, sys_prog, custom_prog],
        instructions=[
            # Transfer from static writable signer (0) -> unresolved writable lookup (3)
            (1, [0, 3], struct.pack("<IQ", 2, huge_lamports)),
            # Transfer from unresolved writable lookup (4) -> unresolved readonly lookup (5)
            (1, [4, 5], struct.pack("<IQ", 2, 100)),
            # Unknown custom instruction with opaque payload
            (2, [0, 4, 6], opaque_marker),
        ],
        lookups=[
            (alt_a, [12], [12]),
            (alt_b, [2], [8]),
        ],
    )
    res = inspect_solana_message_bytes(_b64(raw))
    assert res["message_version"] == "v0"
    assert res["account_summary"]["total_account_slots"] == 7
    assert res["account_summary"]["repeated_lookup_pair_count"] == 1
    assert res["repeated_lookup_pairs"] == [
        {
            "table_address": encode_base58(alt_a),
            "lookup_index": 12,
            "occurrences": 2,
            "access_modes": ["writable", "readonly"],
        }
    ]
    assert any("repeated_lookup_table_pairs" in w for w in res["warnings"])

    t0 = res["recognized_system_transfers"][0]
    assert t0["lamports"] == huge_lamports
    assert t0["lamports_str"] == str(huge_lamports)
    assert t0["sol_decimal"] == "18446744073.709551615"
    assert t0["qualifications"]["from_is_resolved"] is True
    assert t0["qualifications"]["to_is_resolved"] is False
    assert t0["qualifications"]["meets_runtime_account_requirements"] is True
    assert "to_account_unresolved_lookup" in t0["warnings"]

    t1 = res["recognized_system_transfers"][1]
    assert t1["qualifications"]["from_is_resolved"] is False
    assert t1["qualifications"]["from_is_writable_signer"] is False
    assert t1["qualifications"]["to_is_resolved"] is False
    assert t1["qualifications"]["to_is_writable"] is False
    assert t1["qualifications"]["meets_runtime_account_requirements"] is False
    assert "from_account_unresolved_lookup" in t1["warnings"]
    assert "from_account_not_writable_signer" in t1["warnings"]
    assert "to_account_unresolved_lookup" in t1["warnings"]
    assert "to_account_not_writable" in t1["warnings"]
    assert any("instruction[1].system_transfer" in w for w in res["warnings"])

    ix2 = res["instructions"][2]
    assert ix2["recognized"] is False
    assert ix2["kind"] == "unknown"
    assert ix2["data_length"] == len(opaque_marker)
    assert len(ix2["data_sha256_prefix"]) == 16

    serialized = json.dumps(res)
    assert "OPAQUE_PAYLOAD_MARKER_9999" not in serialized
    assert opaque_marker.hex() not in serialized
    assert base64.b64encode(opaque_marker).decode("ascii") not in serialized


def test_rejects_oversize_noncanonical_empty_lookup_and_too_many_accounts():
    with pytest.raises(MessageInspectionError) as exc_info:
        inspect_solana_message_bytes("A" * 6000)
    assert exc_info.value.code == "oversize_input"

    with pytest.raises(MessageInspectionError) as exc_info:
        inspect_solana_message_bytes("AB==")
    assert exc_info.value.code == "non_canonical_base64"

    raw_empty_lookup = _build_v0_message(
        header=(1, 0, 0),
        keys=[b"\x01" * 32],
        lookups=[(b"\xaa" * 32, [], [])],
    )
    with pytest.raises(MessageInspectionError) as exc_info:
        inspect_solana_message_bytes(_b64(raw_empty_lookup))
    assert exc_info.value.code == "empty_address_table_lookup"

    raw_too_many = _build_v0_message(
        header=(1, 0, 1),
        keys=[b"\x01" * 32, bytes(32)],
        lookups=[(b"\xaa" * 32, list(range(255)), [])],
    )
    with pytest.raises(MessageInspectionError) as exc_info:
        inspect_solana_message_bytes(_b64(raw_too_many))
    assert exc_info.value.code == "too_many_accounts"


def test_max_instructions_and_include_accounts_controls():
    k_payer = b"\x01" * 32
    sys_prog = bytes(32)
    ixs = [(1, [0, 0], struct.pack("<IQ", 2, i)) for i in range(5)]
    raw = _build_legacy_message(header=(1, 0, 1), keys=[k_payer, sys_prog], instructions=ixs)
    res = inspect_solana_message_bytes(_b64(raw), max_instructions=2, include_accounts=False)
    assert res["instruction_count"] == 5
    assert res["instructions_truncated"] is True
    assert len(res["instructions"]) == 2
    assert res["recognized_system_transfer_count"] == 5
    assert res["recognized_system_transfers_truncated"] is True
    assert len(res["recognized_system_transfers"]) == 2
    assert "static_accounts" not in res
    assert len(res["static_signers"]) == 1


def test_duplicate_static_keys_and_mtu_warnings():
    k1 = b"\x01" * 32
    k_prog = b"\x09" * 32
    raw_dup = _build_legacy_message(header=(1, 0, 0), keys=[k1, k1])
    res_dup = inspect_solana_message_bytes(_b64(raw_dup))
    assert res_dup["fee_payer"] == encode_base58(k1)
    assert any("duplicate_static_account_keys" in w for w in res_dup["warnings"])

    raw_large = _build_legacy_message(
        header=(1, 0, 1),
        keys=[k1, k_prog],
        instructions=[(1, [0], b"\x00" * 1300)],
    )
    res_large = inspect_solana_message_bytes(_b64(raw_large))
    assert res_large["byte_length"] > 1232
    assert any("message_exceeds_solana_packet_mtu" in w for w in res_large["warnings"])


def test_hermes_sdk_registration_and_tool_calls():
    plugin = PLUGIN_MOD.plugin
    assert [tool.name for tool in plugin.tools] == ["inspect_solana_message"]
    schema = plugin.tools[0].schema
    assert schema["parameters"]["required"] == ["message_base64"]
    assert set(schema["parameters"]["properties"].keys()) == {
        "message_base64",
        "max_instructions",
        "include_accounts",
    }
    assert len(json.dumps(schema)) < 1500

    fixtures = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    valid_b64 = fixtures["valid"][0]["message_base64"]
    invalid_b64 = fixtures["invalid"][0]["message_base64"]

    with TestHost(plugin) as host:
        ok_res = host.call_tool("inspect_solana_message", {"message_base64": valid_b64})
        assert isinstance(ok_res, dict)
        assert ok_res["message_version"] == "legacy"
        assert ok_res["recognized_system_transfer_count"] == 1
        assert ok_res["validation_scope"]["agave_message_sanitized"] is True

        err_res = host.call_tool("inspect_solana_message", {"message_base64": invalid_b64})
        assert isinstance(err_res, ToolError)
        assert err_res.details["code"] == "malformed_base64"

        param_err = host.call_tool(
            "inspect_solana_message",
            {"message_base64": valid_b64, "max_instructions": 0},
        )
        assert isinstance(param_err, ToolError)
        assert param_err.details["code"] == "invalid_parameter"

        with pytest.raises(TypeError):
            host.call_tool("inspect_solana_message", {"message_base64": valid_b64, "unexpected": 1})
        with pytest.raises(TypeError):
            host.call_tool("inspect_solana_message", {"message_base64": 12345})
