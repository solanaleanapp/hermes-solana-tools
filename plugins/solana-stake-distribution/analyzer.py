"""Offline analyzer for Solana getVoteAccounts results and JSON-RPC envelopes."""

from __future__ import annotations

import json
import math
from typing import Any

LAMPORTS_PER_SOL = 1_000_000_000
U64_MAX = (1 << 64) - 1

MAX_INPUT_BYTES = 2_000_000
MAX_ENTRIES = 20_000
MAX_JSON_DEPTH = 16
MAX_INT_LITERAL_DIGITS = 64
DEFAULT_TOP_N = 10
MIN_TOP_N = 1
MAX_TOP_N = 50
MAX_PUBKEY_LEN = 128
MAX_ANOMALY_SAMPLES = 20
MAX_ONE_THIRD_IDENTITIES_RETURNED = 25

ONE_THIRD_RULE = "3 * cumulative_lamports >= total_supplied_stake_lamports"
TIE_ORDER_DESCRIPTION = "active_stake_lamports DESC, node_pubkey ASC"

METHODOLOGY_NOTES: tuple[str, ...] = (
    "Offline analysis of supplied JSON only: no Solana RPC or network requests are performed.",
    "Stake is aggregated strictly by nodePubkey (on-chain validator identity key), not by real-world operator or legal entity; one operator may control multiple node identities.",
    "All lamport totals and the one-third concentration threshold use exact integer arithmetic without floating-point conversion; raw lamport totals are also exposed as exact base-10 strings (*_lamports_str) for JS-safe consumers.",
    "Identical duplicate votePubkey records are flagged and excluded from double-counting; conflicting duplicates (disagreeing on nodePubkey or activatedStake) fail closed.",
)


class StakeDistributionError(ValueError):
    """Structured error raised when supplied getVoteAccounts input is invalid."""

    def __init__(
        self,
        code: str,
        message: str,
        details: dict[str, str | int | float | bool | None] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details: dict[str, str | int | float | bool | None] = {"code": code}
        if details:
            self.details.update(details)


def format_lamports_as_sol(lamports: int) -> str:
    """Format exact integer lamports as a 9-decimal SOL string without float loss."""
    whole, frac = divmod(lamports, LAMPORTS_PER_SOL)
    return f"{whole}.{frac:09d}"


def format_share_percent(part: int, total: int, decimals: int = 4) -> str | None:
    """Format exact integer ratio (part / total) as a rounded percentage string without floats."""
    if total <= 0:
        return None
    scale = 10 ** (decimals + 2)
    scaled = (part * scale * 2 + total) // (2 * total)
    whole, frac = divmod(scaled, 10 ** decimals)
    return f"{whole}.{frac:0{decimals}d}%"


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _reject_nonfinite_constant(token: str) -> Any:
    raise StakeDistributionError(
        "non_finite_json",
        f"Non-standard JSON constant {token!r} is not allowed.",
    )


def _parse_bounded_int(raw_digits: str) -> int:
    digit_count = len(raw_digits) - (1 if raw_digits.startswith("-") else 0)
    if digit_count > MAX_INT_LITERAL_DIGITS:
        raise StakeDistributionError(
            "oversize_integer_literal",
            f"Integer literal with {digit_count} digits exceeds maximum allowed ({MAX_INT_LITERAL_DIGITS} digits).",
        )
    return int(raw_digits)


def _parse_finite_float(raw_float: str) -> float:
    try:
        value = float(raw_float)
    except ValueError as exc:
        raise StakeDistributionError("malformed_json", "Invalid floating-point literal in JSON.") from exc
    if not math.isfinite(value):
        raise StakeDistributionError(
            "non_finite_json",
            "Non-finite floating-point literal (overflow to infinity) is not allowed.",
        )
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if _has_surrogate(key):
            raise StakeDistributionError(
                "invalid_unicode_surrogate",
                "JSON object key contains unpaired Unicode surrogate code points.",
            )
        if key in obj:
            preview = key if len(key) <= 64 else key[:61] + "..."
            raise StakeDistributionError(
                "duplicate_json_key",
                f"Duplicate JSON object key {preview!r} is not allowed.",
            )
        obj[key] = value
    return obj


def _validate_json_tree(root: Any) -> None:
    """Iteratively validate nesting depth and reject unpaired Unicode surrogates."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if _has_surrogate(node):
                raise StakeDistributionError(
                    "invalid_unicode_surrogate",
                    "JSON string value contains unpaired Unicode surrogate code points.",
                )
            continue
        if isinstance(node, dict):
            if depth > MAX_JSON_DEPTH:
                raise StakeDistributionError(
                    "excessive_nesting",
                    f"JSON nesting depth exceeds maximum allowed ({MAX_JSON_DEPTH}).",
                )
            next_depth = depth + 1
            for val in node.values():
                if isinstance(val, (dict, list, str)):
                    stack.append((val, next_depth))
        elif isinstance(node, list):
            if depth > MAX_JSON_DEPTH:
                raise StakeDistributionError(
                    "excessive_nesting",
                    f"JSON nesting depth exceeds maximum allowed ({MAX_JSON_DEPTH}).",
                )
            next_depth = depth + 1
            for item in node:
                if isinstance(item, (dict, list, str)):
                    stack.append((item, next_depth))


def _is_valid_pubkey_str(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if not value or len(value) > MAX_PUBKEY_LEN:
        return False
    if value.strip() != value:
        return False
    return value.isascii() and value.isprintable() and not any(ch.isspace() for ch in value)


def _parse_json_payload(vote_accounts_json: str) -> Any:
    if not isinstance(vote_accounts_json, str):
        raise StakeDistributionError("invalid_input_type", "vote_accounts_json must be a JSON string.")
    if _has_surrogate(vote_accounts_json):
        raise StakeDistributionError(
            "invalid_unicode_surrogate",
            "Input contains invalid unpaired Unicode surrogate code points.",
        )
    try:
        encoded = vote_accounts_json.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise StakeDistributionError(
            "invalid_unicode_surrogate",
            "Input could not be encoded as valid UTF-8.",
        ) from exc
    if not encoded.strip():
        raise StakeDistributionError("empty_input", "vote_accounts_json must not be empty.")
    if len(encoded) > MAX_INPUT_BYTES:
        raise StakeDistributionError(
            "oversize_input",
            f"Input size ({len(encoded)} bytes) exceeds maximum allowed ({MAX_INPUT_BYTES} bytes).",
        )
    try:
        parsed = json.loads(
            vote_accounts_json,
            parse_int=_parse_bounded_int,
            parse_float=_parse_finite_float,
            parse_constant=_reject_nonfinite_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except StakeDistributionError:
        raise
    except RecursionError as exc:
        raise StakeDistributionError("excessive_nesting", "JSON nesting depth is too deep.") from exc
    except json.JSONDecodeError as exc:
        raise StakeDistributionError(
            "malformed_json",
            f"Invalid JSON input: {exc.msg} (line {exc.lineno}, col {exc.colno}).",
        ) from exc
    except ValueError as exc:
        raise StakeDistributionError("malformed_json", "Invalid JSON input value.") from exc

    _validate_json_tree(parsed)
    return parsed


def _unwrap_result_object(parsed: Any) -> tuple[dict[str, Any], str]:
    if not isinstance(parsed, dict):
        raise StakeDistributionError(
            "invalid_root_type",
            "Root JSON value must be a getVoteAccounts result object or a JSON-RPC response envelope object.",
        )

    if "result" in parsed:
        result_obj = parsed["result"]
        if not isinstance(result_obj, dict):
            raise StakeDistributionError(
                "invalid_rpc_result",
                "JSON-RPC envelope 'result' field must be an object containing 'current' and/or 'delinquent'.",
            )
        return result_obj, "rpc_envelope"

    if parsed.get("error") is not None and "current" not in parsed and "delinquent" not in parsed:
        raise StakeDistributionError(
            "rpc_error_envelope",
            "Supplied JSON-RPC envelope contains an 'error' field instead of a getVoteAccounts 'result'.",
        )

    return parsed, "result_object"


def summarize_vote_accounts_json(
    vote_accounts_json: str,
    *,
    top_n: int = DEFAULT_TOP_N,
) -> dict[str, Any]:
    """Parse and summarize a supplied Solana getVoteAccounts result or JSON-RPC envelope."""
    if isinstance(top_n, bool) or not isinstance(top_n, int):
        raise StakeDistributionError("invalid_parameter", "top_n must be an integer.")
    if top_n < MIN_TOP_N or top_n > MAX_TOP_N:
        raise StakeDistributionError(
            "invalid_parameter",
            f"top_n must be between {MIN_TOP_N} and {MAX_TOP_N}.",
        )

    parsed = _parse_json_payload(vote_accounts_json)
    result_obj, input_format = _unwrap_result_object(parsed)

    has_current = "current" in result_obj
    has_delinquent = "delinquent" in result_obj
    if not has_current and not has_delinquent:
        raise StakeDistributionError(
            "missing_vote_account_lists",
            "Result object must contain 'current' and/or 'delinquent' lists.",
        )

    warnings: list[str] = []
    if has_current:
        current_raw = result_obj["current"]
        if not isinstance(current_raw, list):
            raise StakeDistributionError("invalid_current_list", "'current' field must be a JSON array.")
    else:
        current_raw = []
        warnings.append("missing_current_list: 'current' array was omitted and treated as empty.")

    if has_delinquent:
        delinquent_raw = result_obj["delinquent"]
        if not isinstance(delinquent_raw, list):
            raise StakeDistributionError("invalid_delinquent_list", "'delinquent' field must be a JSON array.")
    else:
        delinquent_raw = []
        warnings.append("missing_delinquent_list: 'delinquent' array was omitted and treated as empty.")

    raw_total_entries = len(current_raw) + len(delinquent_raw)
    if raw_total_entries > MAX_ENTRIES:
        raise StakeDistributionError(
            "too_many_entries",
            f"Total vote account entries ({raw_total_entries}) exceed maximum allowed ({MAX_ENTRIES}).",
        )

    nodes: dict[str, dict[str, Any]] = {}
    seen_votes: dict[str, dict[str, Any]] = {}
    duplicate_votes: dict[str, dict[str, Any]] = {}
    conflicting_vote_pubkeys: set[str] = set()
    first_conflicting_vote_pubkey: str | None = None

    bad_entry_count = 0
    bad_entry_samples: list[dict[str, Any]] = []
    field_warning_count = 0
    field_warning_samples: list[dict[str, Any]] = []
    duplicate_entry_count = 0

    included_current_count = 0
    included_delinquent_count = 0
    current_stake_total = 0
    delinquent_stake_total = 0
    zero_stake_vote_accounts = 0

    def _record_bad(status: str, index: int, reason: str, vote_pubkey: str | None = None) -> None:
        nonlocal bad_entry_count
        bad_entry_count += 1
        if len(bad_entry_samples) < MAX_ANOMALY_SAMPLES:
            item: dict[str, Any] = {"status": status, "index": index, "reason": reason}
            if vote_pubkey is not None:
                item["vote_pubkey"] = vote_pubkey
            bad_entry_samples.append(item)

    def _record_field_warning(status: str, index: int, vote_pubkey: str, field: str, reason: str) -> None:
        nonlocal field_warning_count
        field_warning_count += 1
        if len(field_warning_samples) < MAX_ANOMALY_SAMPLES:
            field_warning_samples.append(
                {
                    "status": status,
                    "index": index,
                    "vote_pubkey": vote_pubkey,
                    "field": field,
                    "reason": reason,
                }
            )

    for status, entries in (("current", current_raw), ("delinquent", delinquent_raw)):
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                _record_bad(status, idx, "entry_not_object")
                continue

            vote_pubkey = entry.get("votePubkey")
            if not _is_valid_pubkey_str(vote_pubkey):
                _record_bad(status, idx, "invalid_vote_pubkey")
                continue

            node_pubkey = entry.get("nodePubkey")
            if not _is_valid_pubkey_str(node_pubkey):
                _record_bad(status, idx, "invalid_node_pubkey", vote_pubkey=vote_pubkey)
                continue

            if "activatedStake" not in entry or entry["activatedStake"] is None:
                _record_bad(status, idx, "missing_activated_stake", vote_pubkey=vote_pubkey)
                continue
            stake = entry["activatedStake"]
            if isinstance(stake, bool):
                _record_bad(status, idx, "boolean_activated_stake", vote_pubkey=vote_pubkey)
                continue
            if not isinstance(stake, int):
                _record_bad(status, idx, "non_integer_activated_stake", vote_pubkey=vote_pubkey)
                continue
            if stake < 0:
                _record_bad(status, idx, "negative_activated_stake", vote_pubkey=vote_pubkey)
                continue
            if stake > U64_MAX:
                _record_bad(status, idx, "activated_stake_exceeds_u64", vote_pubkey=vote_pubkey)
                continue

            if vote_pubkey in seen_votes:
                duplicate_entry_count += 1
                first = seen_votes[vote_pubkey]
                node_conflict = node_pubkey != first["node_pubkey"]
                stake_conflict = stake != first["stake"]
                if node_conflict or stake_conflict:
                    conflicting_vote_pubkeys.add(vote_pubkey)
                    if first_conflicting_vote_pubkey is None:
                        first_conflicting_vote_pubkey = vote_pubkey
                dup = duplicate_votes.get(vote_pubkey)
                if dup is None:
                    dup = {
                        "vote_pubkey": vote_pubkey,
                        "occurrences": 1,
                        "statuses": [first["status"]],
                        "conflicting_node_pubkey": False,
                        "conflicting_stake": False,
                        "cross_status": False,
                    }
                    duplicate_votes[vote_pubkey] = dup
                dup["occurrences"] += 1
                if status not in dup["statuses"]:
                    dup["statuses"].append(status)
                    dup["cross_status"] = True
                if node_conflict:
                    dup["conflicting_node_pubkey"] = True
                if stake_conflict:
                    dup["conflicting_stake"] = True
                continue

            # Optional field warnings are checked only on included (non-duplicate) entries.
            if "commission" in entry and entry["commission"] is not None:
                comm = entry["commission"]
                if isinstance(comm, bool) or not isinstance(comm, int) or comm < 0 or comm > 100:
                    _record_field_warning(status, idx, vote_pubkey, "commission", "invalid_commission_range")

            seen_votes[vote_pubkey] = {
                "status": status,
                "node_pubkey": node_pubkey,
                "stake": stake,
            }

            if status == "current":
                included_current_count += 1
                current_stake_total += stake
            else:
                included_delinquent_count += 1
                delinquent_stake_total += stake

            if stake == 0:
                zero_stake_vote_accounts += 1

            node_rec = nodes.get(node_pubkey)
            if node_rec is None:
                node_rec = {
                    "node_pubkey": node_pubkey,
                    "active_stake_lamports": 0,
                    "current_stake_lamports": 0,
                    "delinquent_stake_lamports": 0,
                    "vote_account_count": 0,
                    "current_vote_account_count": 0,
                    "delinquent_vote_account_count": 0,
                    "zero_stake_vote_account_count": 0,
                }
                nodes[node_pubkey] = node_rec

            node_rec["active_stake_lamports"] += stake
            if status == "current":
                node_rec["current_stake_lamports"] += stake
                node_rec["current_vote_account_count"] += 1
            else:
                node_rec["delinquent_stake_lamports"] += stake
                node_rec["delinquent_vote_account_count"] += 1
            node_rec["vote_account_count"] += 1
            if stake == 0:
                node_rec["zero_stake_vote_account_count"] += 1

    # Fail closed when duplicate votePubkey records disagree on nodePubkey or activatedStake,
    # preventing order-dependent stake totals or misleading one-third thresholds.
    if conflicting_vote_pubkeys:
        raise StakeDistributionError(
            "conflicting_duplicate_vote_pubkey",
            f"Conflicting duplicate votePubkey records detected ({len(conflicting_vote_pubkeys)} votePubkey(s) disagree on nodePubkey or activatedStake); refusing to compute order-dependent totals or one-third threshold.",
            details={
                "conflicting_vote_pubkey_count": len(conflicting_vote_pubkeys),
                "sample_vote_pubkey": first_conflicting_vote_pubkey,
            },
        )

    total_stake = current_stake_total + delinquent_stake_total
    sorted_nodes = sorted(
        nodes.values(),
        key=lambda rec: (-rec["active_stake_lamports"], rec["node_pubkey"]),
    )

    zero_stake_nodes = sum(1 for rec in sorted_nodes if rec["active_stake_lamports"] == 0)
    multi_vote_account_nodes = sum(1 for rec in sorted_nodes if rec["vote_account_count"] > 1)

    top_nodes: list[dict[str, Any]] = []
    for rank, rec in enumerate(sorted_nodes[:top_n], start=1):
        top_nodes.append(
            {
                "rank": rank,
                "node_pubkey": rec["node_pubkey"],
                "active_stake_lamports": rec["active_stake_lamports"],
                "active_stake_lamports_str": str(rec["active_stake_lamports"]),
                "active_stake_sol": format_lamports_as_sol(rec["active_stake_lamports"]),
                "share_percent": format_share_percent(rec["active_stake_lamports"], total_stake),
                "current_stake_lamports": rec["current_stake_lamports"],
                "current_stake_lamports_str": str(rec["current_stake_lamports"]),
                "delinquent_stake_lamports": rec["delinquent_stake_lamports"],
                "delinquent_stake_lamports_str": str(rec["delinquent_stake_lamports"]),
                "vote_account_count": rec["vote_account_count"],
                "current_vote_account_count": rec["current_vote_account_count"],
                "delinquent_vote_account_count": rec["delinquent_vote_account_count"],
                "zero_stake_vote_account_count": rec["zero_stake_vote_account_count"],
            }
        )

    if total_stake == 0:
        one_third_summary: dict[str, Any] = {
            "defined": False,
            "reason": "total_supplied_stake_is_zero",
            "rule": ONE_THIRD_RULE,
            "tie_order": TIE_ORDER_DESCRIPTION,
            "threshold_lamports": 0,
            "threshold_lamports_str": "0",
            "threshold_sol": format_lamports_as_sol(0),
            "min_distinct_node_identities": None,
            "cumulative_stake_lamports": 0,
            "cumulative_stake_lamports_str": "0",
            "cumulative_stake_sol": format_lamports_as_sol(0),
            "cumulative_share_percent": None,
            "identities_truncated": False,
            "node_identities": [],
        }
    else:
        threshold_lamports = (total_stake + 2) // 3
        cumulative = 0
        picked_identities: list[str] = []
        for rec in sorted_nodes:
            cumulative += rec["active_stake_lamports"]
            picked_identities.append(rec["node_pubkey"])
            if 3 * cumulative >= total_stake:
                break
        one_third_summary = {
            "defined": True,
            "rule": ONE_THIRD_RULE,
            "tie_order": TIE_ORDER_DESCRIPTION,
            "threshold_lamports": threshold_lamports,
            "threshold_lamports_str": str(threshold_lamports),
            "threshold_sol": format_lamports_as_sol(threshold_lamports),
            "min_distinct_node_identities": len(picked_identities),
            "cumulative_stake_lamports": cumulative,
            "cumulative_stake_lamports_str": str(cumulative),
            "cumulative_stake_sol": format_lamports_as_sol(cumulative),
            "cumulative_share_percent": format_share_percent(cumulative, total_stake),
            "identities_truncated": len(picked_identities) > MAX_ONE_THIRD_IDENTITIES_RETURNED,
            "node_identities": picked_identities[:MAX_ONE_THIRD_IDENTITIES_RETURNED],
        }

    if duplicate_entry_count > 0:
        warnings.append(
            f"duplicate_vote_pubkeys: {duplicate_entry_count} non-conflicting duplicate vote account entry(ies) across {len(duplicate_votes)} votePubkey(s) were skipped from double-counting."
        )
    if bad_entry_count > 0:
        warnings.append(
            f"bad_entries_skipped: {bad_entry_count} malformed vote account entry(ies) were excluded from totals."
        )
    if field_warning_count > 0:
        warnings.append(
            f"field_anomalies: {field_warning_count} non-fatal field anomaly(ies) detected on included entries."
        )

    duplicate_samples = sorted(duplicate_votes.values(), key=lambda d: d["vote_pubkey"])[:MAX_ANOMALY_SAMPLES]

    return {
        "input_format": input_format,
        "counts": {
            "raw_total_entries": raw_total_entries,
            "raw_current_entries": len(current_raw),
            "raw_delinquent_entries": len(delinquent_raw),
            "included_vote_accounts": included_current_count + included_delinquent_count,
            "included_current_vote_accounts": included_current_count,
            "included_delinquent_vote_accounts": included_delinquent_count,
            "zero_stake_vote_accounts": zero_stake_vote_accounts,
            "distinct_node_identities": len(sorted_nodes),
            "zero_stake_node_identities": zero_stake_nodes,
            "multi_vote_account_node_identities": multi_vote_account_nodes,
            "duplicate_vote_entries_skipped": duplicate_entry_count,
            "bad_entries_skipped": bad_entry_count,
        },
        "stake_totals": {
            "total_active_stake_lamports": total_stake,
            "total_active_stake_lamports_str": str(total_stake),
            "total_active_stake_sol": format_lamports_as_sol(total_stake),
            "current_active_stake_lamports": current_stake_total,
            "current_active_stake_lamports_str": str(current_stake_total),
            "current_active_stake_sol": format_lamports_as_sol(current_stake_total),
            "current_share_percent": format_share_percent(current_stake_total, total_stake),
            "delinquent_active_stake_lamports": delinquent_stake_total,
            "delinquent_active_stake_lamports_str": str(delinquent_stake_total),
            "delinquent_active_stake_sol": format_lamports_as_sol(delinquent_stake_total),
            "delinquent_share_percent": format_share_percent(delinquent_stake_total, total_stake),
        },
        "one_third_threshold": one_third_summary,
        "top_nodes": {
            "requested": top_n,
            "returned": len(top_nodes),
            "truncated": len(sorted_nodes) > top_n,
            "tie_order": TIE_ORDER_DESCRIPTION,
            "nodes": top_nodes,
        },
        "anomalies": {
            "duplicate_vote_pubkey_count": len(duplicate_votes),
            "duplicate_vote_entries_skipped": duplicate_entry_count,
            "duplicate_samples_truncated": len(duplicate_votes) > MAX_ANOMALY_SAMPLES,
            "duplicate_vote_pubkeys": duplicate_samples,
            "bad_entry_count": bad_entry_count,
            "bad_entry_samples_truncated": bad_entry_count > MAX_ANOMALY_SAMPLES,
            "bad_entries": bad_entry_samples,
            "field_warning_count": field_warning_count,
            "field_warning_samples_truncated": field_warning_count > MAX_ANOMALY_SAMPLES,
            "field_warnings": field_warning_samples,
        },
        "warnings": warnings,
        "methodology_notes": list(METHODOLOGY_NOTES),
    }
