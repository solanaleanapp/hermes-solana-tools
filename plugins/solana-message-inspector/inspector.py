"""Offline parser for serialized Solana legacy and v0 wire messages."""

from __future__ import annotations

import base64
import hashlib
import struct
from typing import Any

SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"
LAMPORTS_PER_SOL = 1_000_000_000

# Solana protocol packet MTU is 1232 bytes for a full transaction.
# Inputs above MAX_MESSAGE_BYTES are rejected; inputs above 1232 bytes emit a warning.
SOLANA_PACKET_MTU_BYTES = 1232
MAX_MESSAGE_BYTES = 4096
MAX_BASE64_CHARS = ((MAX_MESSAGE_BYTES + 2) // 3) * 4
MAX_TOTAL_ACCOUNTS = 256
MAX_WIRE_INSTRUCTIONS = 256
MAX_LOOKUPS = 256
DEFAULT_MAX_INSTRUCTIONS = 32
MAX_RETURNED_INSTRUCTIONS = 64
MAX_RETURNED_ACCOUNTS = 256
MAX_REPEATED_LOOKUP_SAMPLES = 32

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

KNOWN_PROGRAMS: dict[str, str] = {
    SYSTEM_PROGRAM_ID: "System Program",
    "ComputeBudget111111111111111111111111111111": "Compute Budget Program",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "SPL Token Program",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "SPL Token-2022 Program",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": "Associated Token Account Program",
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr": "SPL Memo Program",
    "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo": "SPL Memo Program v1",
    "Vote111111111111111111111111111111111111111": "Vote Program",
    "Stake11111111111111111111111111111111111111": "Stake Program",
    "AddressLookupTab1e1111111111111111111111111": "Address Lookup Table Program",
}

AUDIT_LIMITATIONS: tuple[str, ...] = (
    "Offline serialized-message inspection only: checks wire framing and Agave message sanitization bounds, not runtime validity.",
    "No signatures are verified, no RPC or chain state is read, no v0 lookup tables are resolved, and no simulation is executed.",
    "This summary does not certify transaction safety, program behavior, or execution outcome.",
    "Unrecognized instructions and unresolved v0 address lookup table accounts require separate manual verification.",
)


class MessageInspectionError(ValueError):
    """Structured error raised when serialized Solana message input is invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def encode_base58(data: bytes) -> str:
    """Encode raw bytes to canonical Bitcoin/Solana Base58."""
    if not data:
        return ""
    leading_zeros = 0
    for byte in data:
        if byte == 0:
            leading_zeros += 1
        else:
            break
    number = int.from_bytes(data, "big")
    chars: list[str] = []
    while number > 0:
        number, remainder = divmod(number, 58)
        chars.append(_BASE58_ALPHABET[remainder])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def format_lamports_as_sol(lamports: int) -> str:
    """Format exact integer lamports as a 9-decimal SOL string without float loss."""
    whole, frac = divmod(lamports, LAMPORTS_PER_SOL)
    return f"{whole}.{frac:09d}"


def _decode_strict_base64(message_base64: str) -> bytes:
    if not isinstance(message_base64, str):
        raise MessageInspectionError("invalid_input_type", "message_base64 must be a string.")
    cleaned = message_base64.strip()
    if not cleaned:
        raise MessageInspectionError("empty_input", "message_base64 must not be empty.")
    if len(cleaned) > MAX_BASE64_CHARS:
        raise MessageInspectionError(
            "oversize_input",
            f"message_base64 length ({len(cleaned)} chars) exceeds maximum allowed ({MAX_BASE64_CHARS} chars).",
        )
    if any(ch.isspace() for ch in cleaned):
        raise MessageInspectionError(
            "malformed_base64",
            "message_base64 must be a single contiguous base64 string without internal whitespace.",
        )
    try:
        ascii_bytes = cleaned.encode("ascii")
    except UnicodeEncodeError as exc:
        raise MessageInspectionError("malformed_base64", "message_base64 must contain ASCII characters only.") from exc

    try:
        raw = base64.b64decode(ascii_bytes, validate=True)
    except Exception as exc:
        raise MessageInspectionError("malformed_base64", "Invalid base64 encoding.") from exc

    if base64.b64encode(raw).decode("ascii") != cleaned:
        raise MessageInspectionError(
            "non_canonical_base64",
            "message_base64 is not canonical standard base64 (check padding or trailing unused bits).",
        )
    if not raw:
        raise MessageInspectionError("empty_message", "Decoded message bytes are empty.")
    if len(raw) > MAX_MESSAGE_BYTES:
        raise MessageInspectionError(
            "oversize_message",
            f"Decoded message size ({len(raw)} bytes) exceeds maximum allowed ({MAX_MESSAGE_BYTES} bytes).",
        )
    return raw


def _read_shortvec(buf: bytes, offset: int, max_value: int, field: str) -> tuple[int, int]:
    """Read a canonical Solana compact-u16 (shortvec) length with strict bounds."""
    length = len(buf)
    if offset >= length:
        raise MessageInspectionError("truncated_shortvec", f"Unexpected end of message while reading {field} length.")
    b0 = buf[offset]
    offset += 1
    if (b0 & 0x80) == 0:
        val = b0
    else:
        if offset >= length:
            raise MessageInspectionError("truncated_shortvec", f"Truncated 2-byte shortvec for {field}.")
        b1 = buf[offset]
        offset += 1
        if (b1 & 0x80) == 0:
            if b1 == 0:
                raise MessageInspectionError(
                    "non_canonical_shortvec",
                    f"Non-canonical 2-byte shortvec (zero high byte) for {field}.",
                )
            val = (b0 & 0x7F) | (b1 << 7)
        else:
            if offset >= length:
                raise MessageInspectionError("truncated_shortvec", f"Truncated 3-byte shortvec for {field}.")
            b2 = buf[offset]
            offset += 1
            if b2 == 0:
                raise MessageInspectionError(
                    "non_canonical_shortvec",
                    f"Non-canonical 3-byte shortvec (zero high byte) for {field}.",
                )
            if b2 > 3:
                raise MessageInspectionError(
                    "shortvec_overflow",
                    f"Invalid 3-byte shortvec high byte 0x{b2:02x} for {field} (exceeds u16 range).",
                )
            val = (b0 & 0x7F) | ((b1 & 0x7F) << 7) | (b2 << 14)

    if val > max_value:
        raise MessageInspectionError(
            "shortvec_bound_exceeded",
            f"Decoded {field} count ({val}) exceeds allowed bound ({max_value}).",
        )
    return val, offset


def _read_bytes(buf: bytes, offset: int, count: int, field: str) -> tuple[bytes, int]:
    end = offset + count
    if end > len(buf):
        raise MessageInspectionError(
            "truncated_message",
            f"Unexpected end of message while reading {field} (needed {count} bytes, {len(buf) - offset} remaining).",
        )
    return buf[offset:end], end


def _account_ref_summary(slot: dict[str, Any]) -> dict[str, Any]:
    ref: dict[str, Any] = {
        "index": slot["index"],
        "address": slot["address"],
        "resolved": slot["resolved"],
        "role": slot["role"],
        "signer": slot["signer"],
        "writable": slot["writable"],
        "source": slot["source"],
    }
    if not slot["resolved"]:
        ref["lookup_table"] = slot["lookup_table"]
        ref["lookup_index"] = slot["lookup_index"]
    return ref


def inspect_solana_message_bytes(
    message_base64: str,
    *,
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS,
    include_accounts: bool = True,
) -> dict[str, Any]:
    """Parse and summarize a base64-encoded Solana legacy or v0 wire message offline."""
    if isinstance(max_instructions, bool) or not isinstance(max_instructions, int):
        raise MessageInspectionError("invalid_parameter", "max_instructions must be an integer.")
    if max_instructions < 1 or max_instructions > MAX_RETURNED_INSTRUCTIONS:
        raise MessageInspectionError(
            "invalid_parameter",
            f"max_instructions must be between 1 and {MAX_RETURNED_INSTRUCTIONS}.",
        )
    if not isinstance(include_accounts, bool):
        raise MessageInspectionError("invalid_parameter", "include_accounts must be a boolean.")

    raw = _decode_strict_base64(message_base64)
    warnings: list[str] = []
    if len(raw) > SOLANA_PACKET_MTU_BYTES:
        warnings.append(
            f"message_exceeds_solana_packet_mtu: {len(raw)} bytes exceeds Solana's {SOLANA_PACKET_MTU_BYTES}-byte packet limit."
        )

    first = raw[0]
    if first & 0x80:
        version_num = first & 0x7F
        if version_num != 0:
            raise MessageInspectionError(
                "unsupported_message_version",
                f"Unsupported Solana message version v{version_num}; only legacy and v0 messages are supported.",
            )
        version = "v0"
        offset = 1
    else:
        version = "legacy"
        offset = 0

    header_bytes, offset = _read_bytes(raw, offset, 3, "message_header")
    num_required_signatures = header_bytes[0]
    num_readonly_signed = header_bytes[1]
    num_readonly_unsigned = header_bytes[2]

    # Agave legacy::Message::sanitize() & v0::Message::sanitize() require at least one
    # writable signer (index 0 is the fee payer): num_required_signatures >= 1 and
    # num_readonly_signed_accounts < num_required_signatures.
    if num_required_signatures == 0:
        raise MessageInspectionError(
            "invalid_header",
            "Header num_required_signatures must be at least 1 (account 0 must be a writable fee-payer signer).",
        )
    if num_readonly_signed >= num_required_signatures:
        raise MessageInspectionError(
            "invalid_header",
            "Header num_readonly_signed_accounts must be less than num_required_signatures (account 0 must be a writable fee-payer signer).",
        )

    num_static_accounts, offset = _read_shortvec(raw, offset, MAX_TOTAL_ACCOUNTS, "static_account_keys")
    if num_static_accounts == 0:
        raise MessageInspectionError("empty_account_keys", "Message must declare at least one static account key.")
    if num_required_signatures + num_readonly_unsigned > num_static_accounts:
        raise MessageInspectionError(
            "invalid_header",
            f"Header signing/readonly counts ({num_required_signatures} signed + {num_readonly_unsigned} readonly unsigned) exceed static account count ({num_static_accounts}).",
        )

    static_key_bytes, offset = _read_bytes(raw, offset, num_static_accounts * 32, "static_account_keys")
    static_addresses = [
        encode_base58(static_key_bytes[i * 32 : (i + 1) * 32])
        for i in range(num_static_accounts)
    ]

    writable_signer_end = num_required_signatures - num_readonly_signed
    writable_unsigned_end = num_static_accounts - num_readonly_unsigned

    seen_static: set[str] = set()
    duplicate_static: list[str] = []
    for addr in static_addresses:
        if addr in seen_static and addr not in duplicate_static:
            duplicate_static.append(addr)
        seen_static.add(addr)
    if duplicate_static:
        warnings.append(
            f"duplicate_static_account_keys: {len(duplicate_static)} duplicate static address(es) detected (rejected by Solana runtime account lock checks)."
        )

    account_slots: list[dict[str, Any]] = []
    for idx, addr in enumerate(static_addresses):
        if idx < writable_signer_end:
            signer, writable, role = True, True, "writable_signer"
        elif idx < num_required_signatures:
            signer, writable, role = True, False, "readonly_signer"
        elif idx < writable_unsigned_end:
            signer, writable, role = False, True, "writable_unsigned"
        else:
            signer, writable, role = False, False, "readonly_unsigned"

        slot: dict[str, Any] = {
            "index": idx,
            "address": addr,
            "resolved": True,
            "role": role,
            "signer": signer,
            "writable": writable,
            "source": "static",
        }
        if idx == 0:
            slot["fee_payer"] = True
        if addr in KNOWN_PROGRAMS:
            slot["known_program"] = KNOWN_PROGRAMS[addr]
        account_slots.append(slot)

    blockhash_bytes, offset = _read_bytes(raw, offset, 32, "recent_blockhash")
    recent_blockhash = encode_base58(blockhash_bytes)

    num_instructions, offset = _read_shortvec(raw, offset, MAX_WIRE_INSTRUCTIONS, "instructions")
    raw_instructions: list[tuple[int, list[int], bytes]] = []
    for i in range(num_instructions):
        prog_bytes, offset = _read_bytes(raw, offset, 1, f"instruction[{i}].program_id_index")
        program_id_index = prog_bytes[0]
        acct_count, offset = _read_shortvec(raw, offset, MAX_TOTAL_ACCOUNTS, f"instruction[{i}].accounts")
        acct_bytes, offset = _read_bytes(raw, offset, acct_count, f"instruction[{i}].accounts")
        data_len, offset = _read_shortvec(raw, offset, MAX_MESSAGE_BYTES, f"instruction[{i}].data")
        data_bytes, offset = _read_bytes(raw, offset, data_len, f"instruction[{i}].data")
        raw_instructions.append((program_id_index, list(acct_bytes), data_bytes))

    address_table_lookups: list[dict[str, Any]] = []
    lookup_writable_entries: list[tuple[str, int]] = []
    lookup_readonly_entries: list[tuple[str, int]] = []
    lookup_pair_tracker: dict[tuple[str, int], dict[str, Any]] = {}

    if version == "v0":
        num_lookups, offset = _read_shortvec(raw, offset, MAX_LOOKUPS, "address_table_lookups")
        for l_idx in range(num_lookups):
            table_bytes, offset = _read_bytes(raw, offset, 32, f"address_table_lookups[{l_idx}].account_key")
            table_addr = encode_base58(table_bytes)
            w_count, offset = _read_shortvec(raw, offset, MAX_TOTAL_ACCOUNTS, f"address_table_lookups[{l_idx}].writable_indexes")
            w_bytes, offset = _read_bytes(raw, offset, w_count, f"address_table_lookups[{l_idx}].writable_indexes")
            r_count, offset = _read_shortvec(raw, offset, MAX_TOTAL_ACCOUNTS, f"address_table_lookups[{l_idx}].readonly_indexes")
            r_bytes, offset = _read_bytes(raw, offset, r_count, f"address_table_lookups[{l_idx}].readonly_indexes")
            if w_count == 0 and r_count == 0:
                raise MessageInspectionError(
                    "empty_address_table_lookup",
                    f"address_table_lookups[{l_idx}] has neither writable nor readonly indexes.",
                )
            w_list = list(w_bytes)
            r_list = list(r_bytes)
            for idx_in_table in w_list:
                lookup_writable_entries.append((table_addr, idx_in_table))
                pair = (table_addr, idx_in_table)
                rec = lookup_pair_tracker.get(pair)
                if rec is None:
                    lookup_pair_tracker[pair] = {
                        "table_address": table_addr,
                        "lookup_index": idx_in_table,
                        "occurrences": 1,
                        "access_modes": ["writable"],
                    }
                else:
                    rec["occurrences"] += 1
                    if "writable" not in rec["access_modes"]:
                        rec["access_modes"].append("writable")
            for idx_in_table in r_list:
                lookup_readonly_entries.append((table_addr, idx_in_table))
                pair = (table_addr, idx_in_table)
                rec = lookup_pair_tracker.get(pair)
                if rec is None:
                    lookup_pair_tracker[pair] = {
                        "table_address": table_addr,
                        "lookup_index": idx_in_table,
                        "occurrences": 1,
                        "access_modes": ["readonly"],
                    }
                else:
                    rec["occurrences"] += 1
                    if "readonly" not in rec["access_modes"]:
                        rec["access_modes"].append("readonly")
            address_table_lookups.append(
                {
                    "lookup_index_in_message": l_idx,
                    "table_address": table_addr,
                    "writable_indexes": w_list,
                    "readonly_indexes": r_list,
                    "resolved": False,
                }
            )

    if offset != len(raw):
        remaining = len(raw) - offset
        raise MessageInspectionError(
            "trailing_bytes",
            f"Unexpected {remaining} trailing byte(s) after message end (pass serialized message bytes only, not a full signed transaction).",
        )

    total_accounts = num_static_accounts + len(lookup_writable_entries) + len(lookup_readonly_entries)
    if total_accounts > MAX_TOTAL_ACCOUNTS:
        raise MessageInspectionError(
            "too_many_accounts",
            f"Total account references ({total_accounts}) exceed Solana's 256-index u8 limit.",
        )

    repeated_lookup_pairs = [
        rec
        for rec in lookup_pair_tracker.values()
        if rec["occurrences"] > 1
    ]
    repeated_lookup_pairs.sort(key=lambda r: (r["table_address"], r["lookup_index"]))
    if repeated_lookup_pairs:
        warnings.append(
            f"repeated_lookup_table_pairs: {len(repeated_lookup_pairs)} repeated (table, index) pair(s) in v0 address table lookups."
        )

    next_index = num_static_accounts
    for table_addr, table_idx in lookup_writable_entries:
        account_slots.append(
            {
                "index": next_index,
                "address": None,
                "resolved": False,
                "role": "writable_lookup",
                "signer": False,
                "writable": True,
                "source": "address_table_lookup",
                "lookup_table": table_addr,
                "lookup_index": table_idx,
            }
        )
        next_index += 1

    for table_addr, table_idx in lookup_readonly_entries:
        account_slots.append(
            {
                "index": next_index,
                "address": None,
                "resolved": False,
                "role": "readonly_lookup",
                "signer": False,
                "writable": False,
                "source": "address_table_lookup",
                "lookup_table": table_addr,
                "lookup_index": table_idx,
            }
        )
        next_index += 1

    # Validate all instruction indices consistently with Agave Message::sanitize().
    parsed_instructions: list[dict[str, Any]] = []
    recognized_system_transfers: list[dict[str, Any]] = []
    unknown_instruction_count = 0

    for i, (program_id_index, acct_indices, data_bytes) in enumerate(raw_instructions):
        if program_id_index == 0:
            raise MessageInspectionError(
                "program_id_cannot_be_fee_payer",
                f"instruction[{i}].program_id_index cannot be 0 (account 0 is the fee payer and cannot be invoked as a program).",
            )
        if program_id_index >= total_accounts:
            raise MessageInspectionError(
                "invalid_program_id_index",
                f"instruction[{i}].program_id_index ({program_id_index}) is out of bounds for {total_accounts} account(s).",
            )
        if program_id_index >= num_static_accounts:
            raise MessageInspectionError(
                "program_id_from_lookup_not_allowed",
                f"instruction[{i}].program_id_index ({program_id_index}) points to a v0 lookup account; Solana requires program IDs to be static account keys.",
            )
        for pos, acct_idx in enumerate(acct_indices):
            if acct_idx >= total_accounts:
                raise MessageInspectionError(
                    "invalid_account_index",
                    f"instruction[{i}].accounts[{pos}] ({acct_idx}) is out of bounds for {total_accounts} account(s).",
                )

        program_slot = account_slots[program_id_index]
        program_id = program_slot["address"]
        program_name = KNOWN_PROGRAMS.get(program_id, "unknown")
        data_sha256_prefix = hashlib.sha256(data_bytes).hexdigest()[:16]

        acct_refs = [_account_ref_summary(account_slots[a_idx]) for a_idx in acct_indices]
        unresolved_in_ix = sum(1 for ref in acct_refs if not ref["resolved"])

        recognized = False
        kind = "unknown"
        decoded: dict[str, Any] | None = None

        # Solana System Program deserializes via bincode limited_deserialize (.allow_trailing_bytes()),
        # so a 12-byte System Transfer prefix followed by trailing bytes still executes as Transfer.
        if program_id == SYSTEM_PROGRAM_ID and len(data_bytes) >= 12 and len(acct_indices) >= 2:
            discriminant = struct.unpack_from("<I", data_bytes, 0)[0]
            if discriminant == 2:
                lamports = struct.unpack_from("<Q", data_bytes, 4)[0]
                trailing_data_bytes = len(data_bytes) - 12
                from_ref = acct_refs[0]
                to_ref = acct_refs[1]
                recognized = True
                kind = "system_transfer"

                from_writable_signer = bool(from_ref["signer"] and from_ref["writable"])
                qualifications = {
                    "from_is_signer": bool(from_ref["signer"]),
                    "from_is_writable": bool(from_ref["writable"]),
                    "from_is_writable_signer": from_writable_signer,
                    "from_is_resolved": bool(from_ref["resolved"]),
                    "to_is_writable": bool(to_ref["writable"]),
                    "to_is_resolved": bool(to_ref["resolved"]),
                    "has_exact_two_accounts": len(acct_indices) == 2,
                    "has_no_trailing_data": trailing_data_bytes == 0,
                    "meets_runtime_account_requirements": bool(
                        from_writable_signer and from_ref["resolved"] and to_ref["writable"]
                    ),
                }

                transfer_warnings: list[str] = []
                if not from_writable_signer:
                    transfer_warnings.append("from_account_not_writable_signer")
                if not from_ref["resolved"]:
                    transfer_warnings.append("from_account_unresolved_lookup")
                if not to_ref["writable"]:
                    transfer_warnings.append("to_account_not_writable")
                if not to_ref["resolved"]:
                    transfer_warnings.append("to_account_unresolved_lookup")
                if len(acct_indices) > 2:
                    transfer_warnings.append(f"extra_accounts_present:{len(acct_indices) - 2}")
                if trailing_data_bytes > 0:
                    transfer_warnings.append(f"trailing_instruction_data_bytes:{trailing_data_bytes}")

                decoded = {
                    "instruction_type": "system_transfer",
                    "lamports": lamports,
                    "lamports_str": str(lamports),
                    "sol_decimal": format_lamports_as_sol(lamports),
                    "from": from_ref,
                    "to": to_ref,
                    "extra_account_count": len(acct_indices) - 2,
                    "trailing_data_bytes": trailing_data_bytes,
                    "qualifications": qualifications,
                }
                if transfer_warnings:
                    decoded["warnings"] = transfer_warnings
                    warnings.append(
                        f"instruction[{i}].system_transfer: {', '.join(transfer_warnings)}."
                    )

                transfer_entry = {
                    "instruction_index": i,
                    **decoded,
                }
                recognized_system_transfers.append(transfer_entry)

        if not recognized:
            unknown_instruction_count += 1

        ix_entry: dict[str, Any] = {
            "index": i,
            "program_id_index": program_id_index,
            "program_id": program_id,
            "program_name": program_name,
            "recognized": recognized,
            "kind": kind,
            "account_count": len(acct_refs),
            "unresolved_account_count": unresolved_in_ix,
            "accounts": acct_refs,
            "data_length": len(data_bytes),
            "data_sha256_prefix": data_sha256_prefix,
        }
        if decoded is not None:
            ix_entry["decoded"] = decoded
        parsed_instructions.append(ix_entry)

    unresolved_lookup_count = len(lookup_writable_entries) + len(lookup_readonly_entries)
    if unresolved_lookup_count > 0:
        warnings.append(
            f"unresolved_v0_lookups: {unresolved_lookup_count} account slot(s) come from v0 address lookup tables and cannot be resolved offline."
        )
    if unknown_instruction_count > 0:
        warnings.append(
            f"unknown_instructions: {unknown_instruction_count} instruction(s) are not decoded by this offline inspector."
        )

    static_accounts = account_slots[:num_static_accounts]
    lookup_slots = account_slots[num_static_accounts:]
    static_signers = [slot for slot in static_accounts if slot["signer"]]
    fee_payer = static_accounts[0]["address"]

    instructions_truncated = len(parsed_instructions) > max_instructions
    transfers_truncated = len(recognized_system_transfers) > max_instructions

    result: dict[str, Any] = {
        "message_version": version,
        "byte_length": len(raw),
        "message_sha256": hashlib.sha256(raw).hexdigest(),
        "validation_scope": {
            "serialized_structure_valid": True,
            "agave_message_sanitized": True,
            "runtime_validity_checked": False,
            "signatures_verified": False,
            "lookup_tables_resolved": False,
        },
        "header": {
            "num_required_signatures": num_required_signatures,
            "num_readonly_signed_accounts": num_readonly_signed,
            "num_readonly_unsigned_accounts": num_readonly_unsigned,
        },
        "fee_payer": fee_payer,
        "recent_blockhash": recent_blockhash,
        "account_summary": {
            "total_account_slots": total_accounts,
            "static_account_count": num_static_accounts,
            "static_signer_count": len(static_signers),
            "writable_signer_count": writable_signer_end,
            "readonly_signer_count": num_readonly_signed,
            "writable_unsigned_count": writable_unsigned_end - num_required_signatures,
            "readonly_unsigned_count": num_readonly_unsigned,
            "unresolved_lookup_writable_count": len(lookup_writable_entries),
            "unresolved_lookup_readonly_count": len(lookup_readonly_entries),
            "unresolved_lookup_total_count": unresolved_lookup_count,
            "repeated_lookup_pair_count": len(repeated_lookup_pairs),
        },
        "static_signers": static_signers,
        "address_table_lookups": address_table_lookups,
        "repeated_lookup_pairs": repeated_lookup_pairs[:MAX_REPEATED_LOOKUP_SAMPLES],
        "repeated_lookup_pairs_truncated": len(repeated_lookup_pairs) > MAX_REPEATED_LOOKUP_SAMPLES,
        "unresolved_lookup_accounts": lookup_slots,
        "instruction_count": len(parsed_instructions),
        "unknown_instruction_count": unknown_instruction_count,
        "instructions_truncated": instructions_truncated,
        "instructions": parsed_instructions[:max_instructions],
        "recognized_system_transfer_count": len(recognized_system_transfers),
        "recognized_system_transfers_truncated": transfers_truncated,
        "recognized_system_transfers": recognized_system_transfers[:max_instructions],
        "warnings": warnings,
        "audit_limitations": list(AUDIT_LIMITATIONS),
    }

    if include_accounts:
        result["static_accounts"] = static_accounts[:MAX_RETURNED_ACCOUNTS]

    return result
