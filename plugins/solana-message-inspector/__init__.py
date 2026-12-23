"""Hermes SDK plugin entrypoint for offline Solana wire message inspection."""

from __future__ import annotations

from typing import Any

from hermes_sdk import Plugin, ToolError

from .inspector import (
    DEFAULT_MAX_INSTRUCTIONS,
    MessageInspectionError,
    inspect_solana_message_bytes,
)

plugin = Plugin()


@plugin.tool(
    summary="Inspect a base64 Solana legacy or v0 message offline",
    toolset="solana-message-inspector",
)
def inspect_solana_message(
    message_base64: str,
    max_instructions: int = DEFAULT_MAX_INSTRUCTIONS,
    include_accounts: bool = True,
) -> dict[str, Any] | ToolError:
    """Inspect a base64-encoded serialized Solana wire message (legacy or v0) offline.

    Accepts public serialized message bytes only (not a whole signed transaction and never
    private keys). Parses canonical shortvec lengths, message header, static signers,
    account roles, recent blockhash, compiled instructions, and v0 address table lookup
    indexes (marked explicitly as unresolved). Decodes standard System Program Transfer
    instructions with exact integer lamports and preserves unrecognized instructions as
    unknown without dumping opaque raw payloads or claiming safety or verification.
    """
    try:
        return inspect_solana_message_bytes(
            message_base64,
            max_instructions=max_instructions,
            include_accounts=include_accounts,
        )
    except MessageInspectionError as exc:
        return ToolError(exc.message, {"code": exc.code})
