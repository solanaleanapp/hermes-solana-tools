"""Hermes SDK plugin entrypoint for offline Solana stake distribution analysis."""

from __future__ import annotations

from typing import Any

from hermes_sdk import Plugin, ToolError

from .analyzer import (
    DEFAULT_TOP_N,
    StakeDistributionError,
    summarize_vote_accounts_json,
)

plugin = Plugin()


@plugin.tool(
    summary="Summarize a supplied Solana getVoteAccounts snapshot offline",
    toolset="solana-stake-distribution",
)
def summarize_solana_stake_distribution(
    vote_accounts_json: str,
    top_n: int = DEFAULT_TOP_N,
) -> dict[str, Any] | ToolError:
    """Summarize a supplied Solana getVoteAccounts result or JSON-RPC response envelope offline.

    Accepts raw JSON text (to preserve exact large integer lamports without float precision loss)
    containing either a direct {current, delinquent} result object or a JSON-RPC {result: ...}
    envelope. Aggregates active stake by nodePubkey across both current and delinquent vote
    accounts, retains counts including zero-stake accounts, flags duplicate votePubkey records
    and invalid values explicitly, returns a bounded top-N list, and computes the minimum
    distinct node identities needed to reach one-third of supplied stake using exact integer
    arithmetic (3 * cumulative >= total) with deterministic tie ordering. Makes no RPC calls
    and does not conflate validator identity keys with real-world operators.
    """
    try:
        return summarize_vote_accounts_json(vote_accounts_json, top_n=top_n)
    except StakeDistributionError as exc:
        return ToolError(exc.message, exc.details)
