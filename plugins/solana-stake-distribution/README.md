# solana-stake-distribution

Offline Hermes Agent plugin for summarizing supplied Solana `getVoteAccounts` results or JSON-RPC response envelopes.

Computes exact integer lamport totals across both `current` and `delinquent` vote accounts, aggregates by `nodePubkey`, retains full counts including zero-stake accounts, flags anomalies explicitly, fails closed on conflicting duplicate vote accounts, and calculates the minimum distinct node identities required to reach one-third of supplied stake using exact integer arithmetic.

## Getting started

Follow the [local installation instructions](https://github.com/solanaleanapp/hermes-solana-tools#try-one-locally) in the repository. Use public data only. Your Hermes host and configured model can see inputs and outputs even when the tool runs offline.

## Capabilities

- **Tool:** `summarize_solana_stake_distribution`
- **Hooks:** none
- **Middleware:** none
- **Environment variables:** none
- **Runtime dependencies:** Python standard library and `hermes_sdk` only

## Tool Parameters

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `vote_accounts_json` | `string` (required) | — | Raw JSON text of a Solana `getVoteAccounts` result (`{"current": [...], "delinquent": [...]}`) or JSON-RPC response envelope (`{"jsonrpc": "2.0", "result": {...}}`). Accepted as raw JSON text so large integer lamports (> `2^53`) never lose precision to floating-point serializers. |
| `top_n` | `integer` | `10` | Bounded number of top node identities to return (`1` to `50`). |

## Exact Arithmetic, Tie Order & Zero Handling

- **Exact integer lamports + JS-safe strings:** Every `activatedStake` must be an integer in `0 .. 2^64 - 1`. Floats, booleans, strings, negatives, and values above `u64` max are rejected as bad entries and flagged explicitly. All raw lamport totals in the output are exposed both as exact integers (`*_lamports`) and as exact base-10 strings (`*_lamports_str`) alongside `*_sol` decimal strings so JavaScript/JSON clients never lose precision above `2^53 - 1`.
- **One-third threshold:** Uses exact integer inequality `3 * cumulative_lamports >= total_supplied_stake_lamports` (equivalent to `cumulative_lamports >= (total_supplied_stake_lamports + 2) // 3`). Zero floating-point division is used.
- **Defined tie order:** Aggregated node identities are ordered deterministically by `active_stake_lamports DESC, node_pubkey ASC`.
- **Zero handling:** Zero-stake vote accounts and zero-stake node identities are retained in counts. When total supplied active stake is `0`, `one_third_threshold.defined` is `false`, `min_distinct_node_identities` is `null`, and `reason` is `"total_supplied_stake_is_zero"`.
- **Duplicate & bad-value policy:**
  - Distinct `votePubkey`s sharing one `nodePubkey` are validly aggregated under that `nodePubkey`, and `multi_vote_account_node_identities` counts such nodes.
  - Identical (non-conflicting) repeated `votePubkey` entries are flagged in `anomalies.duplicate_vote_pubkeys` and skipped from double-counting.
  - Conflicting duplicate `votePubkey` records (disagreeing on `nodePubkey` or `activatedStake`) **fail closed** with `code: "conflicting_duplicate_vote_pubkey"` so input ordering can never produce a misleading stake total or one-third threshold.
  - Malformed records are flagged in `anomalies.bad_entries` and excluded from totals. Non-fatal `commission` range warnings are evaluated only on included entries.
- **Strict input hardening & bounds:** Rejects UTF-8 inputs over 2,000,000 bytes, snapshots over 20,000 entries, nesting depth over 16 (`excessive_nesting`), integer literals over 64 digits (`oversize_integer_literal`), duplicate JSON object keys (`duplicate_json_key`), unpaired Unicode surrogates (`invalid_unicode_surrogate`), and non-finite numbers including `NaN`, `Infinity`, and overflow floats like `1e400` (`non_finite_json`). Bounds `top_nodes` to `top_n` (max 50), `one_third_threshold.node_identities` to 25 (with `identities_truncated`), and anomaly sample lists to 20 per category.

## Preparing Large Mainnet Snapshots (2 MB Cap)

A full snapshot can exceed the two megabyte input limit because each vote account may include an extended `epochCredits` history. Keep only the four fields used here before supplying a large snapshot.

Recommended exact-precision Python 3 projection (arbitrary-precision integers, zero rounding):

```bash
python3 -c 'import json,sys; d=json.load(sys.stdin); r=d.get("result",d); keep=("votePubkey","nodePubkey","activatedStake","commission"); print(json.dumps({k:[{f:e[f] for f in keep if f in e} for e in r.get(k,[])] for k in ("current","delinquent")},separators=(",",":")))' < vote_accounts.json > vote_accounts_compact.json
```

Equivalent `jq` projection (only use with `jq >= 1.7` built with arbitrary-precision `decNumber`; older `jq` builds convert JSON numbers through IEEE 754 `double` and can silently round `activatedStake` above `9007199254740991`):

```bash
jq -c '(.result // .) | {current: [(.current // [])[] | {votePubkey, nodePubkey, activatedStake, commission}], delinquent: [(.delinquent // [])[] | {votePubkey, nodePubkey, activatedStake, commission}]}' < vote_accounts.json > vote_accounts_compact.json
```

## Examples

Realistic synthetic snapshots are included in:

- `examples/sample_get_vote_accounts.json` — JSON-RPC 2.0 envelope with 7 current and 2 delinquent vote accounts, multi-vote-account node aggregation, a zero-stake vote account, and mainnet-scale lamport totals above `2^53` (`52000000000000130` total lamports; `min_distinct_node_identities: 2`).
- `examples/sample_edge_cases.json` — Direct result object demonstrating deterministic tie-breaking, non-conflicting cross-status duplicate `votePubkey` deduplication, bad entry flagging, and non-fatal commission warnings.

## Disclosure & Caveats

- **Offline only:** Makes zero RPC or network calls, performs no file I/O at runtime, keeps no persistent state, and sends no telemetry.
- **Keys vs. operators:** Aggregation is strictly by on-chain `nodePubkey` identity key in the supplied snapshot. Distinct `nodePubkey` values do **not** prove independent real-world operators, entities, or infrastructure providers.
- **No wallet keys or financial advice:** Never requests private keys and performs no signing, delegation, trading, or investment recommendations.

## Running Tests & Validation

```bash
hermes plugins manifest ./plugins/solana-stake-distribution --check
hermes plugins validate ./plugins/solana-stake-distribution --require-sdk
pytest --import-mode=importlib plugins/solana-stake-distribution/tests
```

## License

MIT — see `LICENSE`.
