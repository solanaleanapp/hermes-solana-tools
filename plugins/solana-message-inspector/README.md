# solana-message-inspector

Offline Hermes Agent plugin for inspecting base64-encoded serialized Solana legacy and v0 wire messages.

Built as a neutral developer audit helper to inspect what a wallet is asked to sign without private keys, RPC calls, or on-chain activity.

## Getting started

Follow the [local installation instructions](https://github.com/solanaleanapp/hermes-solana-tools#try-one-locally) in the repository. Use public data only. Your Hermes host and configured model can see inputs and outputs even when the tool runs offline.

## Capabilities

- **Tool:** `inspect_solana_message`
- **Hooks:** none
- **Middleware:** none
- **Environment variables:** none
- **Runtime dependencies:** Python standard library and `hermes_sdk` only

## What It Parses & Enforces

- **Message format:** Solana legacy and v0 serialized wire messages (not whole signed transactions containing signature arrays)
- **Strict framing & Agave sanitization:** Canonical standard base64, canonical Solana `shortvec` (compact-u16) lengths with strict bounds, no trailing message bytes, bounded message size (rejects payloads above 4,096 bytes; warns above Solana's 1,232-byte packet MTU), at least one writable fee-payer signer (`num_required_signatures >= 1` and `num_readonly_signed_accounts < num_required_signatures`), `num_required_signatures + num_readonly_unsigned_accounts <= static_account_count`, total static + lookup accounts `<= 256`, non-empty v0 lookup entries, and static non-zero `program_id_index` (rejects `program_id_index == 0` and lookup-derived program IDs)
- **Serialized structure vs. runtime validity:** Emits an explicit `validation_scope` block separating `serialized_structure_valid` and `agave_message_sanitized` from `runtime_validity_checked: false`, `signatures_verified: false`, and `lookup_tables_resolved: false`
- **Account roles & v0 lookups:** Classifies static signers and account roles (`writable_signer`, `readonly_signer`, `writable_unsigned`, `readonly_unsigned`), flags duplicate static keys, marks v0 lookup slots explicitly as `resolved: false` with `address: null`, and flags repeated `(table_address, lookup_index)` pairs
- **System Program transfers:** Decodes System Program `Transfer` instructions (discriminant `2`, `>= 12` bytes — including payloads with trailing bytes that Solana's `limited_deserialize` accepts, warning and reporting exact `trailing_data_bytes` without echoing payload bytes), exposing exact integer `lamports`, JS-safe `lamports_str`, `sol_decimal`, `from`/`to` account roles, and full `qualifications` covering signer, writability, and both unresolved lookup sides
- **Unknowns & opaque payloads:** Preserves unrecognized programs and instructions as `unknown` and reports only `data_length` and a short `data_sha256_prefix` rather than echoing raw opaque bytes

## Tool Parameters

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `message_base64` | `string` (required) | — | Canonical base64-encoded serialized Solana legacy or v0 message bytes (message only, not a signed transaction). |
| `max_instructions` | `integer` | `32` | Maximum number of instructions to return in detail (`1` to `64`). |
| `include_accounts` | `boolean` | `true` | Include the full static account role list in the response. |

## Example

Deterministic valid and invalid base64 fixtures are provided in `examples/fixtures.json`.

Input (from `examples/fixtures.json` — `legacy_system_transfer`):

```json
{
  "message_base64": "AQABAwEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABERERERERERERERERERERERERERERERERERERERERERAQICAAEMAgAAAAAvaFkAAAAA"
}
```

Sample output excerpt:

```json
{
  "message_version": "legacy",
  "byte_length": 150,
  "validation_scope": {
    "serialized_structure_valid": true,
    "agave_message_sanitized": true,
    "runtime_validity_checked": false,
    "signatures_verified": false,
    "lookup_tables_resolved": false
  },
  "header": {
    "num_required_signatures": 1,
    "num_readonly_signed_accounts": 0,
    "num_readonly_unsigned_accounts": 1
  },
  "fee_payer": "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
  "recognized_system_transfer_count": 1,
  "recognized_system_transfers": [
    {
      "instruction_index": 0,
      "instruction_type": "system_transfer",
      "lamports": 1500000000,
      "lamports_str": "1500000000",
      "sol_decimal": "1.500000000",
      "extra_account_count": 0,
      "trailing_data_bytes": 0,
      "qualifications": {
        "from_is_signer": true,
        "from_is_writable": true,
        "from_is_writable_signer": true,
        "from_is_resolved": true,
        "to_is_writable": true,
        "to_is_resolved": true,
        "has_exact_two_accounts": true,
        "has_no_trailing_data": true,
        "meets_runtime_account_requirements": true
      }
    }
  ]
}
```

## Disclosure & Audit Limitations

- **Offline only:** Makes zero network or RPC calls, reads or writes no local files at runtime, stores no state, spawns no subprocesses, and sends no telemetry.
- **No private keys or signing:** Never requests private keys, seed phrases, or wallet credentials, and performs no signing, trading, execution, or financial advice.
- **No safety or verification claim:** Serialized message sanitization does not verify signatures, query on-chain state, simulate execution, or certify that a message is safe to sign. Unknown instructions and unresolved v0 lookup accounts must be audited separately.

## Running Tests & Validation

```bash
hermes plugins manifest ./plugins/solana-message-inspector --check
hermes plugins validate ./plugins/solana-message-inspector --require-sdk
pytest --import-mode=importlib plugins/solana-message-inspector/tests
```

## License

MIT — see `LICENSE`.
