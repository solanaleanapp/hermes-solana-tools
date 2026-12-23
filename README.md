# Solana tools for Hermes Agent

Two offline tools for developers working with public Solana data. Each directory is a separate [Hermes Agent](https://hermesagent.com/docs/user-guide/features/plugins/) plugin. You can use either one on its own.

| Question | Plugin | Input |
| --- | --- | --- |
| Which accounts must sign, and where could a transfer go? | [Solana Message Inspector](plugins/solana-message-inspector) | Base64 of a serialized legacy or v0 **message** |
| How many node identities account for at least a third of the stake in this snapshot? | [Solana Stake Distribution](plugins/solana-stake-distribution) | A `getVoteAccounts` result or JSON-RPC response as a JSON string |

The tools use the Python standard library and the public `hermes_sdk`. They make no network calls, read or write no data files, and request no credentials. The Hermes host and your configured model can still see tool inputs and outputs. Use public data only. Never enter a seed phrase or private key.

## Try one locally

Clone this repository and enter its root. Review the plugin you plan to install, including its [manifest](plugins/solana-message-inspector/plugin.yaml) and Python code. In an environment with Hermes Agent 1.0.6 or later, run the checks below.

```sh
name=solana-message-inspector
hermes plugins manifest "./plugins/$name" --check
hermes plugins validate "./plugins/$name" --require-sdk --install-deps
```

For the stake tool, use `name=solana-stake-distribution`. Copy just that plugin directory into your Hermes profile. For example, on macOS or Linux with the default profile, this creates a new directory only if the name is unused.

```sh
mkdir -p "$HOME/.hermes/plugins"
target="$HOME/.hermes/plugins/$name"
if [ -e "$target" ] || [ -L "$target" ]; then
  echo "A plugin already exists at $target. Review it before updating."
else
  cp -R "./plugins/$name" "$target" && hermes plugins enable "$name"
fi
```

Restart Hermes. Try the public [message fixtures](plugins/solana-message-inspector/examples/fixtures.json) with `inspect_solana_message` or the [vote account sample](plugins/solana-stake-distribution/examples/sample_get_vote_accounts.json) with `summarize_solana_stake_distribution`.

## Interpretation

Message inspection decodes structure and selected instructions. It cannot verify signatures or resolve address lookup tables offline. Stake concentration counts public keys. A single operator may control multiple keys. Both results depend on the data supplied.

## Tests

Run the offline tests from the repository root with pytest and the Hermes SDK available. The reference SDK used for this release is [NousResearch/hermes-agent at 7c12506](https://github.com/NousResearch/hermes-agent/tree/7c12506566d809006fb0182fa90d4ae6a36897d4).

```sh
python -m pytest -q plugins/solana-message-inspector/tests plugins/solana-stake-distribution/tests
```

## License

[MIT](LICENSE)
