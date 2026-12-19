# Roadmap

AgentGovern checks the config you wrote for MCP servers and agents: what each server can reach,
where a credential sits, which tools run without asking. It runs on your machine and sends nothing
unless you opt in (`probe`, `packages`, `--judge`). A check, not a guarantee.

## Principles

1. Local only. No backend, no account, no telemetry.
2. Never print a secret value. Findings name where a credential sits, not what it is. A test enforces this.
3. Explain, then fix. Each finding gives the reason and a concrete change.
4. Say what is not known. Unrecognised servers are listed; the evidence control is "not assessable".
5. Few, high-confidence rules. A noisy tool stops being used.
6. Zero runtime dependencies, so the code is easy to audit.

## Now

- Wrong results and missed risks reported through the issue templates (each becomes a case in `test/corpus/`).
- More agents and config files.
- More servers in `data/servers.json` so findings can describe what a server can do.

## Next

- A pull request comment from the GitHub Action, and "only what changed since main".
- `agentgovern fix` covering more rules.

## Done in 0.9.9

- Connect page: set up in an AI assistant, CI or locally, with prompts to try.
- Survey chart and headline numbers on the Learn and home pages.
- Log tab accepts a file.

## Done in 0.9.8

- `agentgovern logs` and a Log tab on the check page: how complete an agent or gateway log is.
- First public-config survey published on the Learn page (`data/survey.json`).

## Done in 0.9.7

- Summary line first, repeated findings grouped, `file:line` for each place, `--output`, `agentgovern ignore`.
- Survey collector and counter (`npm run collect`, `npm run survey`).

## Planned

- Survey follow-up: a wider sample than `.mcp.json` files, a yearly re-run, and a decision on which rules to keep or drop.

## Later, if people ask

- Reading YAML based agent configs (Continue, Goose).
- Checking a remote repository without cloning it.

## Where to help

Good first contributions: a labelled case for `test/corpus/`, a server for `data/servers.json`, a
config file location for another agent. See [CONTRIBUTING.md](../CONTRIBUTING.md).
