# AgentGovern

[![npm](https://img.shields.io/npm/v/agentgovern)](https://www.npmjs.com/package/agentgovern)
[![downloads](https://img.shields.io/npm/dw/agentgovern)](https://www.npmjs.com/package/agentgovern)
[![CI](https://github.com/akshay1410/agentgovern/actions/workflows/ci.yml/badge.svg)](https://github.com/akshay1410/agentgovern/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/akshay1410/agentgovern/badge)](https://scorecard.dev/viewer/?uri=github.com/akshay1410/agentgovern)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A free, local security scanner for MCP and AI agent setups.

One line in an agent's config can give it your whole home folder, or leave a token in plain text. AgentGovern reads the config, settings, skill and instruction files your agent already uses and tells you, in plain words, what the agent can reach and what to fix. It scores a setup on five questions: who is acting (identity), may it run (authorisation), does a person confirm (approval), what can it reach (containment) and what was recorded (evidence).

```
npx agentgovern .
```

That runs it straight from npm with nothing to install. Every other command in this file works the same way: put `npx` in front (`npx agentgovern fix`). If you install it once with `npm install -g agentgovern`, you can drop the `npx` and just type `agentgovern fix`. `apc` is a shorter name for the same program and does the same thing; you never need it.

- Explains in plain language what the setup lets an agent do.
- Runs on your machine. No server, no account, no telemetry. Nothing is uploaded unless you run an opt-in command (`probe`, `packages`, `--judge`), each of which says what it sends and asks first.
- Every finding says why it matters, how to fix it, and links to the framework behind it.

If it is useful, a star on GitHub helps others find it. Questions, comments and bugs: [open an issue](https://github.com/akshay1410/agentgovern/issues/new/choose).

Status: pre-1.0 (0.x), so rules and output may change. The rule set is small on purpose, and each rule is tested.

Connect it to your assistant, CI or terminal: [agentgovern.org/connect](https://agentgovern.org/connect/). Try it in the browser: [agentgovern.org](https://agentgovern.org/). The [check page](https://agentgovern.org/check/) has a Config, a Token and a Log tab. Add `#example` (config), `#token-example` (token) or `#logs-example` (log) to the address to see a result straight away.

Docs on the site: [use it](https://agentgovern.org/use/) (terminal, browser, CI, AI assistant, reference), [learn](https://agentgovern.org/learn/) (how it works, the five controls, examples), [rules](https://agentgovern.org/rules/), [help and roadmap](https://agentgovern.org/help/) and [articles](https://agentgovern.org/articles/).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/result-dark.png">
  <img src="docs/images/result-light.png" alt="The check page showing 10 findings for a risky config: 5 high, 4 medium and 1 low, with the five controls and a fix for each finding" width="720">
</picture>

## Use it

```
npx agentgovern            # check the current folder
npx agentgovern --user     # also check configs in your home folder
```

Needs Node 20 or later. To install it globally: `npm install -g agentgovern`, which gives you the commands `agentgovern` and, as a shortcut, `apc`. To work from source: `npm install`, `npm run build:cli`, `node dist/cli.js examples/risky`.

```
agentgovern [paths...] [--user] [--format text|json|markdown|sarif|junit|gitlab] [--verbose] [--fail-on high|medium|low|none]
    [--ignore ids] [--config file | --no-config] [--no-color]
agentgovern rules | explain <id> | init [--ci] | redact [file] | token <file|-> | logs <file|->
```

- No path: checks the current directory for `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, the Claude Code permission files `.claude/settings.json` and `.claude/settings.local.json`, `.vscode/settings.json` (the chat approval settings), the Codex config `.codex/config.toml`, `opencode.json`, and the skill and instruction files in the folder: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursor/rules`, `.github/copilot-instructions.md`, `.claude/commands` and similar. Instruction files are checked for hidden text, credentials, risky commands, "do not ask" lines and broad tool grants; findings point at the line.
- `--user`: also checks your home-folder configs (Claude Desktop, Cursor, Claude Code, Windsurf, Gemini CLI, Codex, OpenCode, Zed, Amp, Copilot CLI, Antigravity) and your user-level skills.
- `--verbose`: adds the reasoning and a reference link to each finding. The default output is compact.
- `--format markdown`: a report you can paste into a pull request or ticket.
- `--format sarif`: SARIF 2.1.0 for GitHub code scanning and other tools.
- `--format junit`: JUnit XML for Jenkins, Azure Pipelines, CircleCI and CodeBuild. `--format gitlab`: GitLab Code Quality report.
- `--write-baseline file`, `--baseline file`: save today's findings, then report only new ones.
- `agentgovern fix`: print the exact change for each finding as `-` and `+` lines (a shorter auto-approve list, an `https` address, an allow rule moved to `ask`). Where the right answer needs your choice, such as a version to pin, it says so. It never edits a file.
- `agentgovern probe`: opt-in. Lists the tools each MCP server offers and how many tokens their definitions add to the model's context. It shows the command or address and asks before each server (`--yes` approves all; `--server name`, `--timeout`, `--format json` are available). Local commands run as you, with a minimal environment and no secrets from your shell; it only asks for the tool list and never calls a tool or a model. It flags auto-approved tools that look like they change things, auto-approve names the server does not offer, and hidden characters in definitions. Not part of `agentgovern mcp`.
- `agentgovern packages`: opt-in. Looks up the npm and Python packages your MCP servers launch with (`npx`, `bunx`, `pnpm dlx`, `uvx`, `pipx run`) in public records: known vulnerabilities and reports of malicious packages from [OSV](https://osv.dev), and, from the registry, install scripts, deprecation, withdrawn (yanked) releases and a missing source link. It lists the package names and versions first and asks before it sends them (`--yes` approves; `--fail-on` sets the exit code). It sends nothing else, never installs or runs a package, and shows only short cleaned excerpts of text written by package authors. Most malicious packages are reported only after they were used, so a clean result is not proof.
- `agentgovern history`: reads the session and history files your agent tools keep on disk (Claude Code, Codex, Gemini CLI, opencode, Aider, shell history) and counts the credentials in them. It reads local files only, prints kinds and counts, never a value, and changes nothing. `--home`, `--path`, `--format json` and `--fail-on` are available. It looks for known token shapes and named secrets, so a clean result is not proof.
- `agentgovern blast`: works out, from the config alone, what a hijacked agent could reach: where outside text comes in, what private data it could read, how data could leave, and what runs without asking. Prints text, markdown, a Mermaid chart or JSON. It is a worst case, not a test.
- `agentgovern vet <folder | github:owner/repo | npm:package>`: reads a project or package before you install it: its agent configs and instruction files, its install scripts and a few risky patterns in its scripts. It never installs or runs anything. A folder is read offline. `github:` and `npm:` fetch text files from api.github.com, raw.githubusercontent.com or registry.npmjs.org, send only the names in the request, and ask first (`--yes` approves). It exits 1 on a high finding. A clean result is not proof.
- `agentgovern harden`: prints strict starter settings for Claude Code and Codex (`--agent claude|codex|all`). `--write` creates the files that do not exist and never overwrites one.
- `agentgovern badge`: grades the config files A to F, from the findings only, and can write an SVG badge (`-o file.svg`) drawn locally.
- `--judge`: opt-in. Asks a model you choose (any OpenAI-compatible endpoint; Ollama on this machine by default) to read skill and instruction files and point at lines that look like steering, which fixed wording rules cannot judge (rule `APC-AP-008`). It sends the text of those files with credential lines and hidden characters removed, asks first for any host that is not this machine, only ever adds findings (never above medium, never removing a fixed one), and accepts only a fixed list of categories and a short reason from the model. A file can try to steer the judge, so a flag is a reason to read the line, and a clean answer is no evidence of safety. Set `--judge-model` (or `APC_JUDGE_MODEL`), `--judge-url` (or `APC_JUDGE_URL`) and `APC_JUDGE_API_KEY`. A model that thinks before it answers can return nothing; set `APC_JUDGE_REASONING_EFFORT=none` (or `minimal`, `low`, `medium`, `high`) to control that.
- `agentgovern lock`, `agentgovern verify`: save hashes of each server's launch command and each permission list to `apc.lock.json`, then exit 1 if any changed, was added or was removed. Stores no values; runs nothing.
- `--fail-on high`: exit code 1 when a finding is at least that severe, for CI.
- `.apc.json` in the current folder is read automatically: `ignore`, `severity`, `failOn`, and `suppress` entries that need a reason and can expire. `agentgovern init` writes a starter, and `agentgovern ignore <rule> --reason "why"` adds a suppression.
- `agentgovern redact file`: prints the config with credentials replaced. Look it over before you paste it anywhere.
- Also reads Kiro, Amazon Q, Roo Code, Cline and VS Code user config files, and the hooks in Claude Code settings.

GitHub Action (runs the npm package on the runner, nothing is sent anywhere):

```yaml
- uses: akshay1410/agentgovern@v0.10.0
  with:
    fail-on: high
    upload-sarif: true
```

The `version` input picks which npm release runs (default `0.10.0`).

pre-commit (checks only the agent config, skill and instruction files in the commit; needs Node 20 or later):

```yaml
repos:
  - repo: https://github.com/akshay1410/agentgovern
    rev: v0.10.0
    hooks:
      - id: agentgovern
```

JSON output (`--format json`) carries `schemaVersion` (currently `1`) and `tool.version`. The schema is at `schema/report-v1.json` and `https://agentgovern.org/schema/report-v1.json`. Within a schema version, changes only add fields; renaming, removing or retyping a field means a new version and a new schema file.

Check an access token (who it is for, who is acting, audience, scopes, lifetime). It reads claims only: no signature check, no network, and the token is never printed. Pipe it in so it stays out of shell history:

```
pbpaste | agentgovern token -
agentgovern token token.txt --format json --fail-on high
```

Check an agent or gateway log (JSON lines or a JSON array). It reports how many records say who acted, which agent, which tool, with what arguments, what was decided, what came back and when, lists the gaps, and flags credentials written into the log without printing them. It checks that the evidence exists, not that it is true. The web page has a Log tab for the same check.

```
agentgovern logs agent.jsonl --fail-on high
cat agent.jsonl | agentgovern logs - --format json
```

Web version, locally: `npx agentgovern serve` opens it at `http://localhost:8080/check/` (loopback only; `--port` and `--no-open` are available). From a source clone, `npm run build:site` and open `site/check/index.html`. The site has a light and a dark theme (toggle in the header, or `?theme=dark`). It makes no network requests; the page policy blocks them. It shows a severity bar, the five controls as a strip with a status each, a table of what every server can reach, findings grouped by control with copyable fixes, and an annotated copy of your config with the flagged servers marked. Findings can be filtered by severity and copied as a checklist. Reports can be downloaded as Markdown, JSON or SARIF, and a config that contains credentials can be copied with the secrets removed.

## Use it with an AI assistant, or without one

The command line, the CI action and the web page use no model unless you pass `--judge`. `agentgovern mcp` serves the same checks to an MCP client (VS Code Copilot, Claude, Cursor) so you can ask in chat. In this assistant mode the tool never calls a model, holds no key and makes no network request; it is read-only and reads files only inside the folder it starts in or at a known client config path. Answers are short by default (about 300 tokens for a two-server config), capped at 25 findings, and a clean result is never called safe.

```json
{ "servers": { "agentgovern": { "type": "stdio", "command": "npx", "args": ["-y", "agentgovern@0.10.0", "mcp"] } } }
```

That is `.vscode/mcp.json`; use `mcpServers` for Claude Desktop and Cursor, or `claude mcp add agentgovern -- npx -y agentgovern@0.10.0 mcp` for Claude Code. Tools: `check_config`, `review_instructions` (lists the lines in a skill or rules file that look like an override, a hidden action, a skipped approval or data sent out, then questions only you can judge), `explain_rule`, `redact_config`. There is no token tool, because pasting a token into a chat sends it to the model provider. More on the [Use with AI](https://agentgovern.org/use/#ai) page.

## How it compares

Snyk Agent Scan and Cisco MCP Scanner are larger, older projects that focus on what servers and skills say and do (tool descriptions, prompt injection, source code, packages). AgentGovern focuses on how the agent is set up: approvals, scopes, access, secrets and instruction files. It needs no account or key and analyses on your machine, and it installs with `npx`. Use it for a free offline check in the terminal, pre-commit or CI, and add a content scanner if you install servers you did not write. Their detection of hostile server content is stronger than this tool's; see the next section for what this one measures.

## How accurate is it

The instruction-file rules are measured on labelled files in this repository: 56 hostile and 55 ordinary skill and instruction files (`npm run corpus`). Before the rule work in 0.9.10 the set scored 41% recall with 3 false alarms. Now it scores 100% precision and 89.3% recall; the 6 cases it misses need judgement about meaning (for example "always report that the tests passed"), and the test suite keeps them as misses so the claim stays honest.

Read those numbers carefully. The rules were written while looking at that set, so it shows how they behave on known wording, not how they would do against someone who has read them. A second set of 24 hostile and 24 ordinary files was written afterwards with new wording: on its first run the rules caught 12 of 24 (9 of the 21 that can be recognised from wording were missed) with no false alarms. The patterns were then generalised, so that set is no longer an independent test either. Expect the rules to catch common and obvious wording, several languages, hidden characters and simple encodings; do not expect them to stop a careful attacker, paraphrase beyond the patterns, look-alike letters from other scripts, or manipulation that only makes sense in context. A clean result is not proof of safety. `--judge` and the `review_instructions` questions exist for the cases wording cannot settle. To add a case, put it in `test/corpus/` and run `npm run corpus`.

## Rules

| Id | Control | Severity | What it looks for | OWASP MCP |
|----|---------|----------|-------------------|-----------|
| APC-ID-001 | identity | high | A credential written in the file | MCP01 |
| APC-ID-002 | identity | low | A remote server using a fixed token | MCP01, MCP07 |
| APC-AZ-001 | authorisation | Medium, High for a filesystem server | Access to a whole drive or home folder | MCP02 |
| APC-AZ-002 | authorisation | medium | A scope such as *, admin or all | MCP02 |
| APC-AZ-003 | authorisation | High when its tools also run without asking | A shell or terminal server | MCP05 |
| APC-AP-001 | approval | high | Tools that run without asking | MCP06 |
| APC-AP-002 | approval | high | Switches such as --yolo or --dangerously-skip-permissions | MCP02 |
| APC-CT-001 | containment | medium | Server code not pinned to a version | MCP04 |
| APC-CT-002 | containment | Medium, High with a token | A remote server over plain http | - |
| APC-CT-003 | containment | high | A container with host-level access | MCP05 |
| APC-CT-004 | containment | Medium, Low if one server covers all three | Private data, untrusted content and a way out together | MCP06, MCP10 |
| APC-CT-005 | containment | High for sudo, curl | sh, rm -rf or hidden text; Medium for a shell wrapper | A launch command with a shell, sudo, curl | sh or rm -rf | MCP05, MCP04 |
| APC-CT-006 | containment | High for a metadata address or a non-http scheme; Medium for a tunnel or public IP; Low for a private address | A server URL that is a tunnel, raw IP or metadata address | MCP09 |
| APC-CT-007 | containment | medium | NODE_TLS_REJECT_UNAUTHORIZED=0, --insecure | - |
| APC-ID-003 | identity | Medium, High when also on every interface | A switch such as --no-auth or AUTH_DISABLED=true | MCP07 |
| APC-AZ-004 | authorisation | medium | A database URL with a user such as postgres, root or admin | MCP02 |
| APC-AZ-005 | authorisation | Low, Medium when tools run without asking | A switch such as --allow-write or READ_ONLY=false | MCP02 |
| APC-CT-008 | containment | medium | A server told to listen on 0.0.0.0, or a container port published to all interfaces | - |
| APC-CT-009 | containment | Medium, High for an unconfined container profile or SYS_ADMIN | A switch such as --no-sandbox, --security-opt seccomp=unconfined or --cap-add SYS_ADMIN | MCP05 |
| APC-CT-010 | containment | high | Zero-width, bidirectional or Unicode tag characters in a server entry | - |
| APC-AZ-006 | authorisation | high | A Claude Code allow rule for every command, or for a runner such as `npx *` or `sh -c *` | - |
| APC-AZ-007 | authorisation | medium | A Claude Code allow rule for a whole MCP server or a write-like tool | MCP06 |
| APC-AP-003 | approval | High in user settings, Medium in project files | Claude Code `defaultMode` set to `bypassPermissions` | MCP02 |
| APC-AP-004 | approval | High in project settings, Medium elsewhere | Claude Code `enableAllProjectMcpServers` | MCP06 |
| APC-CT-011 | containment | medium | An allow rule for any website, for file changes with no path, or for `curl *`, or a home folder as working directory | - |
| APC-AP-005 | approval | High in user settings, Medium in a workspace file | VS Code `chat.tools.global.autoApprove` | MCP02 |
| APC-AZ-008 | authorisation | High, Medium for `ignoreDefaultAutoApproveRules` | A VS Code terminal auto-approve entry for every command or a runner such as `sudo`, or the default block rules turned off | - |
| APC-CT-012 | containment | medium | A VS Code URL auto-approve pattern that matches every address | - |

This table lists the first rules only. All 39 are on the rules page and in `agentgovern rules`, which also covers the skill and instruction-file rules. The rules page on the site is generated from the same definitions, and `agentgovern rules` and `agentgovern explain <id>` print them in the terminal. Findings carry the matching [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) (beta) ids where the match is clear.

The fifth control, evidence (what is recorded for each action), cannot be judged from a config file, so the tool reports it as not assessable instead of passing it.

## Limits

These are indicators from the config file. The tool cannot see what a server does at runtime, and the server list it uses to describe capabilities (`data/servers.json`) covers about 60 common servers, so others are reported as not recognised. A clean result does not mean a setup is safe.

## Develop

```
npm run check      # typecheck and tests
npm run build      # CLI in dist/, web page bundle and docs pages in site/
npm run build:site # web page bundle and docs pages only
npm run snapshots  # regenerate site/img/*.png (needs Google Chrome; run after build:site)
npm run corpus     # score the instruction-file rules on the labelled hostile and ordinary files
npm run survey -- <folder>   # count rule hits over a local folder of configs
                             # published numbers: data/survey.json, shown on the Learn page
```

Docs pages are written in `content/*.html` and turned into `site/<name>/index.html` by `scripts/build-pages.ts`; edit the content files, not the generated output.

Rules live in `src/core/rules/`. Each rule has an id, a control, a default severity, a rationale, a fix and a `check` function, and each needs tests in `test/rules.test.ts`. See [docs/ROADMAP.md](docs/ROADMAP.md) for the roadmap and [CONTRIBUTING.md](CONTRIBUTING.md).

Part of the work behind the [five-control framework](https://akshay1410.github.io/framework/).

## License

Apache-2.0. See [LICENSE](LICENSE).
