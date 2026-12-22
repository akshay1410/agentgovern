# Changelog

All notable changes. The project is pre-1.0, so rules and output may change between 0.x releases. Dates are all 2026-12-18 up to 0.9.1, because the first nine versions were published on the first day.

## 0.10.0

- New `agentgovern history`: counts the credentials in the session and history files that Claude Code, Codex, Gemini CLI, opencode, Aider and your shell keep on disk. Local files only; it prints kinds and counts, never a value, and changes nothing.
- New `agentgovern blast`: works out from the config what a hijacked agent could reach, how data could leave and what runs without asking, as text, markdown, a Mermaid chart or JSON.
- New `agentgovern vet`: reads a folder, `github:owner/repo` or `npm:package` before you install it, for agent configs, hostile instruction files, install scripts and risky patterns in scripts. It never installs or runs anything. GitHub and npm targets fetch text files and ask first.
- New `agentgovern harden`: prints strict starter settings for Claude Code and Codex, and writes them only where no file exists yet.
- New `agentgovern badge`: an A to F grade from the findings, with an SVG badge drawn locally.

## 0.9.13

- The server list now describes about 60 common servers (databases, clouds, search, chat, design, monitoring and automation tools), up from 27, so fewer read "Not recognised". Each entry's patterns are tested.
- The demo video is 4 MB instead of 10 MB, with the same picture and sound.

## 0.9.12

- A password inside a connection string (for example `postgresql://user:pw@host/db`) in a server's arguments or environment is now flagged by APC-ID-001. It was missed before. `probe` also hides that password when it shows the command.
- `probe` now shows the last line the server wrote to its error output when it exits before answering, so the cause is visible.
- Demo video: captions, a tighter script, and a richer voice and music mix.

## 0.9.10

- The command is called `agentgovern` everywhere: in help, messages, hints and docs. `apc` still exists as a short name for the same program, but nothing tells you to type it any more, because it is not there when you run with `npx`.
- Docs say plainly that `npx` runs it with nothing installed, and that a global install lets you drop the `npx`.

## 0.9.9

- Site: a Connect page with copy-paste setup for VS Code Copilot, Claude Code, Claude Desktop, Cursor, Codex CLI and Gemini CLI, plus CI (GitHub Actions, GitLab, any pipeline, pre-commit), local use and prompts to try.
- Site: the survey is a chart with headline numbers, and the same numbers appear on the home page.
- Site: the Learn, Help and Connect pages have an "On this page" column; headers, cards and tables got a visual pass.
- Web: the Log tab opens a file or takes a dropped file, like the Config tab.

## 0.9.8

- Web: the check page has a Log tab. Paste or drop a JSON-lines log to see what share of records carry each answer, the gaps, and any credentials in it. Nothing leaves the tab. `#logs-example` opens it with a sample.
- The Learn page has a section on what public MCP configs look like: 292 configs, the share each rule fired in. Counts only; the numbers live in `data/survey.json`.
- `apc logs <file|->` checks a JSON-lines (or JSON array) agent or gateway log. It reports how many records say who, which agent, which tool, with what arguments, what was decided, what came back and when, lists the gaps, and flags credentials in the log without printing them. `--format json` and `--fail-on` work as for `apc token`.

## 0.9.7

- The text report starts with a summary line ("10 findings (5 high, 4 medium, 1 low) in 1 file. 39 rules checked.").
- A rule that fires in several places is shown once, with every place listed under it. The web page does the same, one card per rule.
- Each place shows `file:line` and the server. JSON findings gain `line` and `endLine`, and the JSON has a `run` block with totals by severity, control and rule.
- `--output <file>` (`-o`) writes the report to a file.
- `apc ignore <rule> --reason "why"` adds a suppression to `.apc.json`. It needs a reason and accepts `--server`, `--file` and `--until`.
- Windows: tests no longer depend on line endings or path separators (`.gitattributes` forces LF).
- Survey: `npm run collect` gathers public `.mcp.json` files, and `npm run survey` reports the share of files each rule fires in (`--json` for machine output).
- CI: Actions are pinned to commit SHAs, an OpenSSF Scorecard workflow and badge were added, and CI checks exit codes and `--output` against the examples.

## 0.9.6

- Errors and findings show a path you can open, instead of `../../..` chains.
- A warning when `mcpServers`, `servers` or `mcp` exists but is not an object.
- An empty folder now lists the files that were looked for.
- When high findings do not fail the run, a hint explains `--fail-on high`.
- The catalogue recognises 8 more servers: Atlassian, GitLab, Stripe, Supabase, Cloudflare, AWS, Kubernetes and AgentGovern.
- Zed project settings (`.zed/settings.json`) are discovered.
- Community files: code of conduct, PR template, CODEOWNERS, citation file, Dependabot.
- CI runs on Linux, macOS and Windows and smoke-tests the packed tarball. A tagged release creates a GitHub Release.

## 0.9.5

- The repository is now `akshay1410/agentgovern`. Links, the GitHub Action (`uses: akshay1410/agentgovern@v0.9.5`) and the pre-commit repo URL use the new name; the old address redirects.

## 0.9.4

- `--help` works after any command (`apc packages --help`), and `--no-color` is accepted by every command instead of failing with "Unknown option".
- `--judge-timeout <seconds>` for slow local models (default 60).
- A `probe` failure now says to run the command by hand to see its error.
- The Use page explains missing assistant tools and judge timeouts.

## 0.9.3

- `check_config` and `review_instructions` now say which file each finding is in, so a line number or server name can be found.

## 0.9.2

- Added a comparison with Snyk Agent Scan and Cisco MCP Scanner (README and the Learn page).
- More npm keywords and a plainer README opening, so the tool is easier to find.
- Added this changelog.

## 0.9.1

- Privacy wording now says nothing leaves the device unless you opt in (`probe`, `packages`, `--judge`).
- The evidence control is no longer described as tested.
- Home page: a concrete threat line, the `npx` command, a files-and-packages band, and a section on limits.

## 0.9.0

- Instruction and skill file rules measured against a labelled corpus (`npm run corpus`); 39 rules in total.
- `review_instructions` MCP tool.
- `apc packages`: opt-in lookups of published packages against OSV and the registry.
- Optional `--judge` model review of instruction files.

## 0.8.0

- Versioned JSON output with a published schema.
- Pre-commit hook.
- Release workflow with npm provenance (needs a trusted publisher or `NPM_TOKEN` to run).

## 0.7.0

- Scans skill files and instruction files (`AGENTS.md`, `SKILL.md`, rules files).
- Claude Code hooks, Codex, OpenCode, Zed and Amp configs; line-level findings.

## 0.6.x

- `apc probe`: opt-in tool listing and token size, confirmed per server.
- VS Code chat approval settings (APC-AP-005, APC-AZ-008, APC-CT-012).
- `apc fix`: prints the exact change for each finding and never edits a file.

## 0.5.0

- Claude Code permission files: allow rules, permission mode, project MCP approval.
- `apc lock` and `apc verify`.
- Baseline file, JUnit and GitLab Code Quality output.

## 0.4.0

- Renamed to AgentGovern (the old package `agent-permissions-check` is deprecated).
- `apc mcp`: serve the checks to AI clients over MCP, read-only.

## 0.3.0 and earlier

- `apc serve`: the web check from the npm package.
- More rules, OWASP MCP mapping, SARIF output, GitHub Action, `.apc.json`, `apc redact`.
- Token check, CLI, rules and browser report.
