import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { compareLock, makeLock, parseLock } from './core/lock';
import pkg from '../package.json';
import { addSuppression, applyConfig, EMPTY_CONFIG, parseApcConfig, type ApcConfig } from './core/config';
import { meetsThreshold, scan, SEVERITY_RANK, summariseControls } from './core/engine';
import { findRule, formatRuleExplain, formatRuleList } from './core/explain';
import { formatFixes, formatFixesJson, suggestFixes } from './core/fixes';
import { parseConfig } from './core/parse';
import { withLocations } from './core/group';
import { formatJson, formatMarkdown, formatText } from './core/report';
import { applyBaseline, formatGitlab, formatJunit, makeBaseline, parseBaseline } from './core/ci-formats';
import { redactConfig } from './core/redact';
import { formatSarif } from './core/sarif';
import { formatLogsJson, formatLogsText, inspectLogs, logsMeetThreshold } from './core/logs';
import { formatTokenJson, formatTokenText, inspectToken, tokenMeetsThreshold } from './core/token';
import type { ConfigFile, ScanResult, Severity } from './core/types';
import { isUserScopePath, resolveTargets, userFiles } from './discover';
import { runMcp } from './mcp';
import { createLocalServer, listenLocal } from './serve';
import { cannotProbe, describeAction, formatProbe, probeServer, type ProbeResult } from './probe';
import { judgeEndpoint, judgeFiles, judgeable } from './judge';
import { checkPackage, describeLookup, formatPackages, HOSTS, packageRef, worstSeverity, type PackageResult } from './packages';
import { createInterface } from 'node:readline/promises';
import { formatHistory, historySources, scanHistory } from './history';
import { blastMarkdown, blastMermaid, blastRadius, formatBlast } from './core/blast';
import { badgeSvg, gradeFindings } from './core/grade';
import { HARDEN_NOTES, hardenFiles, type HardenAgent } from './core/harden';
import { describeTarget, fetchGithub, fetchNpm, formatVet, hostsFor, parseVetTarget, readLocal, vetCollected, type Collected } from './vet';

const HELP = `AgentGovern ${pkg.version} (alias: apc)
Check MCP and agent config files against five governance controls.
Everything runs on your machine. Nothing is sent anywhere, except by probe and packages, which you must ask for and which ask first.
Run it with nothing installed: npx agentgovern. Installed globally, drop the npx.

Usage
  agentgovern [paths...] [options]
  agentgovern logs [-|file] [options]
  agentgovern token [-|file] [options]
  agentgovern rules                 List every rule
  agentgovern explain <rule-id>     Why a rule exists and how to fix it
  agentgovern ignore <rule> --reason "why" [--server <name>] [--file <path>] [--until <date>]
                                    Accept a reviewed finding in .apc.json, with a reason
  agentgovern init [--ci]           Create a starter .apc.json (and a GitHub workflow with --ci)
  agentgovern redact [-|file]       Print a config with credentials replaced; review before sharing
  agentgovern serve [--port N] [--no-open]
                                    Open the web check on this machine (127.0.0.1 only)
  agentgovern fix [paths] [--user] [--format text|json]
                                    Print the exact change for each finding, as before and after lines.
                                    Never edits a file.
  agentgovern probe [paths] [--user] [--server name] [--yes] [--timeout seconds] [--format text|json]
                                    Opt in: start or contact each MCP server (after you confirm it) and
                                    list its tools and their size in tokens. Never calls a tool or a model.
  agentgovern packages [paths] [--user] [--yes] [--fail-on high|medium|low|none] [--format text|json]
                                    Opt in: look up the npm and Python packages your MCP servers launch
                                    with in public records (OSV for known vulnerabilities and reported
                                    malicious packages, the registry for install scripts and deprecation).
                                    Sends only package names and versions. Never installs or runs anything.
  agentgovern lock [paths] [--user]   Save a hash of every server's launch command and every
                                    permission list to apc.lock.json
  agentgovern verify [paths] [--user] Exit 1 if any of them changed, was added or was removed
                                    since the lock was written (reads files only, runs nothing)
  agentgovern history [--path dir] [--format text|json] [--fail-on high|medium|none]
                                    Look for credentials in the session and history files that
                                    Claude Code, Codex, Gemini CLI, opencode, Aider and your shell keep.
                                    Reads local files only. Never prints a value. Changes nothing.
  agentgovern blast [paths] [--user] [--format text|markdown|mermaid|json]
                                    If this setup is hijacked: what the agent could reach and send out,
                                    as a story and a graph. A worst case from the config, not a test.
  agentgovern vet <github:owner/repo | npm:package[@version] | path> [--yes] [--fail-on high|medium|none]
                                    Read a project or package before you install it: agent configs,
                                    instructions, install scripts and risky patterns in scripts. A path
                                    is read offline. github: and npm: fetch files after you confirm,
                                    from api.github.com, raw.githubusercontent.com or registry.npmjs.org.
                                    Nothing is installed or run. Exit 1 on a high finding by default.
  agentgovern harden [--agent claude|codex|all] [--write]
                                    Print a strict starting config for Claude Code and Codex. --write
                                    creates a file only if it does not exist yet.
  agentgovern badge [paths] [--user] [-o file.svg] [--format text|svg|json]
                                    Grade the config files A to F and make a badge. Drawn locally.
                                    The grade is config hygiene, not a safety certificate.
  agentgovern mcp                   Serve the checks to an AI client (VS Code, Claude, Cursor) over MCP.
                                    Read-only, no network, never calls a model. See agentgovern.org/connect.

  With no path, checks the current directory for MCP configs (.mcp.json,
  .cursor/mcp.json, .vscode/mcp.json, .gemini/settings.json, .codex/config.toml,
  opencode.json, .kiro, .amazonq and .roo), agent settings, and the skills and
  instruction files agents read (SKILL.md, AGENTS.md, CLAUDE.md, rules, prompts
  and commands). A path can be a file or a directory.

Options
  --user              Also check config files, skills and commands in your home
                      folder (Claude Desktop, Claude Code, Codex, Cursor, Windsurf,
                      Gemini CLI, OpenCode, Copilot CLI, Zed, VS Code, Cline, Kiro,
                      Amazon Q)
  --format <text|json|markdown|sarif|junit|gitlab>
                      Output format (default: text). sarif is for GitHub code
                      scanning, junit for Jenkins, Azure Pipelines and CircleCI,
                      gitlab for the GitLab Code Quality report.
  --write-baseline <file>
                      Save the current findings as a baseline and exit 0.
  -o, --output <file> Write the report to a file instead of the terminal.
  --baseline <file>   Report only findings that are not in the baseline.
  --ignore <ids>      Hide these rules, comma separated (for example APC-CT-001)
  --config <file>     Read settings from this file (default: .apc.json if present)
  --no-config         Do not read .apc.json
  --verbose           Include the reasoning and a reference link for each finding
  --fail-on <high|medium|low|none>
                      Exit with code 1 if a finding is at least this severe
                      (default: the file's failOn, else none)
  --judge             Opt in: ask a model you choose to read the skill and instruction
                      files and point at lines that look like steering (rule APC-AP-008).
                      It only adds findings, and a clean answer is not evidence of safety.
                      Sends the text of those files with credential lines removed.
  --judge-url <url>   OpenAI-compatible endpoint (default: APC_JUDGE_URL, else Ollama on
                      this machine, http://127.0.0.1:11434/v1). A model on another host
                      needs https:// and your confirmation, or --yes.
  --judge-model <id>  Model to ask (or APC_JUDGE_MODEL). Set a key in APC_JUDGE_API_KEY.
  --judge-timeout <s> Seconds to wait for the model per file (default 60). Raise it for a slow local model.
                      A model that thinks first (Qwen 3, gpt-oss) answers far faster with
                      APC_JUDGE_REASONING_EFFORT=none.
  --yes               Approve a --judge request to a host that is not this machine
  --no-color          Turn off colors
  -h, --help          Show this help
  -v, --version       Show the version

Token check
  agentgovern logs <file|->         Check how complete an agent or gateway log is (JSON lines):
                      who, agent, tool, arguments, decision, result, time
  agentgovern token - Read a JWT access token from standard input and report who it is
                      for, who is acting, audience, scopes and lifetime. Reads the claims
                      only: no signature check, no network, the token is never printed.
  agentgovern token <file>          Read the token from a file
  Pipe or redirect the token. Do not paste it as an argument, because shell history keeps it.
  Options: --format <text|json>, --fail-on <high|medium|low|none>

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or file error

A finding that looks wrong, or a risk that was missed: https://github.com/akshay1410/agentgovern/issues/new/choose`;

function fail(message: string): never {
  process.stderr.write(`agentgovern: ${message}\n`);
  process.exit(2);
}

function runLogs(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'none' },
      },
    });
  } catch (err) {
    fail(`${(err as Error).message}\n\n${HELP}`);
  }
  const { values, positionals } = parsed;
  if (values.format !== 'text' && values.format !== 'json') fail('--format must be "text" or "json".');
  const failOn = values['fail-on'];
  if (!['high', 'medium', 'low', 'none'].includes(failOn as string)) fail('--fail-on must be high, medium, low or none.');
  if (positionals.length !== 1) fail('give "-" to read JSON lines from standard input, or a file name.');
  const source = positionals[0] as string;
  let text: string;
  try {
    text = readFileSync(source === '-' ? 0 : source, 'utf8');
  } catch (err) {
    return fail(`could not read ${source === '-' ? 'standard input' : source}: ${(err as Error).message}`);
  }
  const report = inspectLogs(text);
  process.stdout.write(`${values.format === 'json' ? formatLogsJson(report) : formatLogsText(report)}\n`);
  if (logsMeetThreshold(report, failOn as Severity | 'none')) process.exit(1);
}

function runToken(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'none' },
        'no-color': { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    fail(`${(err as Error).message}\n\n${HELP}`);
  }
  const { values, positionals } = parsed;
  if (values.format !== 'text' && values.format !== 'json') fail('--format must be "text" or "json".');
  const failOn = values['fail-on'];
  if (!['high', 'medium', 'low', 'none'].includes(failOn as string)) {
    fail('--fail-on must be high, medium, low or none.');
  }
  if (positionals.length !== 1) {
    fail('give "-" to read the token from standard input, or a file name. Do not pass the token itself.');
  }
  const source = positionals[0] as string;
  if (source.split('.').length === 3 && source.length > 40) {
    fail('that looks like a token on the command line, which shell history would keep. Use: pbpaste | agentgovern token -');
  }
  let text: string;
  try {
    text = readFileSync(source === '-' ? 0 : source, 'utf8');
  } catch (err) {
    fail(`could not read ${source === '-' ? 'standard input' : source}: ${(err as Error).message}`);
  }
  const report = inspectToken(text);
  process.stdout.write(`${values.format === 'json' ? formatTokenJson(report) : formatTokenText(report)}\n`);
  if (tokenMeetsThreshold(report, failOn as Severity | 'none')) process.exit(1);
}

const STARTER_CONFIG = `{
  // Settings for apc. Delete what you do not need.
  // "failOn": "high",
  "ignore": [],
  "severity": {},
  "suppress": [
    // Hide one finding on purpose, and say why. "until" makes it expire.
    // { "rule": "APC-CT-004", "server": "github", "reason": "Read-only token, reviewed", "until": "2027-06-30" }
  ]
}
`;

const STARTER_WORKFLOW = `name: MCP config check
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  apc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: akshay1410/agentgovern@v0.9.5
        with:
          path: .
          fail-on: high
`;

function writeIfAbsent(path: string, content: string): void {
  const abs = resolve(process.cwd(), path);
  if (existsSync(abs)) {
    process.stdout.write(`kept     ${path} (already exists)\n`);
    return;
  }
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
  process.stdout.write(`created  ${path}\n`);
}

function findSiteDir(): string | undefined {
  const here = dirname(fileURLToPath(import.meta.url));
  return [join(here, 'site'), join(here, '..', 'site')].find((dir) => existsSync(join(dir, 'check', 'index.html')) && existsSync(join(dir, 'app.js')));
}

function openBrowser(url: string): void {
  const [cmd, args]: [string, string[]] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : ['xdg-open', [url]];
  try {
    const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
    child.on('error', () => undefined);
    child.unref();
  } catch {
    // The address is printed, so opening is a convenience only.
  }
}

async function runServe(args: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      options: { port: { type: 'string', default: '8080' }, 'no-open': { type: 'boolean', default: false } },
    });
  } catch (err) {
    return fail(`${(err as Error).message}\n\nUsage: agentgovern serve [--port N] [--no-open]`);
  }
  const port = Number(parsed.values.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) return fail('--port must be a number from 0 to 65535.');
  const root = findSiteDir();
  if (!root) return fail('the web page is not part of this install. Reinstall: npm install -g agentgovern');
  const server = createLocalServer(root);
  let bound: number;
  try {
    bound = await listenLocal(server, port);
  } catch (err) {
    return fail(`could not start the server: ${(err as Error).message}`);
  }
  const url = `http://localhost:${bound}/check/`;
  process.stdout.write(`Web check running at ${url}\nIt listens on this machine only and sends nothing anywhere. Press Ctrl+C to stop.\n`);
  if (!parsed.values['no-open']) openBrowser(url);
}

const NO_FILES =
  'no config files found. Pass a path to a config file, or a folder that has one of: .mcp.json, .vscode/mcp.json, .cursor/mcp.json, .claude/settings.json, .codex/config.toml, .gemini/settings.json, AGENTS.md. Use --user to check your home folder.';

function shownPath(cwd: string, abs: string): string {
  const rel = relative(cwd, abs);
  if (rel !== '' && !rel.startsWith('..')) return rel;
  const home = homedir();
  return abs === home || abs.startsWith(`${home}/`) ? `~${abs.slice(home.length)}` : abs;
}

const SUBCOMMANDS = ['probe', 'packages', 'fix', 'lock', 'verify', 'token', 'serve', 'rules', 'explain', 'redact', 'init', 'ignore', 'logs', 'history', 'blast', 'vet', 'harden', 'badge'];

function useColor(noColorFlag: boolean): boolean {
  return !noColorFlag && !process.env.NO_COLOR && Boolean(process.stdout.isTTY);
}

function loadConfig(explicit: string | undefined, disabled: boolean): ApcConfig {
  if (disabled) return EMPTY_CONFIG;
  const path = resolve(process.cwd(), explicit ?? '.apc.json');
  if (!existsSync(path)) {
    if (explicit) fail(`config file not found: ${explicit}`);
    return EMPTY_CONFIG;
  }
  try {
    return parseApcConfig(readFileSync(path, 'utf8'));
  } catch (err) {
    return fail(`${shownPath(process.cwd(), path)}: ${(err as Error).message}`);
  }
}

function runLock(mode: 'lock' | 'verify', args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: { user: { type: 'boolean', default: false }, file: { type: 'string', default: 'apc.lock.json' } },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail(NO_FILES);
  const files: ConfigFile[] = [];
  for (const abs of targets.files) {
    const shown = shownPath(cwd, abs);
    const path = shown.startsWith('..') ? abs : shown;
    try {
      files.push(parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) }));
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }
  const current = makeLock(files);
  const lockPath = resolve(cwd, parsed.values.file as string);
  if (mode === 'lock') {
    writeFileSync(lockPath, `${JSON.stringify(current, null, 2)}\n`);
    process.stderr.write(`agentgovern: locked ${Object.keys(current.entries).length} entries in ${shownPath(cwd, lockPath)}\n`);
    return;
  }
  let lock;
  try {
    lock = parseLock(readFileSync(lockPath, 'utf8'));
  } catch (err) {
    return fail(`could not read the lock file ${parsed.values.file}: ${(err as Error).message}. Run "agentgovern lock" first.`);
  }
  const diff = compareLock(lock, current);
  const total = diff.changed.length + diff.added.length + diff.removed.length;
  if (total === 0) {
    process.stdout.write(`agentgovern: ${Object.keys(current.entries).length} entries match the lock.\n`);
    return;
  }
  for (const k of diff.changed) process.stdout.write(`changed  ${k}\n`);
  for (const k of diff.added) process.stdout.write(`added    ${k}\n`);
  for (const k of diff.removed) process.stdout.write(`removed  ${k}\n`);
  process.stdout.write('\nReview the change, then run "agentgovern lock" to accept it.\n');
  process.exitCode = 1;
}

function runFix(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
        config: { type: 'string' },
        'no-config': { type: 'boolean', default: false },
        'no-color': { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail(NO_FILES);
  const files: ConfigFile[] = [];
  for (const abs of targets.files) {
    const shown = shownPath(cwd, abs);
    const path = shown.startsWith('..') ? abs : shown;
    try {
      files.push(parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) }));
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }
  const result = applyConfig(scan(files), loadConfig(parsed.values.config, parsed.values['no-config']), []);
  const fixes = suggestFixes(result);
  process.stdout.write(`${parsed.values.format === 'json' ? formatFixesJson(fixes) : formatFixes(fixes, useColor(parsed.values['no-color']))}\n`);
}

async function runProbe(args: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        yes: { type: 'boolean', default: false },
        server: { type: 'string', multiple: true },
        timeout: { type: 'string', default: '20' },
        format: { type: 'string', default: 'text' },
        'no-color': { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const seconds = Number(parsed.values.timeout);
  if (!Number.isFinite(seconds) || seconds < 1 || seconds > 300) return fail('--timeout must be between 1 and 300 seconds.');
  const interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY);
  if (!parsed.values.yes && !interactive) return fail('probe starts servers, so it asks first. Run it in a terminal, or pass --yes to approve every server.');
  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail(NO_FILES);
  const only = parsed.values.server ?? [];
  const results: ProbeResult[] = [];
  const skipped: { file: string; server: string; reason: string }[] = [];
  const rl = parsed.values.yes ? undefined : createInterface({ input: process.stdin, output: process.stderr });
  try {
    for (const abs of targets.files) {
      const shown = shownPath(cwd, abs);
      const path = shown.startsWith('..') ? abs : shown;
      let file: ConfigFile;
      try {
        file = parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) });
      } catch (err) {
        fail(`could not read ${shown}: ${(err as Error).message}`);
      }
      for (const server of file.servers) {
        if (only.length > 0 && !only.includes(server.name)) continue;
        const reason = cannotProbe(server);
        if (reason) {
          skipped.push({ file: path, server: server.name, reason });
          continue;
        }
        if (rl) {
          const answer = (await rl.question(`${path}: ${server.name}\n  This will ${describeAction(server)}.\n  Run it? [y/N] `)).trim().toLowerCase();
          if (answer !== 'y' && answer !== 'yes') {
            skipped.push({ file: path, server: server.name, reason: 'not approved' });
            continue;
          }
        }
        results.push(await probeServer(path, server, { cwd, timeoutMs: seconds * 1000, version: pkg.version }));
      }
    }
  } finally {
    rl?.close();
  }
  if (parsed.values.format === 'json') {
    process.stdout.write(`${JSON.stringify({ results, skipped }, null, 2)}\n`);
    return;
  }
  process.stdout.write(`${results.length + skipped.length === 0 ? 'No servers to probe.' : formatProbe(results, skipped)}\n`);
}

async function runPackages(args: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        yes: { type: 'boolean', default: false },
        timeout: { type: 'string', default: '10' },
        'fail-on': { type: 'string', default: 'none' },
        format: { type: 'string', default: 'text' },
        'no-color': { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const failOn = parsed.values['fail-on'] as string;
  if (!['high', 'medium', 'low', 'none'].includes(failOn)) return fail('--fail-on must be high, medium, low or none.');
  const seconds = Number(parsed.values.timeout);
  if (!Number.isFinite(seconds) || seconds < 1 || seconds > 120) return fail('--timeout must be between 1 and 120 seconds.');
  const interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY);
  if (!parsed.values.yes && !interactive) return fail('packages contacts public registries, so it asks first. Run it in a terminal, or pass --yes.');

  const cwd = process.cwd();
  const targets = resolveTargets(parsed.positionals, { user: parsed.values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail(NO_FILES);

  const wanted: { file: string; server: string; ref: NonNullable<ReturnType<typeof packageRef>> }[] = [];
  const skipped: { file: string; server: string; reason: string }[] = [];
  for (const abs of targets.files) {
    const shown = shownPath(cwd, abs);
    const path = shown.startsWith('..') ? abs : shown;
    let file: ConfigFile;
    try {
      file = parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) });
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
    for (const server of file.servers) {
      const ref = packageRef(server);
      if (ref) wanted.push({ file: path, server: server.name, ref });
      else if (server.command) skipped.push({ file: path, server: server.name, reason: 'not an npm or Python package from a public registry' });
    }
  }
  if (wanted.length === 0) {
    process.stdout.write(`${parsed.values.format === 'json' ? JSON.stringify({ results: [], skipped }, null, 2) : 'No npm or Python packages to look up.'}\n`);
    return;
  }

  if (!parsed.values.yes) {
    const unique = [...new Set(wanted.map((w) => describeLookup(w.ref)))];
    process.stderr.write(`This will send these package names and versions to ${HOSTS.npm}, ${HOSTS.PyPI} and ${HOSTS.osv}:\n${unique.map((u) => `  ${u}`).join('\n')}\nNothing else is sent: no config, paths or keys. Nothing is installed or run.\n`);
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    try {
      const answer = (await rl.question('Look them up? [y/N] ')).trim().toLowerCase();
      if (answer !== 'y' && answer !== 'yes') return fail('not approved, nothing was sent.');
    } finally {
      rl.close();
    }
  }

  const cache = new Map<string, Awaited<ReturnType<typeof checkPackage>>>();
  const results: PackageResult[] = [];
  for (const w of wanted) {
    const key = describeLookup(w.ref);
    let got = cache.get(key);
    if (!got) {
      got = await checkPackage(w.ref, { fetch: (url, init) => fetch(url, init), timeoutMs: seconds * 1000 });
      cache.set(key, got);
    }
    results.push({ file: w.file, server: w.server, ecosystem: w.ref.ecosystem, name: w.ref.name, requested: w.ref.requested, ...got });
  }
  if (parsed.values.format === 'json') process.stdout.write(`${JSON.stringify({ results, skipped }, null, 2)}\n`);
  else process.stdout.write(`${formatPackages(results, skipped)}\n`);
  const worst = worstSeverity(results);
  const rank = ['high', 'medium', 'low'];
  if (failOn !== 'none' && worst && rank.indexOf(worst) !== -1 && rank.indexOf(worst) <= rank.indexOf(failOn)) process.exitCode = 1;
}

function loadScanned(positionals: string[], user: boolean): ScanResult {
  const cwd = process.cwd();
  const targets = resolveTargets(positionals, { user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) fail(NO_FILES);
  const files: ConfigFile[] = [];
  for (const abs of targets.files) {
    const shown = shownPath(cwd, abs);
    const path = shown.startsWith('..') ? abs : shown;
    try {
      files.push(parseConfig(path, readFileSync(abs, 'utf8'), { user: isUserScopePath(abs) }));
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }
  return applyConfig(scan(files), loadConfig(undefined, false), []);
}

function runHistory(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: false,
      options: {
        home: { type: 'string' },
        path: { type: 'string', multiple: true },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'none' },
        'no-color': { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const failOn = parsed.values['fail-on'] as string;
  if (!['high', 'medium', 'low', 'none'].includes(failOn)) return fail('--fail-on must be high, medium, low or none.');
  const home = parsed.values.home ? resolve(parsed.values.home) : homedir();
  const sources = historySources(home);
  for (const p of parsed.values.path ?? []) sources.push({ id: 'extra', label: 'Extra path', paths: [resolve(p)], anyExtension: true });
  const report = scanHistory(sources);
  if (parsed.values.format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatHistory(report, { home, color: useColor(parsed.values['no-color']) })}\n`);
  }
  if (failOn === 'none' || report.severity === 'none') return;
  if (failOn === 'high' ? report.severity === 'high' : true) process.exitCode = 1;
}

function runBlast(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  const format = parsed.values.format;
  if (!['text', 'markdown', 'mermaid', 'json'].includes(format as string)) return fail('--format must be text, markdown, mermaid or json.');
  const report = blastRadius(loadScanned(parsed.positionals, parsed.values.user));
  if (format === 'json') process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else if (format === 'mermaid') process.stdout.write(`${blastMermaid(report)}\n`);
  else if (format === 'markdown') process.stdout.write(blastMarkdown(report));
  else process.stdout.write(`${formatBlast(report)}\n`);
}

async function runVet(args: string[]): Promise<void> {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        yes: { type: 'boolean', default: false },
        timeout: { type: 'string', default: '20' },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string', default: 'high' },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  if (parsed.values.format !== 'text' && parsed.values.format !== 'json') return fail('--format must be "text" or "json".');
  const failOn = parsed.values['fail-on'] as string;
  if (!['high', 'medium', 'none'].includes(failOn)) return fail('--fail-on must be high, medium or none.');
  const seconds = Number(parsed.values.timeout);
  if (!Number.isFinite(seconds) || seconds < 1 || seconds > 120) return fail('--timeout must be between 1 and 120 seconds.');
  const spec = parsed.positionals[0];
  if (!spec || parsed.positionals.length > 1) return fail('usage: agentgovern vet <github:owner/repo | npm:package[@version] | path>');
  const cwd = process.cwd();
  let target;
  try {
    target = parseVetTarget(spec, (p) => existsSync(resolve(cwd, p)));
  } catch (err) {
    return fail((err as Error).message);
  }
  let collected: Collected;
  let singleFile = false;
  if (target.kind === 'local') {
    try {
      singleFile = statSync(resolve(cwd, target.path)).isFile();
      collected = readLocal(target.path, cwd);
    } catch (err) {
      return fail((err as Error).message);
    }
  } else {
    const interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY);
    if (!parsed.values.yes && !interactive) return fail('vet fetches files from the internet, so it asks first. Run it in a terminal, or pass --yes.');
    if (!parsed.values.yes) {
      process.stderr.write(`This will read files of ${describeTarget(target)} from ${hostsFor(target).join(' and ')}.\nNothing from this machine is sent except the request itself. Nothing is installed or run.\n`);
      const rl = createInterface({ input: process.stdin, output: process.stderr });
      try {
        const answer = (await rl.question('Fetch it? [y/N] ')).trim().toLowerCase();
        if (answer !== 'y' && answer !== 'yes') return fail('not approved, nothing was fetched.');
      } finally {
        rl.close();
      }
    }
    const fetchFn = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => fetch(url, init);
    try {
      collected = target.kind === 'github' ? await fetchGithub(target, fetchFn, seconds * 1000) : await fetchNpm(target, fetchFn, seconds * 1000);
    } catch (err) {
      return fail((err as Error).message);
    }
  }
  if (collected.files.length === 0) return fail('no readable text files found, so there is nothing to vet.');
  const result = vetCollected(describeTarget(target), collected, { singleFile });
  if (parsed.values.format === 'json') process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  else process.stdout.write(`${formatVet(result)}\n`);
  const sev = [...result.findings.map((f) => f.severity), ...result.extras.map((e) => e.severity)];
  if (failOn !== 'none' && (sev.includes('high') || (failOn === 'medium' && sev.includes('medium')))) process.exitCode = 1;
}

function runHarden(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: false,
      options: {
        agent: { type: 'string', default: 'all' },
        write: { type: 'boolean', default: false },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  const agent = parsed.values.agent as string;
  if (!['claude', 'codex', 'all'].includes(agent)) return fail('--agent must be claude, codex or all.');
  const files = hardenFiles(agent === 'all' ? ['claude', 'codex'] : [agent as HardenAgent]);
  if (!parsed.values.write) {
    if (files.length === 1 && files[0]) {
      process.stderr.write(`agentgovern: ${files[0].path}: ${files[0].summary}\n`);
      process.stdout.write(files[0].content);
    } else {
      for (const f of files) process.stdout.write(`# ${f.path}: ${f.summary}\n${f.content}\n`);
    }
    for (const n of HARDEN_NOTES) process.stderr.write(`agentgovern: ${n}\n`);
    process.stderr.write('agentgovern: nothing was written. Add --write to create the files that do not exist yet.\n');
    return;
  }
  let refused = 0;
  for (const f of files) {
    const dest = resolve(process.cwd(), f.path);
    if (existsSync(dest)) {
      refused += 1;
      process.stderr.write(`agentgovern: ${f.path} already exists, so it was not changed. Print the starter with: agentgovern harden --agent ${f.agent}, and merge it by hand.\n`);
      continue;
    }
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, f.content);
    process.stdout.write(`agentgovern: wrote ${f.path}\n`);
  }
  for (const n of HARDEN_NOTES) process.stderr.write(`agentgovern: ${n}\n`);
  if (refused > 0) process.exitCode = 1;
}

function runBadge(args: string[]): void {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        output: { type: 'string', short: 'o' },
        format: { type: 'string', default: 'text' },
      },
    });
  } catch (err) {
    return fail((err as Error).message);
  }
  const format = parsed.values.format;
  if (!['text', 'svg', 'json'].includes(format as string)) return fail('--format must be text, svg or json.');
  const result = loadScanned(parsed.positionals, parsed.values.user);
  const grade = gradeFindings(result.findings);
  const fileCount = result.files.length;
  if (parsed.values.output) {
    try {
      mkdirSync(dirname(resolve(parsed.values.output)), { recursive: true });
      writeFileSync(parsed.values.output, `${badgeSvg(grade)}\n`);
    } catch (err) {
      return fail(`could not write ${parsed.values.output}: ${(err as Error).message}`);
    }
  }
  if (format === 'svg') {
    process.stdout.write(`${badgeSvg(grade)}\n`);
    return;
  }
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify({ ...grade, files: fileCount }, null, 2)}\n`);
    return;
  }
  process.stdout.write(`Agent config grade: ${grade.grade} (${grade.score}/100): ${grade.high} high, ${grade.medium} medium, ${grade.low} low, in ${fileCount} file${fileCount === 1 ? '' : 's'} read.\n`);
  process.stdout.write('This grades the config files read. It says nothing about the servers\' code, the model or how you use them.\n');
  if (parsed.values.output) {
    process.stdout.write(`Wrote ${parsed.values.output}. Embed it in a README:\n  ![Agent config grade](${parsed.values.output})\nThe badge is a picture of today's result. Regenerate it in CI to keep it true.\n`);
  } else {
    process.stdout.write('Make a badge: agentgovern badge -o agentgovern-badge.svg\n');
  }
}

async function runJudge(files: ConfigFile[], scanned: ScanResult, opt: { url: string; model: string | undefined; yes: boolean; timeoutMs: number }): Promise<ScanResult> {
  if (!opt.model) return fail('--judge needs a model: pass --judge-model <id> or set APC_JUDGE_MODEL.');
  let endpoint;
  try {
    endpoint = judgeEndpoint(opt.url);
  } catch (err) {
    return fail((err as Error).message);
  }
  const sending = judgeable(files);
  if (sending.length === 0) {
    process.stderr.write('agentgovern: --judge found no skill or instruction files to read.\n');
    return scanned;
  }
  if (!endpoint.loopback && !opt.yes) {
    if (!(process.stdin.isTTY && process.stderr.isTTY)) return fail(`--judge would send instruction text to ${endpoint.host}, so it asks first. Run it in a terminal, or pass --yes.`);
    process.stderr.write(`This will send the text of ${sending.length} instruction file${sending.length === 1 ? '' : 's'} (credential lines removed) to ${endpoint.host}:\n${sending.map((f) => `  ${f.path}`).join('\n')}\n`);
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    try {
      const answer = (await rl.question('Send it? [y/N] ')).trim().toLowerCase();
      if (answer !== 'y' && answer !== 'yes') return fail('not approved, nothing was sent.');
    } finally {
      rl.close();
    }
  } else if (endpoint.loopback) {
    process.stderr.write(`agentgovern: --judge is sending instruction text to ${endpoint.host}, a model on this machine.\n`);
  }
  const effortRaw = process.env.APC_JUDGE_REASONING_EFFORT;
  const effort = (['none', 'minimal', 'low', 'medium', 'high'] as const).find((e) => e === effortRaw);
  if (effortRaw && !effort) return fail('APC_JUDGE_REASONING_EFFORT must be none, minimal, low, medium or high.');
  const outcome = await judgeFiles(files, scanned.findings, {
    url: opt.url,
    model: opt.model,
    timeoutMs: opt.timeoutMs,
    ...(process.env.APC_JUDGE_API_KEY ? { apiKey: process.env.APC_JUDGE_API_KEY } : {}),
    ...(effort ? { reasoningEffort: effort } : {}),
    fetch: (url, init) => fetch(url, init),
  });
  for (const e of outcome.errors) process.stderr.write(`agentgovern: model review of ${e.file} failed: ${e.reason}\n`);
  process.stderr.write(
    `agentgovern: model review read ${outcome.filesSent} file${outcome.filesSent === 1 ? '' : 's'}, left out ${outcome.linesRemoved} credential line${outcome.linesRemoved === 1 ? '' : 's'}, added ${outcome.findings.length} finding${outcome.findings.length === 1 ? '' : 's'}. A model can be wrong or be steered by the file: an unflagged file is not shown to be safe.\n`,
  );
  const findings = [...scanned.findings, ...outcome.findings].sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.file.localeCompare(b.file) || a.ruleId.localeCompare(b.ruleId),
  );
  return { ...scanned, findings, controls: summariseControls(findings, files) };
}

async function main(): Promise<void> {
  const sub = process.argv[2];
  if (sub && SUBCOMMANDS.includes(sub) && process.argv.slice(3).some((a) => a === '-h' || a === '--help')) {
    process.stdout.write(`${HELP}\n`);
    return;
  }
  if (sub === 'probe') {
    void runProbe(process.argv.slice(3)).catch((err: Error) => fail(err.message));
    return;
  }
  if (sub === 'packages') {
    void runPackages(process.argv.slice(3)).catch((err: Error) => fail(err.message));
    return;
  }
  if (sub === 'fix') {
    runFix(process.argv.slice(3));
    return;
  }
  if (sub === 'lock' || sub === 'verify') {
    runLock(sub, process.argv.slice(3));
    return;
  }
  if (sub === 'logs') {
    runLogs(process.argv.slice(3));
    return;
  }
  if (sub === 'history') {
    runHistory(process.argv.slice(3));
    return;
  }
  if (sub === 'blast') {
    runBlast(process.argv.slice(3));
    return;
  }
  if (sub === 'vet') {
    void runVet(process.argv.slice(3)).catch((err: Error) => fail(err.message));
    return;
  }
  if (sub === 'harden') {
    runHarden(process.argv.slice(3));
    return;
  }
  if (sub === 'badge') {
    runBadge(process.argv.slice(3));
    return;
  }
  if (sub === 'token') {
    runToken(process.argv.slice(3));
    return;
  }
  if (sub === 'serve') {
    void runServe(process.argv.slice(3));
    return;
  }
  if (sub === 'mcp') {
    if (process.stdin.isTTY) {
      process.stderr.write('agentgovern mcp speaks MCP over standard input and output. Add it to an AI client instead of running it by hand: npx agentgovern mcp\n');
    }
    void runMcp(process.stdin, process.stdout, { cwd: process.cwd(), userFiles });
    return;
  }
  if (sub === 'rules') {
    process.stdout.write(`${formatRuleList(useColor(process.argv.includes('--no-color')))}\n`);
    return;
  }
  if (sub === 'explain') {
    const id = process.argv[3];
    if (!id) fail('give a rule id, for example: agentgovern explain APC-CT-004. Run "agentgovern rules" to list them.');
    const rule = findRule(id);
    if (!rule) fail(`no rule named ${id}. Run "agentgovern rules" to list them.`);
    process.stdout.write(`${formatRuleExplain(rule, useColor(process.argv.includes('--no-color')))}\n`);
    return;
  }
  if (sub === 'redact') {
    const source = process.argv[3] ?? '-';
    let text: string;
    try {
      text = readFileSync(source === '-' ? 0 : source, 'utf8');
    } catch (err) {
      return fail(`could not read ${source === '-' ? 'standard input' : source}: ${(err as Error).message}`);
    }
    try {
      const out = redactConfig(text);
      process.stdout.write(`${out.text}\n`);
      process.stderr.write(`agentgovern: ${out.count} value${out.count === 1 ? '' : 's'} replaced. Comments are not kept.\n`);
    } catch (err) {
      fail(`not a config the tool can read: ${(err as Error).message}`);
    }
    return;
  }
  if (sub === 'ignore') {
    let args;
    try {
      args = parseArgs({
        args: process.argv.slice(3),
        allowPositionals: true,
        options: {
          server: { type: 'string' },
          file: { type: 'string' },
          reason: { type: 'string' },
          until: { type: 'string' },
          config: { type: 'string', default: '.apc.json' },
        },
      });
    } catch (err) {
      return fail((err as Error).message);
    }
    const rule = args.positionals[0];
    if (!rule) return fail('usage: agentgovern ignore <rule> --reason "why" [--server <name>] [--file <path>] [--until 2026-12-31]');
    const path = args.values.config as string;
    try {
      const existing = existsSync(path) ? readFileSync(path, 'utf8') : undefined;
      const next = addSuppression(existing, {
        rule,
        reason: args.values.reason ?? '',
        ...(args.values.server ? { server: args.values.server } : {}),
        ...(args.values.file ? { file: args.values.file } : {}),
        ...(args.values.until ? { until: args.values.until } : {}),
      });
      writeFileSync(path, next);
    } catch (err) {
      return fail((err as Error).message);
    }
    process.stdout.write(`agentgovern: added a suppression for ${rule} to ${path}. Review it before you commit.\n`);
    return;
  }
  if (sub === 'init') {
    writeIfAbsent('.apc.json', STARTER_CONFIG);
    if (process.argv.includes('--ci')) writeIfAbsent('.github/workflows/apc.yml', STARTER_WORKFLOW);
    return;
  }

  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', default: 'text' },
        'fail-on': { type: 'string' },
        baseline: { type: 'string' },
        'write-baseline': { type: 'string' },
        ignore: { type: 'string', multiple: true },
        config: { type: 'string' },
        'no-config': { type: 'boolean', default: false },
        'no-color': { type: 'boolean', default: false },
        output: { type: 'string', short: 'o' },
        judge: { type: 'boolean', default: false },
        'judge-url': { type: 'string' },
        'judge-model': { type: 'string' },
        'judge-timeout': { type: 'string' },
        yes: { type: 'boolean', default: false },
        verbose: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    fail(`${(err as Error).message}\n\n${HELP}`);
  }
  const { values, positionals } = parsed;

  if (values.help) {
    process.stdout.write(`${HELP}\n`);
    return;
  }
  if (values.version) {
    process.stdout.write(`${pkg.version}\n`);
    return;
  }

  const format = values.format;
  if (format !== 'text' && format !== 'json' && format !== 'markdown' && format !== 'sarif' && format !== 'junit' && format !== 'gitlab') {
    fail('--format must be "text", "json", "markdown", "sarif", "junit" or "gitlab".');
  }
  const config = loadConfig(values.config, values['no-config']);
  const failOn = values['fail-on'] ?? config.failOn ?? 'none';
  if (!['high', 'medium', 'low', 'none'].includes(failOn)) {
    fail('--fail-on must be high, medium, low or none.');
  }
  const extraIgnore = (values.ignore ?? []).flatMap((v) => v.split(',')).map((v) => v.trim().toUpperCase()).filter(Boolean);
  for (const id of extraIgnore) if (!findRule(id)) fail(`--ignore: no rule named ${id}. Run "agentgovern rules" to list them.`);

  const cwd = process.cwd();
  const targets = resolveTargets(positionals, { user: values.user, cwd });
  if (targets.missing.length > 0) fail(`not found: ${targets.missing.join(', ')}`);
  if (targets.files.length === 0) {
    fail(NO_FILES);
  }
  if (targets.truncated) {
    process.stderr.write('Note: this folder holds more than 200 skill and instruction files, so only the first 200 were read.\n');
  }

  const files: ConfigFile[] = [];
  const texts = new Map<string, string>();
  for (const abs of targets.files) {
    const shown = shownPath(cwd, abs);
    const path = shown.startsWith('..') ? abs : shown;
    try {
      const text = readFileSync(abs, 'utf8');
      files.push(parseConfig(path, text, { user: isUserScopePath(abs) }));
      texts.set(path, text);
    } catch (err) {
      fail(`could not read ${shown}: ${(err as Error).message}`);
    }
  }

  let scanned = scan(files);
  if (values.judge) {
    const judgeSeconds = Number(values['judge-timeout'] ?? '60');
    if (!Number.isFinite(judgeSeconds) || judgeSeconds < 5 || judgeSeconds > 600) fail('--judge-timeout must be between 5 and 600 seconds.');
    scanned = await runJudge(files, scanned, {
      url: values['judge-url'] ?? process.env.APC_JUDGE_URL ?? 'http://127.0.0.1:11434/v1',
      model: values['judge-model'] ?? process.env.APC_JUDGE_MODEL,
      yes: values.yes,
      timeoutMs: judgeSeconds * 1000,
    });
  }
  let result = applyConfig(scanned, config, extraIgnore);
  const writeBaseline = values['write-baseline'];
  if (writeBaseline) {
    const base = makeBaseline(result);
    try {
      mkdirSync(dirname(resolve(writeBaseline)), { recursive: true });
      writeFileSync(writeBaseline, `${JSON.stringify(base, null, 2)}\n`);
    } catch (err) {
      fail(`could not write ${writeBaseline}: ${(err as Error).message}`);
    }
    process.stderr.write(`agentgovern: baseline saved to ${writeBaseline} (${base.findings.length} finding${base.findings.length === 1 ? '' : 's'}).\n`);
    return;
  }
  if (values.baseline) {
    try {
      result = applyBaseline(result, parseBaseline(readFileSync(values.baseline, 'utf8')));
    } catch (err) {
      fail(`--baseline ${values.baseline}: ${(err as Error).message}`);
    }
  }
  result = withLocations(result, texts);
  const tty = Boolean(process.stdout.isTTY);
  const color = useColor(values['no-color']);
  let output: string;
  if (format === 'json') output = formatJson(result, pkg.version);
  else if (format === 'markdown') output = formatMarkdown(result);
  else if (format === 'sarif') output = formatSarif(result, pkg.version, texts);
  else if (format === 'junit') output = formatJunit(result);
  else if (format === 'gitlab') output = formatGitlab(result, texts);
  else {
    output = formatText(result, {
      color,
      verbose: values.verbose,
      ...(tty && process.stdout.columns ? { width: Math.min(process.stdout.columns, 110) } : {}),
    });
  }
  const outFile = values.output;
  if (outFile) {
    try {
      mkdirSync(dirname(resolve(outFile)), { recursive: true });
      writeFileSync(outFile, `${output.replace(/\u001b\[[0-9;]*m/g, '')}\n`);
    } catch (err) {
      fail(`could not write ${outFile}: ${(err as Error).message}`);
    }
    process.stderr.write(`agentgovern: report written to ${outFile}.\n`);
  } else {
    process.stdout.write(`${output}\n`);
  }

  if (format === 'text' && failOn === 'none' && result.findings.some((f) => f.severity === 'high')) {
    process.stderr.write('agentgovern: high findings do not fail this run. In CI, add --fail-on high to exit with code 1.\n');
  }
  if (meetsThreshold(result.findings, failOn as Severity | 'none')) process.exit(1);
}

main().catch((err: Error) => fail(err.message));
