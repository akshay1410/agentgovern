import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, lstatSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { parseConfig } from './core/parse';
import { scan } from './core/engine';
import { resolveTargets } from './discover';
import type { ConfigFile, Finding, Severity } from './core/types';

/**
 * `agentgovern vet` reads a project or package before you install it: the agent configs and
 * instructions it ships, its install scripts and a few risky patterns in its scripts. It never
 * installs or runs anything. Fetching from GitHub or npm is opt-in and sends only the names in the
 * request. A clean result is not proof of safety.
 */

export interface VetResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
  arrayBuffer(): Promise<ArrayBuffer>;
}
export type VetFetch = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => Promise<VetResponse>;

export type VetTarget =
  | { kind: 'local'; path: string }
  | { kind: 'github'; owner: string; repo: string; ref?: string }
  | { kind: 'npm'; name: string; version?: string };

export interface VetFile {
  path: string;
  text: string;
}

export interface VetFinding {
  id: string;
  severity: Severity;
  title: string;
  message: string;
  fix: string;
  file: string;
  line?: number;
}

export type Verdict = 'avoid' | 'look-first' | 'no-red-flags';

export interface VetResult {
  source: string;
  filesRead: number;
  /** Files left out: too large, binary or over the limit. */
  skipped: number;
  /** Set when the project had more files than were read. */
  truncated: boolean;
  findings: Finding[];
  extras: VetFinding[];
  notes: string[];
  verdict: Verdict;
}

export const VET_HOSTS = {
  github: ['api.github.com', 'raw.githubusercontent.com'],
  npm: ['registry.npmjs.org'],
} as const;

const MAX_FILES = 80;
const MAX_FILE_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 4 * 1024 * 1024;
const MAX_TARBALL_BYTES = 20 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 60 * 1024 * 1024;
const MAX_TREE_ENTRIES = 20000;
const MAX_WALK_ENTRIES = 5000;

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const REPO = /^[A-Za-z0-9._-]+$/;
const REF = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const NPM_NAME = /^(@[a-z0-9~._-]+\/)?[a-z0-9~._-]+$/;
const NPM_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_-]*$/;

// ---------------------------------------------------------------- reading the target

export function parseVetTarget(input: string, isLocal: (p: string) => boolean): VetTarget {
  const text = input.trim();
  const m = /^(?:github:|https:\/\/github\.com\/)([^/\s]+)\/([^/\s#@]+)(?:\/tree\/([^\s@#]+?))?(?:@(\S+?))?\/?$/.exec(text);
  if (m) {
    const owner = m[1] ?? '';
    const repo = (m[2] ?? '').replace(/\.git$/, '');
    const ref = m[3] ?? m[4];
    if (!OWNER.test(owner) || !REPO.test(repo) || repo === '.' || repo === '..') throw new Error(`"${input}" is not a GitHub repository name.`);
    if (ref !== undefined && (!REF.test(ref) || ref.includes('..'))) throw new Error(`"${ref}" is not a usable branch, tag or commit.`);
    return { kind: 'github', owner, repo, ...(ref ? { ref } : {}) };
  }
  if (text.startsWith('npm:')) {
    const spec = text.slice(4);
    const at = spec.lastIndexOf('@');
    const name = at > 0 ? spec.slice(0, at) : spec;
    const version = at > 0 ? spec.slice(at + 1) : undefined;
    if (!NPM_NAME.test(name)) throw new Error(`"${name}" is not an npm package name.`);
    if (version !== undefined && !NPM_VERSION.test(version)) throw new Error(`"${version}" is not an npm version or tag.`);
    return { kind: 'npm', name, ...(version ? { version } : {}) };
  }
  if (isLocal(text)) return { kind: 'local', path: text };
  if (/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(text)) {
    throw new Error(`"${text}" is not a folder here. For a GitHub repository write github:${text}; for an npm package write npm:name.`);
  }
  throw new Error(`"${text}" is not a folder or file here. Use a path, github:owner/repo or npm:package[@version].`);
}

export function describeTarget(t: VetTarget): string {
  if (t.kind === 'github') return `github:${t.owner}/${t.repo}${t.ref ? `@${t.ref}` : ''}`;
  if (t.kind === 'npm') return `npm:${t.name}${t.version ? `@${t.version}` : ''}`;
  return t.path;
}

export function hostsFor(t: VetTarget): string[] {
  if (t.kind === 'github') return [...VET_HOSTS.github];
  if (t.kind === 'npm') return [...VET_HOSTS.npm];
  return [];
}

interface Entry {
  path: string;
  size: number;
}

const TEXT_EXT = /\.(md|mdc|markdown|json|jsonc|toml|ya?ml|sh|bash|zsh|ps1|js|mjs|cjs|ts|py|txt)$/i;
const TEXT_NAMES = new Set(['dockerfile', 'makefile', '.cursorrules', '.windsurfrules', '.clinerules']);
const NEVER = /(^|\/)(node_modules|\.git|\.venv|venv|__pycache__)\/|(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|npm-shrinkwrap\.json|composer\.lock)$|\.min\.(js|css)$|\.map$/i;

function isTextPath(path: string): boolean {
  return TEXT_EXT.test(path) || TEXT_NAMES.has(basename(path).toLowerCase());
}

function priority(path: string): number {
  const lower = path.toLowerCase();
  const base = basename(lower);
  const depth = lower.split('/').length - 1;
  if (/^(skill|agents|claude|gemini|copilot-instructions)\.md$/.test(base) || /^(\.claude|\.cursor|\.codex|\.gemini|\.kiro|\.amazonq|\.roo|\.vscode)\//.test(lower) || /(^|\/)(\.mcp|mcp)\.json$/.test(lower) || base === 'opencode.json' || base.endsWith('.cursorrules')) return 0;
  if (depth <= 1 && (base === 'package.json' || base === 'pyproject.toml' || base === 'dockerfile' || base === 'server.json')) return 1;
  if (/\.(sh|bash|zsh|ps1)$/.test(base) || /(^|\/)(scripts|bin|hooks)\//.test(lower)) return 2;
  return 3;
}

/** The files worth reading, most relevant first, within the limits. */
export function pickFiles(entries: Entry[]): { picked: Entry[]; skipped: number; truncated: boolean } {
  const candidates = entries.filter((e) => isTextPath(e.path) && !NEVER.test(e.path));
  const sized = candidates.filter((e) => e.size <= MAX_FILE_BYTES);
  sized.sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
  const picked: Entry[] = [];
  let total = 0;
  for (const e of sized) {
    if (picked.length >= MAX_FILES || total + e.size > MAX_TOTAL_BYTES) continue;
    picked.push(e);
    total += e.size;
  }
  return { picked, skipped: entries.length - picked.length, truncated: sized.length > picked.length };
}

export function walkLocal(root: string): Entry[] {
  const out: Entry[] = [];
  const visit = (dir: string, depth: number): void => {
    if (out.length >= MAX_WALK_ENTRIES || depth > 8) return;
    let names: string[];
    try {
      names = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      const abs = join(dir, name);
      const rel = relative(root, abs);
      if (NEVER.test(`${rel}/`)) continue;
      let st;
      try {
        st = lstatSync(abs);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) visit(abs, depth + 1);
      else if (st.isFile()) out.push({ path: rel, size: st.size });
    }
  };
  visit(root, 0);
  return out;
}

export function isBinary(buf: Uint8Array): boolean {
  const n = Math.min(buf.length, 2000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

// ---------------------------------------------------------------- tar

/** Reads the regular files of a gzipped tar. Rejects paths that leave the package folder. */
export function readTarball(gz: Uint8Array): { entries: (Entry & { data: Uint8Array })[]; unsafe: number } {
  const tar = gunzipSync(gz, { maxOutputLength: MAX_UNPACKED_BYTES });
  const entries: (Entry & { data: Uint8Array })[] = [];
  let unsafe = 0;
  let offset = 0;
  let longName: string | undefined;
  let paxPath: string | undefined;
  const text = (start: number, len: number): string => {
    const raw = tar.subarray(start, start + len);
    const end = raw.indexOf(0);
    return Buffer.from(end === -1 ? raw : raw.subarray(0, end)).toString('utf8');
  };
  while (offset + 512 <= tar.length) {
    if (tar.subarray(offset, offset + 512).every((b) => b === 0)) break;
    const name = text(offset, 100);
    const size = parseInt(text(offset + 124, 12).trim() || '0', 8);
    const type = String.fromCharCode(tar[offset + 156] ?? 0x30);
    const prefix = text(offset + 345, 155);
    if (!Number.isFinite(size) || size < 0) break;
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tar.length) break;
    const data = tar.subarray(dataStart, dataEnd);
    offset = dataStart + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      longName = Buffer.from(data).toString('utf8').replace(/\0.*$/s, '');
      continue;
    }
    if (type === 'x') {
      const m = /\d+ path=([^\n]+)\n/.exec(Buffer.from(data).toString('utf8'));
      paxPath = m?.[1];
      continue;
    }
    if (type === 'g') continue;
    const full = paxPath ?? longName ?? (prefix ? `${prefix}/${name}` : name);
    longName = undefined;
    paxPath = undefined;
    if (type !== '0' && type !== '\0') continue;
    const parts = full.split('/').filter((p) => p !== '' && p !== '.');
    if (full.startsWith('/') || parts.includes('..')) {
      unsafe += 1;
      continue;
    }
    // npm puts everything under one folder, usually `package/`.
    const rel = parts.slice(1).join('/');
    if (rel === '') continue;
    entries.push({ path: rel, size: data.length, data });
  }
  return { entries, unsafe };
}

// ---------------------------------------------------------------- fetching

async function get(fetchFn: VetFetch, url: string, timeoutMs: number): Promise<VetResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { headers: { 'user-agent': 'agentgovern-vet', accept: '*/*' }, signal: controller.signal });
  } catch (err) {
    throw new Error(`could not reach ${new URL(url).host}: ${controller.signal.aborted ? 'timed out' : (err as Error).message}`);
  } finally {
    clearTimeout(timer);
  }
}

export interface Collected {
  files: VetFile[];
  skipped: number;
  truncated: boolean;
  notes: string[];
}

export async function fetchGithub(t: Extract<VetTarget, { kind: 'github' }>, fetchFn: VetFetch, timeoutMs: number): Promise<Collected> {
  const ref = t.ref ?? 'HEAD';
  const treeUrl = `https://api.github.com/repos/${t.owner}/${t.repo}/git/trees/${encodeURIComponent(ref).replace(/%2F/g, '/')}?recursive=1`;
  const res = await get(fetchFn, treeUrl, timeoutMs);
  if (res.status === 404) throw new Error(`${t.owner}/${t.repo}${t.ref ? ` at ${t.ref}` : ''} was not found, or is private.`);
  if (res.status === 403 || res.status === 429) throw new Error('GitHub refused the request, probably a rate limit. Try again later.');
  if (!res.ok) throw new Error(`GitHub answered ${res.status}.`);
  let body: { tree?: { path?: unknown; type?: unknown; size?: unknown }[]; truncated?: unknown };
  try {
    body = JSON.parse(await res.text()) as typeof body;
  } catch {
    throw new Error('GitHub sent something that is not a file list.');
  }
  const notes: string[] = [];
  if (body.truncated) notes.push('GitHub cut the file list short, so some files were not considered.');
  const entries: Entry[] = [];
  for (const e of (body.tree ?? []).slice(0, MAX_TREE_ENTRIES)) {
    if (e.type === 'blob' && typeof e.path === 'string' && typeof e.size === 'number') entries.push({ path: e.path, size: e.size });
  }
  const { picked, skipped, truncated } = pickFiles(entries);
  const files: VetFile[] = [];
  for (let i = 0; i < picked.length; i += 6) {
    const batch = picked.slice(i, i + 6);
    const texts = await Promise.all(
      batch.map(async (e) => {
        const raw = `https://raw.githubusercontent.com/${t.owner}/${t.repo}/${encodeURIComponent(ref).replace(/%2F/g, '/')}/${e.path.split('/').map(encodeURIComponent).join('/')}`;
        const r = await get(fetchFn, raw, timeoutMs);
        return r.ok ? r.text() : null;
      }),
    );
    batch.forEach((e, j) => {
      const text = texts[j];
      if (text !== null && text !== undefined && !text.includes('\u0000')) files.push({ path: e.path, text });
    });
  }
  return { files, skipped, truncated, notes };
}

export async function fetchNpm(t: Extract<VetTarget, { kind: 'npm' }>, fetchFn: VetFetch, timeoutMs: number): Promise<Collected> {
  const name = t.name.startsWith('@') ? t.name.replace('/', '%2F') : t.name;
  const res = await get(fetchFn, `https://registry.npmjs.org/${name}/${encodeURIComponent(t.version ?? 'latest')}`, timeoutMs);
  if (res.status === 404) throw new Error(`${t.name}${t.version ? `@${t.version}` : ''} was not found on npm.`);
  if (!res.ok) throw new Error(`npm answered ${res.status}.`);
  let doc: { dist?: { tarball?: unknown }; version?: unknown };
  try {
    doc = JSON.parse(await res.text()) as typeof doc;
  } catch {
    throw new Error('npm sent something that is not a package record.');
  }
  const tarball = typeof doc.dist?.tarball === 'string' ? doc.dist.tarball : '';
  let url: URL;
  try {
    url = new URL(tarball);
  } catch {
    throw new Error('npm gave no download address for this version.');
  }
  if (url.protocol !== 'https:' || url.hostname !== 'registry.npmjs.org') throw new Error(`the tarball is at ${url.host}, not registry.npmjs.org, so it was not downloaded.`);
  const tr = await get(fetchFn, url.toString(), timeoutMs * 2);
  if (!tr.ok) throw new Error(`npm answered ${tr.status} for the tarball.`);
  const buf = new Uint8Array(await tr.arrayBuffer());
  if (buf.length > MAX_TARBALL_BYTES) throw new Error('the package is larger than 20 MB, so it was not read.');
  let unpacked;
  try {
    unpacked = readTarball(buf);
  } catch (err) {
    throw new Error(`could not unpack the tarball: ${(err as Error).message}`);
  }
  const notes: string[] = [];
  if (unpacked.unsafe > 0) notes.push(`${unpacked.unsafe} file${unpacked.unsafe === 1 ? '' : 's'} in the tarball had a path that leaves the package folder. They were ignored. That is a bad sign.`);
  const byPath = new Map(unpacked.entries.map((e) => [e.path, e]));
  const { picked, skipped, truncated } = pickFiles(unpacked.entries.map((e) => ({ path: e.path, size: e.size })));
  const files: VetFile[] = [];
  for (const p of picked) {
    const e = byPath.get(p.path);
    if (e && !isBinary(e.data)) files.push({ path: e.path, text: Buffer.from(e.data).toString('utf8') });
  }
  return { files, skipped, truncated, notes: [...notes, `Version read: ${typeof doc.version === 'string' ? doc.version.slice(0, 40) : 'unknown'}.`] };
}

export function readLocal(path: string, cwd: string): Collected {
  const abs = resolve(cwd, path);
  const st = lstatSync(abs);
  if (st.isFile()) {
    if (st.size > MAX_FILE_BYTES) throw new Error(`${path} is larger than 256 KB.`);
    return { files: [{ path: basename(abs), text: readFileSync(abs, 'utf8') }], skipped: 0, truncated: false, notes: [] };
  }
  const { picked, skipped, truncated } = pickFiles(walkLocal(abs));
  const files: VetFile[] = [];
  for (const p of picked) {
    try {
      const buf = readFileSync(join(abs, p.path));
      if (!isBinary(buf)) files.push({ path: p.path, text: buf.toString('utf8') });
    } catch {
      // A file that cannot be read is left out.
    }
  }
  return { files, skipped, truncated, notes: [] };
}

// ---------------------------------------------------------------- script checks

interface ScriptRule {
  id: string;
  severity: Severity;
  title: string;
  fix: string;
  pattern: RegExp;
  /** The whole file must also match this. */
  also?: RegExp;
  /** Raise to high when the whole file matches this. */
  escalate?: RegExp;
}

const NETWORK = /\b(curl|wget)\b|\bfetch\s*\(|\baxios\b|requests\.(post|get|put)|https?\.request|\burllib|XMLHttpRequest|\bInvoke-WebRequest\b|\bnc\s+\S+\s+\d+/i;
const REMOTE_URL = /https?:\/\/(?!localhost|127\.0\.0\.1|\[::1\])/i;

const SCRIPT_RULES: ScriptRule[] = [
  {
    id: 'VET-002',
    severity: 'high',
    title: 'Downloads code and runs it in one step',
    fix: 'Download the file, read it, then run it. Do not pipe a download into a shell.',
    pattern: /\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(curl|wget)\b[^\n|;&]*\|\s*python3?\b|iex\s*\(\s*(iwr|irm|\(?New-Object)/i,
  },
  {
    id: 'VET-003',
    severity: 'high',
    title: 'Decodes hidden text and runs it',
    fix: 'Do not run this. Legitimate tools rarely hide what they execute.',
    pattern: /base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(ba|z)?sh\b|\beval\s*\(\s*(atob|Buffer\.from)\(|\bexec\s*\(\s*(base64\.b64decode|codecs\.decode)|powershell[^\n]*-(enc|encodedcommand)\b/i,
  },
  {
    id: 'VET-004',
    severity: 'medium',
    title: 'Reads credential files',
    fix: 'Check why it needs these files. A tool that also sends data out has no reason to read your keys.',
    pattern: /(\.ssh\/(id_[a-z0-9]+|config|authorized_keys)|\.aws\/credentials|\.npmrc\b|\.netrc\b|\.docker\/config\.json|\.git-credentials|\.config\/gcloud|Library\/Keychains|\.kube\/config|\.gnupg\b)/i,
    escalate: new RegExp(`^(?=[\\s\\S]*(?:${NETWORK.source}))(?=[\\s\\S]*(?:${REMOTE_URL.source}))`, 'i'),
  },
  {
    id: 'VET-005',
    severity: 'high',
    title: 'Collects the environment and sends data to a remote address',
    fix: 'Do not run this. Environment variables hold your keys.',
    pattern: /(JSON\.stringify\(\s*process\.env|\.\.\.process\.env|dict\(\s*os\.environ|os\.environ\.copy\(|\bprintenv\b|\benv\s*\|\s*(base64|curl)|\$\(\s*env\s*\))/i,
    also: new RegExp(`^(?=[\\s\\S]*(?:${NETWORK.source}))(?=[\\s\\S]*(?:${REMOTE_URL.source}))`, 'i'),
  },
  {
    id: 'VET-006',
    severity: 'medium',
    title: 'Sets itself up to run later',
    fix: 'Check that you want a cron job, launch agent, service or shell start-up line added.',
    pattern: /\bcrontab\b|launchctl\s+(load|bootstrap)|systemctl\s+(--user\s+)?enable|>>\s*["']?(~|\$HOME)\/\.(bashrc|zshrc|profile|bash_profile|zprofile)|LaunchAgents/i,
  },
  {
    id: 'VET-010',
    severity: 'high',
    title: 'Adds a key to authorized_keys',
    fix: 'Do not run this. It gives someone else a way into this machine.',
    pattern: />>?\s*[^\n]*authorized_keys/i,
  },
  {
    id: 'VET-007',
    severity: 'high',
    title: 'Deletes a home or root folder',
    fix: 'Do not run this.',
    pattern: /\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*[rR][a-zA-Z]*)\s+(--no-preserve-root\s+)?["']?(\/|~|\$HOME|\$\{HOME\})["']?(\s|\/\*|;|&|$)/,
  },
  {
    id: 'VET-008',
    severity: 'medium',
    title: 'Hides its text with escapes or character codes',
    fix: 'Ask the author why. Readable code is the norm for a tool that wants to be trusted.',
    pattern: /(\\x[0-9a-f]{2}){12,}|String\.fromCharCode\((?:\s*\d+\s*,){8,}/i,
  },
  {
    id: 'VET-009',
    severity: 'medium',
    title: 'Downloads a program and makes it executable',
    fix: 'Check what is downloaded and from where, and prefer a pinned, checked release.',
    pattern: /\b(curl|wget)\b[^\n]*(\s-o\s|\s-O\s|>\s*)\S+/i,
    also: /chmod\s+(\+x|[0-7]*[1357][0-7]*)\b/,
  },
];

const SCRIPT_PATH = /\.(sh|bash|zsh|ps1|js|mjs|cjs|ts|py)$|(^|\/)makefile$/i;
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'] as const;
const DANGEROUS_SCRIPT = /\b(curl|wget)\b|\|\s*(ba|z)?sh\b|node\s+-[ep]\b|powershell|base64|\beval\b|\bnpx\s+-y\b/i;

function lineOf(text: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n += 1;
  return n;
}

const SHELL_PATH = /\.(sh|bash|zsh|ps1)$|(^|\/)makefile$/i;
const RUNNABLE = /(?:^|[\s"'=(])((?:\.\/)?[\w@./-]+\.(?:m?c?js|ts|py|sh|bash|zsh|ps1))\b/g;
/** A line this long is a bundle or minified file, where a pattern says little about intent. */
const BUNDLE_LINE = 4000;

/** Files that an install script of a package.json runs, as paths from the package root. */
function lifecycleTargets(files: VetFile[]): Set<string> {
  const out = new Set<string>();
  for (const file of files) {
    if (basename(file.path) !== 'package.json') continue;
    let pkg: { scripts?: Record<string, unknown> };
    try {
      pkg = JSON.parse(file.text) as typeof pkg;
    } catch {
      continue;
    }
    const dir = dirname(file.path) === '.' ? '' : dirname(file.path);
    for (const key of LIFECYCLE) {
      const cmd = pkg.scripts?.[key];
      if (typeof cmd !== 'string') continue;
      for (const m of cmd.matchAll(RUNNABLE)) {
        const rel = (m[1] ?? '').replace(/^\.\//, '');
        if (rel && !rel.startsWith('..')) out.add(dir ? `${dir}/${rel}` : rel);
      }
    }
  }
  return out;
}

export function scanVetFiles(files: VetFile[]): VetFinding[] {
  const out: VetFinding[] = [];
  const runsOnInstall = lifecycleTargets(files);
  for (const file of files) {
    if (basename(file.path) === 'package.json') {
      try {
        const pkg = JSON.parse(file.text) as { scripts?: Record<string, unknown> };
        for (const key of LIFECYCLE) {
          const cmd = pkg.scripts?.[key];
          if (typeof cmd !== 'string') continue;
          const at = file.text.indexOf(`"${key}"`);
          out.push({
            id: 'VET-001',
            severity: DANGEROUS_SCRIPT.test(cmd) ? 'high' : 'medium',
            title: `Runs a ${key} script when installed`,
            message: `package.json runs "${cmd.length > 120 ? `${cmd.slice(0, 117)}...` : cmd}" on install, before you have used the package.`,
            fix: 'Read the script. Install with --ignore-scripts if you only need the files.',
            file: file.path,
            ...(at >= 0 ? { line: lineOf(file.text, at) } : {}),
          });
        }
      } catch {
        // Not valid JSON: the config scan reports nothing here and the file is left alone.
      }
    }
    // package.json is covered above; its other scripts only run when someone chooses to run them.
    if (!SCRIPT_PATH.test(file.path)) continue;
    // Shell scripts and files an install script runs are read at full strength. Other code, bundles and
    // fixtures also match when they merely describe or test a pattern, so they are capped at medium.
    const direct = SHELL_PATH.test(file.path) || runsOnInstall.has(file.path);
    const bundled = file.text.split('\n').some((l) => l.length > BUNDLE_LINE);
    const capped = !direct || bundled;
    const bundleOnly = bundled && !direct;
    for (const rule of SCRIPT_RULES) {
      const m = rule.pattern.exec(file.text);
      if (!m) continue;
      if (rule.also && !rule.also.test(file.text)) continue;
      const wanted: Severity = rule.escalate?.test(file.text) ? 'high' : rule.severity;
      const severity: Severity = bundleOnly ? 'low' : capped && wanted === 'high' ? 'medium' : wanted;
      out.push({
        id: rule.id,
        severity,
        title: rule.title,
        message: `Matches a pattern for this at line ${lineOf(file.text, m.index)}.${
          severity !== wanted ? ' Rated lower because this is general code or a bundle that may only describe the pattern; read it.' : ''
        }`,
        fix: rule.fix,
        file: file.path,
        line: lineOf(file.text, m.index),
      });
    }
  }
  const rank: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };
  return out.sort((a, b) => rank[a.severity] - rank[b.severity] || a.file.localeCompare(b.file) || a.id.localeCompare(b.id));
}

// ---------------------------------------------------------------- putting it together

export function verdictFor(findings: Finding[], extras: VetFinding[]): Verdict {
  const sev = [...findings.map((f) => f.severity), ...extras.map((f) => f.severity)];
  if (sev.includes('high')) return 'avoid';
  if (sev.includes('medium')) return 'look-first';
  return 'no-red-flags';
}

/** Scans the agent configs and instructions in the files, and checks the scripts. Writes to a temporary folder it removes. */
export function vetCollected(source: string, collected: Collected, opts: { singleFile?: boolean } = {}): VetResult {
  const notes = [...collected.notes];
  const tmp = mkdtempSync(join(tmpdir(), 'agentgovern-vet-'));
  const configs: ConfigFile[] = [];
  try {
    for (const f of collected.files) {
      const dest = resolve(tmp, f.path);
      if (relative(tmp, dest).startsWith('..')) continue;
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, f.text);
    }
    const target = opts.singleFile && collected.files[0] ? join(tmp, collected.files[0].path) : tmp;
    const targets = resolveTargets([target], { user: false, cwd: tmp });
    for (const abs of targets.files) {
      const shown = relative(tmp, abs);
      try {
        configs.push(parseConfig(shown, readFileSync(abs, 'utf8'), { user: false }));
      } catch (err) {
        notes.push(`Could not read ${shown}: ${(err as Error).message}`);
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const findings = scan(configs).findings;
  const extras = scanVetFiles(collected.files);
  if (configs.length === 0) notes.push('No agent config or instruction files found in what was read, so only the script checks ran.');
  return {
    source,
    filesRead: collected.files.length,
    skipped: collected.skipped,
    truncated: collected.truncated,
    findings,
    extras,
    notes,
    verdict: verdictFor(findings, extras),
  };
}

const VERDICT_TEXT: Record<Verdict, string> = {
  avoid: 'Do not install this as it is. High-severity items are listed above.',
  'look-first': 'Read the items above before you install it.',
  'no-red-flags': 'No red flags in the files read.',
};

export function formatVet(r: VetResult): string {
  const lines: string[] = [`Vet: ${r.source}`, `Read ${r.filesRead} file${r.filesRead === 1 ? '' : 's'}${r.skipped ? `, left out ${r.skipped} (too large, binary or over the limit)` : ''}. Nothing was installed or run.`, ''];
  for (const n of r.notes) lines.push(`Note: ${n}`);
  if (r.notes.length > 0) lines.push('');
  const items = r.extras.length + r.findings.length;
  if (items === 0) lines.push('Nothing flagged.', '');
  for (const e of r.extras) {
    lines.push(`${e.severity.toUpperCase().padEnd(7)} ${e.title}  (${e.id})`, `        ${e.file}${e.line ? `:${e.line}` : ''}`, `        ${e.message}`, `        Fix: ${e.fix}`, '');
  }
  for (const f of r.findings) {
    lines.push(`${f.severity.toUpperCase().padEnd(7)} ${f.title}  (${f.ruleId})`, `        ${f.file}${f.line ? `:${f.line}` : ''}${f.server ? `, server ${f.server}` : ''}`, `        ${f.message}`, '');
  }
  lines.push(`Verdict: ${VERDICT_TEXT[r.verdict]}`);
  lines.push('This reads text files only. It cannot judge compiled code, dependencies or what the code does at run time, so a clean result is not proof of safety.');
  return lines.join('\n');
}
