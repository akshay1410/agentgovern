import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { secretMatchesInText } from './core/secrets';
import type { Severity } from './core/types';

/**
 * Looks for credentials in the session and history files that agent tools keep on disk. Everything
 * here reads local files only. Matched values are hashed to count distinct secrets and are never
 * returned, logged or printed.
 */

export interface HistorySource {
  id: string;
  label: string;
  /** Files or folders, absolute. */
  paths: string[];
  /** Read every file, not only the usual text extensions. */
  anyExtension?: boolean;
}

export interface HistoryFileHit {
  path: string;
  modified: string;
  secrets: number;
  kinds: string[];
}

export interface HistorySourceResult {
  id: string;
  label: string;
  /** The places that exist on this machine. */
  found: string[];
  files: number;
  bytes: number;
  /** Files left unread because they were too large or could not be read. */
  skipped: number;
  secrets: number;
  /** Distinct secrets per kind. */
  kinds: Record<string, number>;
  hits: HistoryFileHit[];
}

export interface HistoryReport {
  sources: HistorySourceResult[];
  secrets: number;
  filesWithSecrets: number;
  /** The worst kind found, or `none`. */
  severity: Severity | 'none';
  /** Set when the file limit was reached. */
  truncated: boolean;
}

const TEXT_EXTENSIONS = new Set(['.jsonl', '.json', '.log', '.txt', '.md', '.yaml', '.yml']);
export const MAX_FILE_BYTES = 150 * 1024 * 1024;
export const MAX_FILES = 20000;
const MAX_DEPTH = 8;
/** Above this length a line is scanned for token shapes only; the assignment pattern is slow on long runs. */
const LONG_LINE = 2000;
const MAX_STRINGS_PER_LINE = 2000;

export function historySources(home: string): HistorySource[] {
  const h = (...parts: string[]): string => join(home, ...parts);
  return [
    { id: 'claude', label: 'Claude Code', paths: [h('.claude', 'projects'), h('.claude', 'history.jsonl'), h('.claude', 'shell-snapshots')] },
    { id: 'claude-files', label: 'Claude Code file history', paths: [h('.claude', 'file-history')], anyExtension: true },
    { id: 'codex', label: 'Codex', paths: [h('.codex', 'sessions'), h('.codex', 'history.jsonl'), h('.codex', 'log')] },
    { id: 'gemini', label: 'Gemini CLI', paths: [h('.gemini', 'tmp')] },
    { id: 'opencode', label: 'opencode', paths: [h('.local', 'share', 'opencode', 'storage')] },
    { id: 'aider', label: 'Aider', paths: [h('.aider.chat.history.md'), h('.aider.input.history')], anyExtension: true },
    {
      id: 'shell',
      label: 'Shell history',
      paths: [h('.zsh_history'), h('.bash_history'), h('.local', 'share', 'fish', 'fish_history')],
      anyExtension: true,
    },
  ];
}

/** Kinds that are a real provider token or key. The rest are weaker: a variable or a JWT. */
function kindSeverity(kind: string): Severity {
  return kind === 'a secret assigned to a variable' || kind === 'a JSON web token' ? 'medium' : 'high';
}

const SAMPLE = /example|xxxxxx|your[-_ ]?(?:api|key|token)|\*{4,}|\.{3}|<[^>]+>|\$\{|(.)\1{9,}/i;
function isSample(value: string): boolean {
  return SAMPLE.test(value);
}

function collectStrings(value: unknown, out: string[], depth = 0): void {
  if (out.length >= MAX_STRINGS_PER_LINE || depth > 14) return;
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const v of value) collectStrings(v, out, depth + 1);
  else if (value && typeof value === 'object') for (const v of Object.values(value)) collectStrings(v, out, depth + 1);
}

/** Finds the distinct secrets in one file's text. Returns kind and a hash per secret, never the value. */
export function secretsInText(text: string, fileKey: string): Map<string, string> {
  const found = new Map<string, string>();
  const scanLine = (line: string): void => {
    if (line.length < 12) return;
    for (const m of secretMatchesInText(line, { assignments: line.length <= LONG_LINE })) {
      if (isSample(m.value)) continue;
      // A private key header repeats for every key, so count it once per file.
      const basis = m.kind === 'a private key' ? `${fileKey}\n${m.value}` : m.value;
      found.set(createHash('sha256').update(basis).digest('hex'), m.kind);
    }
  };
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line.length === 0) continue;
    if (line.startsWith('{') || line.startsWith('[')) {
      try {
        const strings: string[] = [];
        collectStrings(JSON.parse(line), strings);
        for (const s of strings) for (const inner of s.split('\n')) scanLine(inner);
        continue;
      } catch {
        // Not JSON on one line. Fall through and read it as plain text.
      }
    }
    scanLine(line);
  }
  return found;
}

function walk(path: string, anyExtension: boolean, out: string[], limit: number, depth = 0): void {
  if (out.length >= limit || depth > MAX_DEPTH) return;
  let st;
  try {
    st = lstatSync(path);
  } catch {
    return;
  }
  if (st.isSymbolicLink()) return;
  if (st.isFile()) {
    const dot = path.lastIndexOf('.');
    const ext = dot > path.lastIndexOf('/') ? path.slice(dot).toLowerCase() : '';
    if (anyExtension || TEXT_EXTENSIONS.has(ext)) out.push(path);
    return;
  }
  if (!st.isDirectory()) return;
  let names: string[];
  try {
    names = readdirSync(path).sort();
  } catch {
    return;
  }
  for (const name of names) walk(join(path, name), anyExtension, out, limit, depth + 1);
}

function exists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

export function scanHistory(sources: HistorySource[], opts: { maxFiles?: number } = {}): HistoryReport {
  const maxFiles = opts.maxFiles ?? MAX_FILES;
  const results: HistorySourceResult[] = [];
  const everySecret = new Set<string>();
  let filesWithSecrets = 0;
  let worst: Severity | 'none' = 'none';
  let budget = maxFiles;
  let truncated = false;
  for (const source of sources) {
    const found = source.paths.filter(exists);
    const result: HistorySourceResult = {
      id: source.id,
      label: source.label,
      found,
      files: 0,
      bytes: 0,
      skipped: 0,
      secrets: 0,
      kinds: {},
      hits: [],
    };
    results.push(result);
    if (found.length === 0) continue;
    const files: string[] = [];
    for (const p of found) walk(p, source.anyExtension === true, files, budget);
    if (files.length >= budget) truncated = true;
    budget = Math.max(0, budget - files.length);
    const seen = new Set<string>();
    for (const file of files) {
      let st;
      try {
        st = lstatSync(file);
      } catch {
        result.skipped += 1;
        continue;
      }
      if (st.size > MAX_FILE_BYTES) {
        result.skipped += 1;
        continue;
      }
      let text: string;
      try {
        text = readFileSync(file, 'utf8');
      } catch {
        result.skipped += 1;
        continue;
      }
      result.files += 1;
      result.bytes += st.size;
      const secrets = secretsInText(text, file);
      if (secrets.size === 0) continue;
      const kinds = new Set<string>();
      for (const [hash, kind] of secrets) {
        kinds.add(kind);
        if (!seen.has(hash)) {
          seen.add(hash);
          result.kinds[kind] = (result.kinds[kind] ?? 0) + 1;
        }
        everySecret.add(hash);
        const sev = kindSeverity(kind);
        if (worst === 'none' || (sev === 'high' && worst !== 'high')) worst = sev;
      }
      filesWithSecrets += 1;
      result.hits.push({ path: file, modified: st.mtime.toISOString().slice(0, 10), secrets: secrets.size, kinds: [...kinds].sort() });
    }
    result.secrets = seen.size;
    result.hits.sort((a, b) => b.secrets - a.secrets || a.path.localeCompare(b.path));
  }
  return { sources: results, secrets: everySecret.size, filesWithSecrets, severity: worst, truncated };
}

function size(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

export function formatHistory(report: HistoryReport, opts: { home: string; color?: boolean; top?: number }): string {
  const paint = (code: number, text: string): string => (opts.color ? `\u001b[${code}m${text}\u001b[0m` : text);
  const shown = (p: string): string => (p === opts.home || p.startsWith(`${opts.home}/`) ? `~${p.slice(opts.home.length)}` : p);
  const top = opts.top ?? 5;
  const lines: string[] = ['What your agents remember: credentials in local session and history files', 'Read on this machine only. Nothing is sent and no value is printed.', ''];
  const present = report.sources.filter((s) => s.found.length > 0);
  if (present.length === 0) {
    lines.push('No session or history folders found for Claude Code, Codex, Gemini CLI, opencode, Aider or your shell.');
    return lines.join('\n');
  }
  for (const s of present) {
    const where = s.found.map(shown).join(', ');
    lines.push(`${paint(1, s.label)}  ${paint(2, where)}`);
    lines.push(`  ${s.files} file${s.files === 1 ? '' : 's'} read (${size(s.bytes)})${s.skipped ? `, ${s.skipped} skipped` : ''}`);
    if (s.secrets === 0) {
      lines.push(`  ${paint(32, 'no credentials found')}`);
    } else {
      lines.push(`  ${paint(31, `${s.secrets} distinct credential${s.secrets === 1 ? '' : 's'}`)} in ${s.hits.length} file${s.hits.length === 1 ? '' : 's'}`);
      for (const [kind, n] of Object.entries(s.kinds).sort((a, b) => b[1] - a[1])) lines.push(`    ${n} x ${kind}`);
      for (const h of s.hits.slice(0, top)) lines.push(`    ${shown(h.path)}  ${h.secrets} (${h.kinds.join(', ')}), modified ${h.modified}`);
      if (s.hits.length > top) lines.push(`    and ${s.hits.length - top} more file${s.hits.length - top === 1 ? '' : 's'}`);
    }
    lines.push('');
  }
  if (report.truncated) lines.push('The file limit was reached, so some files were not read.', '');
  if (report.secrets === 0) {
    lines.push('No credentials found in what was read. This looks for known token shapes and named secrets; it is not proof that none are stored.');
  } else {
    lines.push(
      `${report.secrets} distinct credential${report.secrets === 1 ? '' : 's'} in ${report.filesWithSecrets} file${report.filesWithSecrets === 1 ? '' : 's'}.`,
      'These stay on disk until you remove them, and any program or agent running as you can read them.',
      'Rotate the ones still in use. Then delete the files listed, or the whole session folder, with your own tools; this command changes nothing.',
    );
  }
  return lines.join('\n');
}
