import { rules } from './rules';
import { SEVERITY_RANK, summariseControls } from './engine';
import { parseJsonc } from './jsonc';
import type { Finding, ScanResult, Severity, SuppressedFinding } from './types';

export interface Suppression {
  rule: string;
  /** Limit to one server name. */
  server?: string;
  /** Limit to one config file path (as shown in the report). */
  file?: string;
  reason: string;
  /** ISO date (YYYY-MM-DD). After this day the suppression stops applying. */
  until?: string;
}

export interface ApcConfig {
  /** Rule ids to switch off completely. */
  ignore: string[];
  /** Change the severity of a rule, or turn it off with "off". */
  severity: Record<string, Severity | 'off'>;
  suppress: Suppression[];
  failOn?: Severity | 'none';
}

export const EMPTY_CONFIG: ApcConfig = { ignore: [], severity: {}, suppress: [] };

const SEVERITIES = ['high', 'medium', 'low', 'info'];
const known = new Set(rules.map((r) => r.id));

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Parse the text of an `.apc.json` file. Throws an Error with a plain message when it is invalid. */
export function parseApcConfig(text: string): ApcConfig {
  const root = parseJsonc(text);
  if (!isRec(root)) throw new Error('the config must be a JSON object.');
  const cfg: ApcConfig = { ignore: [], severity: {}, suppress: [] };
  const checkId = (id: unknown, where: string): string => {
    if (typeof id !== 'string' || !known.has(id)) {
      throw new Error(`${where}: "${String(id)}" is not a rule id. Run "agentgovern rules" to list them.`);
    }
    return id;
  };

  if (root.ignore !== undefined) {
    if (!Array.isArray(root.ignore)) throw new Error('"ignore" must be a list of rule ids.');
    cfg.ignore = root.ignore.map((id) => checkId(id, '"ignore"'));
  }
  if (root.severity !== undefined) {
    if (!isRec(root.severity)) throw new Error('"severity" must map rule ids to a severity.');
    for (const [id, value] of Object.entries(root.severity)) {
      checkId(id, '"severity"');
      if (value !== 'off' && !SEVERITIES.includes(String(value))) {
        throw new Error(`"severity": ${id} must be high, medium, low, info or off.`);
      }
      cfg.severity[id] = value as Severity | 'off';
    }
  }
  if (root.suppress !== undefined) {
    if (!Array.isArray(root.suppress)) throw new Error('"suppress" must be a list.');
    for (const [i, raw] of root.suppress.entries()) {
      if (!isRec(raw)) throw new Error(`"suppress" entry ${i + 1} must be an object.`);
      const rule = checkId(raw.rule, `"suppress" entry ${i + 1}`);
      if (typeof raw.reason !== 'string' || raw.reason.trim().length < 3) {
        throw new Error(`"suppress" entry ${i + 1} (${rule}) needs a "reason", so the next reader knows why.`);
      }
      const entry: Suppression = { rule, reason: raw.reason.trim() };
      if (typeof raw.server === 'string') entry.server = raw.server;
      if (typeof raw.file === 'string') entry.file = raw.file;
      if (raw.until !== undefined) {
        if (typeof raw.until !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(raw.until)) {
          throw new Error(`"suppress" entry ${i + 1} (${rule}): "until" must look like 2026-12-31.`);
        }
        entry.until = raw.until;
      }
      cfg.suppress.push(entry);
    }
  }
  if (root.failOn !== undefined) {
    if (!['high', 'medium', 'low', 'none'].includes(String(root.failOn))) {
      throw new Error('"failOn" must be high, medium, low or none.');
    }
    cfg.failOn = root.failOn as Severity | 'none';
  }
  return cfg;
}

function matches(s: Suppression, f: Finding): boolean {
  return s.rule === f.ruleId && (!s.server || s.server === f.server) && (!s.file || s.file === f.file);
}

/** Apply ignores, severity changes and suppressions to a scan result. */
export function applyConfig(
  result: ScanResult,
  cfg: ApcConfig,
  extraIgnore: string[] = [],
  today: Date = new Date(),
): ScanResult {
  const day = today.toISOString().slice(0, 10);
  const ignored = new Set([...cfg.ignore, ...extraIgnore]);
  const kept: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];
  const notes: string[] = [];

  for (const s of cfg.suppress) {
    if (s.until && s.until < day) notes.push(`The suppression for ${s.rule}${s.server ? ` on ${s.server}` : ''} expired on ${s.until}, so it no longer applies.`);
  }

  for (const f of result.findings) {
    if (ignored.has(f.ruleId) || cfg.severity[f.ruleId] === 'off') {
      suppressed.push({ ...f, suppression: { reason: ignored.has(f.ruleId) ? 'rule ignored' : 'rule turned off' } });
      continue;
    }
    const match = cfg.suppress.find((s) => matches(s, f) && (!s.until || s.until >= day));
    if (match) {
      suppressed.push({
        ...f,
        suppression: { reason: match.reason, ...(match.until ? { until: match.until } : {}) },
      });
      continue;
    }
    const override = cfg.severity[f.ruleId];
    kept.push(override && override !== 'off' ? { ...f, severity: override } : f);
  }

  kept.sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      a.file.localeCompare(b.file) ||
      a.ruleId.localeCompare(b.ruleId),
  );

  return {
    ...result,
    findings: kept,
    controls: summariseControls(kept, result.files),
    ...(suppressed.length > 0 ? { suppressed } : {}),
    ...(notes.length > 0 ? { notes } : {}),
  };
}

/**
 * Add one suppression to the text of an `.apc.json` file (or to a new one when
 * `text` is undefined). Validates the rule id, reason and date the same way the
 * loader does. Comments in an existing file are not kept.
 */
export function addSuppression(text: string | undefined, entry: Suppression): string {
  if (!known.has(entry.rule)) throw new Error(`"${entry.rule}" is not a rule id. Run "agentgovern rules" to list them.`);
  if (entry.reason.trim().length < 3) throw new Error('give a reason, so the next reader knows why (--reason "...").');
  if (entry.until !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(entry.until)) {
    throw new Error('--until must look like 2026-12-31.');
  }
  const root: Rec = text === undefined ? {} : (parseJsonc(text) as Rec);
  if (!isRec(root)) throw new Error('the existing config must be a JSON object.');
  parseApcConfig(JSON.stringify(root));
  const list = Array.isArray(root.suppress) ? [...root.suppress] : [];
  const clean: Suppression = { rule: entry.rule, reason: entry.reason.trim() };
  if (entry.server) clean.server = entry.server;
  if (entry.file) clean.file = entry.file;
  if (entry.until) clean.until = entry.until;
  list.push(clean);
  return `${JSON.stringify({ ...root, suppress: list }, null, 2)}\n`;
}
