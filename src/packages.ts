import { packageSpec } from './core/rules/containment';
import type { ServerEntry, Severity } from './core/types';

/**
 * `agentgovern packages` looks up the npm and Python packages that MCP servers launch with, in public records:
 * known vulnerabilities (OSV, which also carries reports of malicious packages) and a few facts from the registry
 * (install scripts, deprecation, yanked releases, no source link).
 *
 * - It is opt-in and asks first. It sends the package name and version, nothing else: no config, path or key.
 * - It never installs, downloads or runs a package.
 * - Registry text is written by the package author, so only short, cleaned excerpts are shown.
 * - A clean result is not proof of safety: most malicious packages are reported only after they were used.
 */

export type Ecosystem = 'npm' | 'PyPI';

export interface PackageRef {
  ecosystem: Ecosystem;
  name: string;
  /** An exact version, a tag such as `latest`, or empty when none was given. */
  requested: string;
}

export interface PackageFinding {
  severity: Severity;
  kind: 'vulnerability' | 'malicious' | 'install-script' | 'deprecated' | 'yanked' | 'no-source' | 'recent' | 'not-found' | 'range';
  message: string;
  /** Advisory ids for a vulnerability, at most five. */
  ids?: string[];
}

export interface PackageResult {
  file: string;
  server: string;
  ecosystem: Ecosystem;
  name: string;
  requested: string;
  /** The version that was looked up. */
  version?: string;
  findings: PackageFinding[];
  error?: string;
}

export interface FetchResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}
export type FetchLike = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<FetchResponse>;

export const HOSTS = { npm: 'registry.npmjs.org', PyPI: 'pypi.org', osv: 'api.osv.dev' } as const;

const NPM_NAME = /^(@[a-z0-9~._-]+\/)?[a-z0-9~._-]+$/;
const PY_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+!_-]*$/;
const EXACT = /^\d+(\.\d+)*([-+.!_a-zA-Z0-9]*)$/;
const MAX_BODY = 2 * 1024 * 1024;
const RECENT_DAYS = 14;

// ---------------------------------------------------------------- finding what to look up

/** The package a server starts, when it is a public npm or Python one. Local paths, URLs and images are skipped. */
export function packageRef(server: ServerEntry): PackageRef | undefined {
  const found = packageSpec(server);
  if (!found || found.kind === 'image') return undefined;
  const spec = found.spec;
  if (/^(\.|\/|~|file:)/.test(spec) || spec.includes('://') || /^(github|gitlab|git\+)/.test(spec)) return undefined;

  if (found.kind === 'npm') {
    const at = spec.indexOf('@', 1);
    const name = at === -1 ? spec : spec.slice(0, at);
    const requested = at === -1 ? '' : spec.slice(at + 1);
    if (!NPM_NAME.test(name) || (requested && !VERSION.test(requested.replace(/^[\^~]/, '')))) return undefined;
    return { ecosystem: 'npm', name, requested };
  }

  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?(==|@)?(.*)$/.exec(spec);
  if (!m) return undefined;
  const name = m[1] as string;
  const requested = m[3] ? (m[4] as string) : '';
  if (!PY_NAME.test(name) || (requested && !VERSION.test(requested))) return undefined;
  return { ecosystem: 'PyPI', name, requested };
}

/** Where a package check would send a request, for the consent prompt. */
export function describeLookup(ref: PackageRef): string {
  return `${ref.ecosystem} ${ref.name}${ref.requested ? `@${ref.requested}` : ''}`;
}

// ---------------------------------------------------------------- text from other people

const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;

export function clean(text: unknown, max = 120): string {
  const flat = String(text ?? '').replace(CONTROL, ' ').replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

async function getJson(fetcher: FetchLike, url: string, init: { method?: string; body?: string; headers?: Record<string, string> }, timeoutMs: number): Promise<{ status: number; body?: unknown }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetcher(url, { ...init, headers: { accept: 'application/json', 'user-agent': 'agentgovern', ...(init.headers ?? {}) }, signal: controller.signal });
    if (!res.ok) return { status: res.status };
    const text = await res.text();
    if (text.length > MAX_BODY) throw new Error('the answer was larger than 2 MB');
    return { status: res.status, body: JSON.parse(text) as unknown };
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------- registries

interface Facts {
  version?: string;
  findings: PackageFinding[];
  notFound?: boolean;
}

async function npmFacts(ref: PackageRef, fetcher: FetchLike, timeoutMs: number): Promise<Facts> {
  const exact = EXACT.test(ref.requested) && ref.requested !== '';
  const tagLike = ref.requested !== '' && !exact && /^[a-z][a-z0-9-]*$/i.test(ref.requested);
  const target = exact ? ref.requested : tagLike ? ref.requested : 'latest';
  const url = `https://${HOSTS.npm}/${ref.name.replace('/', '%2F')}/${encodeURIComponent(target)}`;
  const res = await getJson(fetcher, url, {}, timeoutMs);
  const findings: PackageFinding[] = [];
  if (res.status === 404) return { findings, notFound: true };
  if (!isRec(res.body)) throw new Error(`the registry answered ${res.status}`);
  const m = res.body;
  const version = typeof m.version === 'string' && VERSION.test(m.version) ? m.version : undefined;

  if (ref.requested && !exact && !tagLike) {
    findings.push({ severity: 'info', kind: 'range', message: `"${clean(ref.requested, 40)}" is a range, so the latest release was checked.` });
  }
  const scripts = isRec(m.scripts) ? m.scripts : {};
  const hooks = ['preinstall', 'install', 'postinstall'].filter((h) => typeof scripts[h] === 'string');
  if (hooks.length > 0) {
    findings.push({ severity: 'medium', kind: 'install-script', message: `Runs a script when it is installed (${hooks.join(', ')}). Read it before you start this server.` });
  }
  if (typeof m.deprecated === 'string' && m.deprecated) {
    findings.push({ severity: 'medium', kind: 'deprecated', message: `The author marked this release deprecated: "${clean(m.deprecated)}".` });
  }
  const repo = m.repository;
  const hasRepo = typeof repo === 'string' ? repo.length > 0 : isRec(repo) && typeof repo.url === 'string' && repo.url.length > 0;
  if (!hasRepo && typeof m.homepage !== 'string') {
    findings.push({ severity: 'low', kind: 'no-source', message: 'No source repository or homepage is listed, so the code cannot be matched to a public project.' });
  }
  return { version, findings };
}

async function pypiFacts(ref: PackageRef, fetcher: FetchLike, timeoutMs: number): Promise<Facts> {
  const exact = ref.requested !== '' && EXACT.test(ref.requested);
  const url = `https://${HOSTS.PyPI}/pypi/${encodeURIComponent(ref.name)}${exact ? `/${encodeURIComponent(ref.requested)}` : ''}/json`;
  const res = await getJson(fetcher, url, {}, timeoutMs);
  const findings: PackageFinding[] = [];
  if (res.status === 404) return { findings, notFound: true };
  if (!isRec(res.body)) throw new Error(`the registry answered ${res.status}`);
  const info = isRec(res.body.info) ? res.body.info : {};
  const version = typeof info.version === 'string' && VERSION.test(info.version) ? info.version : undefined;

  if (info.yanked === true) {
    const why = typeof info.yanked_reason === 'string' && info.yanked_reason ? `: "${clean(info.yanked_reason)}"` : '';
    findings.push({ severity: 'medium', kind: 'yanked', message: `This release was withdrawn by its author${why}.` });
  }
  const urls = isRec(info.project_urls) ? Object.values(info.project_urls) : [];
  if (urls.length === 0 && typeof info.home_page !== 'string') {
    findings.push({ severity: 'low', kind: 'no-source', message: 'No source repository or homepage is listed, so the code cannot be matched to a public project.' });
  }
  const files = Array.isArray(res.body.urls) ? res.body.urls : [];
  const stamp = files.map((f) => (isRec(f) && typeof f.upload_time_iso_8601 === 'string' ? Date.parse(f.upload_time_iso_8601) : NaN)).find((t) => Number.isFinite(t));
  if (stamp !== undefined) {
    const days = (Date.now() - stamp) / 86_400_000;
    if (days >= 0 && days < RECENT_DAYS) {
      findings.push({ severity: 'info', kind: 'recent', message: `This release was uploaded ${Math.max(0, Math.floor(days))} day${Math.floor(days) === 1 ? '' : 's'} ago. New releases have had less time for problems to be reported.` });
    }
  }
  return { version, findings };
}

const OSV_SEVERITY: Record<string, Severity> = { CRITICAL: 'high', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

async function osvFindings(ref: PackageRef, version: string, fetcher: FetchLike, timeoutMs: number): Promise<PackageFinding[]> {
  const res = await getJson(fetcher, `https://${HOSTS.osv}/v1/query`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ version, package: { name: ref.name, ecosystem: ref.ecosystem } }),
  }, timeoutMs);
  if (!isRec(res.body)) throw new Error(`OSV answered ${res.status}`);
  const vulns = Array.isArray(res.body.vulns) ? res.body.vulns.filter(isRec) : [];
  const findings: PackageFinding[] = [];

  const malicious = vulns.filter((v) => typeof v.id === 'string' && v.id.startsWith('MAL-'));
  if (malicious.length > 0) {
    findings.push({
      severity: 'high',
      kind: 'malicious',
      message: 'Reported as a malicious package. Do not run it.',
      ids: malicious.slice(0, 5).map((v) => clean(v.id, 40)),
    });
  }
  const rest = vulns.filter((v) => !malicious.includes(v));
  if (rest.length > 0) {
    const rank = { high: 3, medium: 2, low: 1, info: 0 } as const;
    let worst: Severity = 'low';
    for (const v of rest) {
      const db = isRec(v.database_specific) ? v.database_specific : {};
      const level = OSV_SEVERITY[String(db.severity ?? '').toUpperCase()] ?? 'medium';
      if (rank[level] > rank[worst]) worst = level;
    }
    const first = rest[0] as Rec;
    const summary = typeof first.summary === 'string' ? ` Example: "${clean(first.summary, 100)}".` : '';
    findings.push({
      severity: worst,
      kind: 'vulnerability',
      message: `${rest.length} known vulnerabilit${rest.length === 1 ? 'y' : 'ies'} in this version.${summary}`,
      ids: rest.slice(0, 5).map((v) => clean(v.id, 40)),
    });
  }
  return findings;
}

/** Look up one package. Network or parse problems come back as `error`, never as a thrown exception. */
export async function checkPackage(
  ref: PackageRef,
  opts: { fetch: FetchLike; timeoutMs?: number },
): Promise<{ version?: string; findings: PackageFinding[]; error?: string }> {
  const timeoutMs = opts.timeoutMs ?? 10_000;
  try {
    const facts = ref.ecosystem === 'npm' ? await npmFacts(ref, opts.fetch, timeoutMs) : await pypiFacts(ref, opts.fetch, timeoutMs);
    if (facts.notFound) {
      return {
        findings: [{ severity: 'low', kind: 'not-found', message: `Not on the public ${ref.ecosystem} registry. It may be a private package, or a mistyped name that someone else could register.` }],
      };
    }
    const findings = [...facts.findings];
    const version = facts.version ?? (EXACT.test(ref.requested) ? ref.requested : undefined);
    if (version) findings.push(...(await osvFindings(ref, version, opts.fetch, timeoutMs)));
    const order = { high: 0, medium: 1, low: 2, info: 3 } as const;
    findings.sort((a, b) => order[a.severity] - order[b.severity]);
    return { version, findings };
  } catch (err) {
    const reason = err instanceof Error && err.name === 'AbortError' ? 'timed out' : clean(err instanceof Error ? err.message : err, 80);
    return { findings: [], error: reason };
  }
}

// ---------------------------------------------------------------- output

const label: Record<Severity, string> = { high: 'HIGH  ', medium: 'MEDIUM', low: 'LOW   ', info: 'INFO  ' };

export function formatPackages(results: PackageResult[], skipped: { file: string; server: string; reason: string }[]): string {
  const out: string[] = [];
  const withFindings = results.filter((r) => r.findings.some((f) => f.severity !== 'info')).length;
  out.push(`Looked up ${results.length} package${results.length === 1 ? '' : 's'}: ${withFindings} with something to review.`);
  for (const r of results) {
    out.push('');
    out.push(`${r.file}: ${r.server}  ${r.ecosystem} ${r.name}${r.version ? ` ${r.version}` : ''}`);
    if (r.error) {
      out.push(`  Could not check: ${r.error}`);
      continue;
    }
    if (r.findings.length === 0) out.push('  Nothing found in the public records.');
    for (const f of r.findings) out.push(`  ${label[f.severity]} ${f.message}${f.ids?.length ? ` (${f.ids.join(', ')})` : ''}`);
  }
  if (skipped.length > 0) {
    out.push('');
    for (const s of skipped) out.push(`Skipped ${s.file}: ${s.server} (${s.reason})`);
  }
  out.push('');
  out.push('These are indicators from public records, not proof. Most malicious packages are reported only after they have been used, so a clean result does not mean a package is safe. Text above that comes from a package is shortened and shown as data.');
  return out.join('\n');
}

export function worstSeverity(results: PackageResult[]): Severity | undefined {
  const rank: Severity[] = ['high', 'medium', 'low', 'info'];
  let best = 4;
  for (const r of results) for (const f of r.findings) best = Math.min(best, rank.indexOf(f.severity));
  return best === 4 ? undefined : rank[best];
}
