import type { ServerEntry } from './types';

const SECRET_KEY =
  /(token|secret|passw(or)?d|api[-_]?key|apikey|authorization|bearer|credential|private[-_]?key|access[-_]?key)/i;
const NON_SECRET_SUFFIX = /(^|[-_])(url|uri|host|port|path|file|dir|endpoint|name|region|id)$/i;

const VALUE_PATTERNS: RegExp[] = [
  /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}$/,
  /^github_pat_[A-Za-z0-9_]{40,}$/,
  /^sk-[A-Za-z0-9_-]{20,}$/,
  /^xox[abprs]-[A-Za-z0-9-]{10,}$/,
  /^AKIA[0-9A-Z]{16}$/,
  /^AIza[0-9A-Za-z_-]{35}$/,
  /^glpat-[A-Za-z0-9_-]{20,}$/,
  /^eyJ[\w-]+\.[\w-]+\.[\w-]*$/,
];

const PLACEHOLDER =
  /^(<.*>|\[.*\]|your[-_ ].*|x{3,}|\*+|\.{3}|changeme|replace[-_ ]?me|todo|none|null|true|false|\d+)$/i;

/** True when the value points at a variable or prompt instead of holding a secret. */
export function isReference(value: string): boolean {
  return /\$\{[^}]+\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%/.test(value);
}

function stripScheme(value: string): string {
  return value.replace(/^(bearer|basic|token)\s+/i, '');
}

export function looksLikeSecret(key: string, rawValue: string): boolean {
  const value = stripScheme(rawValue.trim());
  if (!value || isReference(value) || PLACEHOLDER.test(value)) return false;
  if (VALUE_PATTERNS.some((p) => p.test(value))) return true;
  return SECRET_KEY.test(key) && !NON_SECRET_SUFFIX.test(key) && value.length >= 8;
}

export function isSecretKey(key: string): boolean {
  return SECRET_KEY.test(key) && !NON_SECRET_SUFFIX.test(key);
}

/** True when a value is a URL carrying a password, such as postgres://user:pw@host/db. */
export function urlHasPassword(value: string): boolean {
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^\s/@:]*:([^\s/@]+)@/i.exec(value.trim());
  const pw = m?.[1];
  return pw !== undefined && !isReference(pw) && !PLACEHOLDER.test(pw);
}

/**
 * Describes where a server config holds a credential written in the file.
 * Returns locations only. The secret values are never returned.
 */
export function inlineCredentialLocations(server: ServerEntry): string[] {
  const found = new Set<string>();

  for (const [key, value] of Object.entries(server.env)) {
    if (looksLikeSecret(key, value) || urlHasPassword(value)) found.add(`env ${key}`);
  }
  for (const [key, value] of Object.entries(server.headers)) {
    if (looksLikeSecret(key, value)) found.add(`header ${key}`);
  }

  const args = server.args;
  args.forEach((arg, i) => {
    if (urlHasPassword(arg) || urlHasPassword(arg.replace(/^--?[\w-]+=/, ''))) {
      found.add('argument (URL with password)');
      return;
    }
    let m = /^--?([\w-]+)=(.*)$/.exec(arg);
    if (m && looksLikeSecret(m[1] as string, m[2] as string)) {
      found.add(`argument --${m[1]}`);
      return;
    }
    m = /^--?([\w-]+)$/.exec(arg);
    const next = args[i + 1];
    if (m && next !== undefined && !next.startsWith('-') && looksLikeSecret(m[1] as string, next)) {
      found.add(`argument --${m[1]}`);
      return;
    }
    m = /^([A-Za-z_]\w*)=(.+)$/.exec(arg);
    if (m && looksLikeSecret(m[1] as string, m[2] as string)) {
      found.add(`argument ${m[1]}`);
      return;
    }
    m = /^([\w-]+):\s*(.+)$/.exec(arg);
    if (m && !(m[2] as string).startsWith('//') && looksLikeSecret(m[1] as string, m[2] as string)) {
      found.add(`argument ${m[1]}`);
      return;
    }
    if (looksLikeSecret('', arg)) found.add('argument (value)');
  });

  if (server.url) {
    try {
      const u = new URL(server.url);
      if (u.password || (u.username && looksLikeSecret('', u.username))) found.add('URL credentials');
      for (const [key, value] of u.searchParams) {
        if (looksLikeSecret(key, value)) found.add(`URL query ${key}`);
      }
    } catch {
      // Not a parsable URL; nothing to check.
    }
  }
  return [...found];
}

/** Token shapes that can sit anywhere in a line of text, so they are not anchored. */
const TEXT_PATTERNS: Array<[RegExp, string]> = [
  [/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}/, 'a GitHub token'],
  [/\bgithub_pat_[A-Za-z0-9_]{40,}/, 'a GitHub token'],
  [/\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}/, 'an API key (sk-)'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/, 'a Slack token'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'an AWS access key id'],
  [/\bAIza[0-9A-Za-z_-]{35}/, 'a Google API key'],
  [/\bglpat-[A-Za-z0-9_-]{20,}/, 'a GitLab token'],
  [/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/, 'a JSON web token'],
  [/-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----/, 'a private key'],
];

const TEXT_ASSIGNMENT =
  /([A-Za-z0-9_.-]*(?:token|secret|passw(?:or)?d|api[-_]?key|apikey|credential|access[-_]?key|private[-_]?key)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']?([^\s"'`<>,;)]{16,})/i;

export interface SecretMatch {
  kind: string;
  /** The matched text. Callers must never print it. */
  value: string;
}

/**
 * The credentials a line of text holds, with the matched value so callers can count distinct
 * secrets. The value must never be printed. Set `assignments: false` for very long lines, where the
 * assignment pattern is slow.
 */
export function secretMatchesInText(line: string, opts: { assignments?: boolean } = {}): SecretMatch[] {
  const out: SecretMatch[] = [];
  for (const [pattern, kind] of TEXT_PATTERNS) {
    const m = pattern.exec(line);
    if (m) out.push({ kind, value: m[0] });
  }
  if (out.length > 0 || opts.assignments === false) return out;
  const m = TEXT_ASSIGNMENT.exec(line);
  const value = m?.[2] ?? '';
  // Prose and code that only names a variable has no digits; a real secret nearly always mixes letters and digits.
  if (m && /[A-Za-z]/.test(value) && /\d/.test(value) && looksLikeSecret(m[1] ?? '', value)) {
    out.push({ kind: 'a secret assigned to a variable', value });
  }
  return out;
}

/** What kinds of credential a line of text holds. Never returns the value itself. */
export function secretKindsInText(line: string): string[] {
  return secretMatchesInText(line).map((m) => m.kind);
}
