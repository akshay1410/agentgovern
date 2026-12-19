import { groupFindings, runSummary, summaryLine } from './group';
import { rules } from './rules';
import { summarise } from './summary';
import type { Finding, ScanResult } from './types';

export interface TextOptions {
  color: boolean;
  /** Include the reasoning and reference link for each finding. */
  verbose?: boolean;
  /** Wrap long lines to this many columns. Omit to leave lines unwrapped. */
  width?: number;
}

const CODES = { red: 31, yellow: 33, cyan: 36, dim: 2, bold: 1 } as const;

function paint(on: boolean, style: keyof typeof CODES, text: string): string {
  return on ? `\u001b[${CODES[style]}m${text}\u001b[0m` : text;
}

function severityStyle(s: Finding['severity']): keyof typeof CODES {
  return s === 'high' ? 'red' : s === 'medium' ? 'yellow' : 'cyan';
}

function wrap(text: string, width: number | undefined, indent: number): string[] {
  const pad = ' '.repeat(indent);
  if (!width || width < indent + 24) return [pad + text];
  const max = width - indent;
  const lines: string[] = [];
  let current = '';
  for (const word of text.split(/\s+/)) {
    if (current && current.length + 1 + word.length > max) {
      lines.push(pad + current);
      current = word;
    } else {
      current = current ? `${current} ${word}` : word;
    }
  }
  if (current) lines.push(pad + current);
  return lines;
}

export const DISCLAIMER =
  'These are indicators from the config file only. A clean result does not mean the setup is safe: the tool cannot see what a server does at runtime.';

function controlLabel(status: string, count: number): string {
  if (status === 'not-assessable') return 'not assessable from a config file';
  if (status === 'findings') return `${count} finding${count === 1 ? '' : 's'}`;
  return 'no findings';
}

export function formatText(result: ScanResult, opts: TextOptions): string {
  const c = opts.color;
  const w = opts.width;
  const out: string[] = [];
  const explained = new Set<string>();

  out.push(paint(c, 'bold', summaryLine(runSummary(result, rules.length))), '');
  for (const file of result.files) {
    const active = file.servers.filter((s) => !s.disabled).length;
    const settingsOnly = active === 0 && (file.instructions || file.agent || file.vscode);
    out.push(
      paint(c, 'bold', file.path) +
        paint(c, 'dim', settingsOnly ? `  ${file.client}` : `  ${file.client}, ${active} server${active === 1 ? '' : 's'}`),
    );
    for (const note of file.warnings) out.push(...wrap(`Note: ${note}`, w, 2));

    const summary = summarise(file);
    if (summary.known.length > 0 || summary.unknown.length > 0) {
      out.push('', paint(c, 'bold', '  What this setup lets an agent do'));
      for (const s of summary.known) {
        out.push(...wrap(`${s.name} (${s.label}): ${s.can.join('; ')}`, w, 4));
        if (s.unattended) {
          out.push(paint(c, 'red', `      Runs without asking: ${s.unattended}`));
        }
      }
      if (summary.unknown.length > 0) {
        out.push(...wrap(`Not recognised, so not described: ${summary.unknown.join(', ')}`, w, 4));
      }
    }

    const forFile = result.findings.filter((f) => f.file === file.path);
    out.push('', paint(c, 'bold', `  Findings (${forFile.length})`));
    if (forFile.length === 0) out.push('    none');
    for (const group of groupFindings(forFile)) {
      const f = group.first;
      const tag = paint(c, severityStyle(f.severity), f.severity.toUpperCase().padEnd(6));
      const times = group.items.length > 1 ? paint(c, 'dim', `  (${group.items.length} places)`) : '';
      out.push(`    ${tag}  ${f.title}${times}`);
      const meta = [f.ruleId, f.control, f.owasp?.length ? `OWASP ${f.owasp.join(' ')}` : null].filter(Boolean).join(', ');
      out.push(paint(c, 'dim', `            ${meta}`));
      for (const item of group.items) {
        const place = item.line ? `${item.file}:${item.line}` : item.pointer ? `${item.file} ${item.pointer}` : null;
        const where = [place, item.server ? `server ${item.server}` : null].filter(Boolean).join(', ');
        if (group.items.length > 1 || where) out.push(paint(c, 'dim', `            ${where || item.file}`));
        out.push(...wrap(item.message, w, 14));
      }
      out.push(...wrap(`Fix: ${f.fix}`, w, 12));
      if (opts.verbose && !explained.has(f.ruleId)) {
        explained.add(f.ruleId);
        out.push(...wrap(`Why: ${f.rationale}`, w, 12));
        if (f.learnMore) out.push(`            More: ${f.learnMore}`);
      }
      out.push('');
    }
    out.push('');
  }

  if (result.suppressed?.length) {
    out.push(paint(c, 'dim', `${result.suppressed.length} finding${result.suppressed.length === 1 ? '' : 's'} hidden by your config (.apc.json or --ignore).`), '');
  }
  for (const note of result.notes ?? []) out.push(...wrap(`Note: ${note}`, w, 0), '');
  out.push(paint(c, 'bold', 'Controls'));
  for (const s of result.controls) {
    out.push(`  ${s.control.padEnd(14)} ${controlLabel(s.status, s.count)}`);
  }
  if (result.findings.length > 0) {
    out.push(
      '',
      paint(
        c,
        'dim',
        [
          opts.verbose ? null : 'Run with --verbose for the reasoning behind each finding.',
          'Accept a finding you have reviewed: agentgovern ignore <rule> --server <name> --reason "why".',
        ]
          .filter(Boolean)
          .join('\n'),
      ),
    );
  }
  out.push('', paint(c, 'dim', DISCLAIMER));
  return out.join('\n');
}

/** Version of the `--format json` layout. Bumped only for a breaking change; new fields are additive. */
export const JSON_SCHEMA_VERSION = 1;

export function formatJson(result: ScanResult, toolVersion?: string): string {
  return JSON.stringify(
    {
      schemaVersion: JSON_SCHEMA_VERSION,
      ...(toolVersion ? { tool: { name: 'agentgovern', version: toolVersion } } : {}),
      files: result.files.map((f) => ({
        path: f.path,
        client: f.client,
        servers: f.servers.map((s) => s.name),
        warnings: f.warnings,
        summary: summarise(f),
      })),
      findings: result.findings,
      controls: result.controls,
      ...(result.suppressed ? { suppressed: result.suppressed } : {}),
      ...(result.notes ? { notes: result.notes } : {}),
      run: runSummary(result, rules.length),
      disclaimer: DISCLAIMER,
    },
    null,
    2,
  );
}

export function formatMarkdown(result: ScanResult): string {
  const out: string[] = ['# AgentGovern', ''];
  for (const file of result.files) {
    out.push(`## ${file.path}`, '', `${file.client}`, '');
    const summary = summarise(file);
    if (summary.known.length > 0 || summary.unknown.length > 0) {
      out.push('### What this setup lets an agent do', '');
      for (const s of summary.known) {
        const unattended = s.unattended ? ` Runs without asking: ${s.unattended}.` : '';
        out.push(`- **${s.name}** (${s.label}): ${s.can.join('; ')}.${unattended}`);
      }
      if (summary.unknown.length > 0) {
        out.push(`- Not recognised, so not described: ${summary.unknown.join(', ')}`);
      }
      out.push('');
    }
    const forFile = result.findings.filter((f) => f.file === file.path);
    out.push(`### Findings (${forFile.length})`, '');
    if (forFile.length === 0) out.push('None.', '');
    for (const f of forFile) {
      const where = `${f.line ? `, ${f.file}:${f.line}` : ''}${f.server ? `, server \`${f.server}\`` : ''}`;
      out.push(
        `- **${f.severity.toUpperCase()}** ${f.title} (\`${f.ruleId}\`, ${f.control}${where}${f.owasp?.length ? `, OWASP ${f.owasp.join(' ')}` : ''})`,
        `  - ${f.message}`,
        `  - Fix: ${f.fix}`,
      );
    }
    out.push('');
  }
  if (result.suppressed?.length) out.push(`_${result.suppressed.length} finding(s) hidden by the config._`, '');
  out.push('## Controls', '', '| Control | Status |', '| --- | --- |');
  for (const s of result.controls) out.push(`| ${s.control} | ${controlLabel(s.status, s.count)} |`);
  out.push('', `_${DISCLAIMER}_`, '');
  return out.join('\n');
}
