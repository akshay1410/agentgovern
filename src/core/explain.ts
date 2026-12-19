import { owaspLabel, OWASP_URL } from './owasp';
import { rules } from './rules';
import type { Rule } from './types';

const CODES = { red: 31, yellow: 33, cyan: 36, dim: 2, bold: 1 } as const;
const paint = (on: boolean, style: keyof typeof CODES, text: string): string =>
  on ? `\u001b[${CODES[style]}m${text}\u001b[0m` : text;

function sev(on: boolean, s: Rule['severity']): string {
  const style = s === 'high' ? 'red' : s === 'medium' ? 'yellow' : 'cyan';
  return paint(on, style, s.toUpperCase().padEnd(6));
}

export function findRule(id: string): Rule | undefined {
  const wanted = id.trim().toUpperCase();
  return rules.find((r) => r.id === wanted);
}

export function formatRuleList(color: boolean): string {
  const out = [paint(color, 'bold', `${rules.length} rules`), ''];
  for (const r of rules) {
    out.push(`  ${r.id}  ${sev(color, r.severity)} ${r.control.padEnd(14)} ${r.covers}`);
  }
  out.push('', paint(color, 'dim', 'Run "agentgovern explain <id>" for the reasoning and the fix.'));
  return out.join('\n');
}

export function formatRuleExplain(rule: Rule, color: boolean): string {
  const out = [
    `${paint(color, 'bold', rule.id)}  ${rule.title}`,
    `${sev(color, rule.severity)} ${rule.control}${rule.severityNote ? `  (${rule.severityNote})` : ''}`,
    '',
    paint(color, 'bold', 'Why it matters'),
    `  ${rule.rationale}`,
    '',
    paint(color, 'bold', 'Fix'),
    `  ${rule.fix}`,
  ];
  if (rule.owasp?.length) {
    out.push('', paint(color, 'bold', 'OWASP MCP Top 10'), ...rule.owasp.map((o) => `  ${owaspLabel(o)}`), `  ${OWASP_URL}`);
  }
  out.push('', paint(color, 'bold', 'Read more'), ...rule.sources.map((s) => `  ${s}`));
  out.push(
    '',
    paint(color, 'dim', `To hide it for one server: add {"rule": "${rule.id}", "server": "<name>", "reason": "..."} to "suppress" in .apc.json.`),
  );
  return out.join('\n');
}
