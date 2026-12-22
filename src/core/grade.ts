import type { Finding } from './types';

/**
 * A letter for how clean the config files that were read are. It counts findings only. It says
 * nothing about the servers' own code, the model, or anything outside these files.
 */

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface GradeResult {
  grade: Grade;
  /** 0 to 100. */
  score: number;
  high: number;
  medium: number;
  low: number;
}

const WEIGHT = { high: 10, medium: 4, low: 1 } as const;

export function gradeFindings(findings: Finding[]): GradeResult {
  const high = findings.filter((f) => f.severity === 'high').length;
  const medium = findings.filter((f) => f.severity === 'medium').length;
  const low = findings.filter((f) => f.severity === 'low').length;
  const score = Math.max(0, 100 - high * WEIGHT.high - medium * WEIGHT.medium - low * WEIGHT.low);
  let grade: Grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 45 ? 'D' : 'F';
  // A high finding means something serious is open, whatever else is clean.
  const order: Grade[] = ['A', 'B', 'C', 'D', 'F'];
  const cap = (g: Grade): void => {
    if (order.indexOf(g) > order.indexOf(grade)) grade = g;
  };
  if (high >= 1) cap('C');
  if (high >= 2) cap('D');
  if (high >= 4) cap('F');
  return { grade, score, high, medium, low };
}

const COLOURS: Record<Grade, string> = { A: '#3fb950', B: '#97ca00', C: '#dfb317', D: '#fe7d37', F: '#e05d44' };

function escapeXml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/** A flat badge drawn here, so no outside service sees the grade. */
export function badgeSvg(result: GradeResult, label = 'agent config'): string {
  const right = result.grade;
  const lw = Math.round(label.length * 6.4 + 14);
  const rw = 26;
  const w = lw + rw;
  const colour = COLOURS[result.grade];
  const title = escapeXml(`${label}: grade ${right} (${result.score}/100), ${result.high} high, ${result.medium} medium, ${result.low} low`);
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${title}">`,
    `<title>${title}</title>`,
    '<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>',
    `<clipPath id="r"><rect width="${w}" height="20" rx="3" fill="#fff"/></clipPath>`,
    '<g clip-path="url(#r)">',
    `<rect width="${lw}" height="20" fill="#555"/>`,
    `<rect x="${lw}" width="${rw}" height="20" fill="${colour}"/>`,
    `<rect width="${w}" height="20" fill="url(#s)"/>`,
    '</g>',
    '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">',
    `<text x="${lw / 2}" y="14">${escapeXml(label)}</text>`,
    `<text x="${lw + rw / 2}" y="14" font-weight="bold">${escapeXml(right)}</text>`,
    '</g>',
    '</svg>',
  ].join('');
}
