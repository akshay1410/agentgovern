import { identify, type CapabilityClass } from './profiles';
import type { ConfigFile, Finding, ScanResult } from './types';

/**
 * "If this setup is hijacked": what an agent could reach and do if text it reads steers it.
 * Built only from the config files and the findings. It is a worst case, not a prediction.
 */

export interface BlastServer {
  name: string;
  label: string;
  file: string;
  can: string[];
  /** What runs without asking, in words. Null when nothing is auto-approved. */
  unattended: string | null;
}

export interface BlastReport {
  /** Where steering text can come in: servers that read content other people write. */
  start: BlastServer[];
  /** What the agent could then reach: servers that hold your private data. */
  reach: BlastServer[];
  /** How data could leave or an action could land outside: servers that can send or act. */
  exit: BlastServer[];
  /** Servers the tool does not recognise, so it cannot say what they reach. */
  unknown: string[];
  /** All three classes are present, so one hijack can read, carry and send. */
  fullPath: boolean;
  /** Findings that widen what a hijacked agent reaches, as `server: message` or `file: message`. */
  widened: string[];
  /** Why actions may run without asking. */
  unattended: string[];
  /** Instruction files from the project: anyone who can change them steers the agent. */
  instructionFiles: number;
  /** Where to break the path first. */
  cut: string[];
}

const WIDE_RULES = new Set(['APC-AZ-001', 'APC-AZ-002', 'APC-AZ-003', 'APC-AZ-006', 'APC-AZ-008', 'APC-AZ-009', 'APC-CT-011', 'APC-CT-016']);
const NO_PROMPT_RULES = new Set(['APC-AP-002', 'APC-AP-003', 'APC-AP-004', 'APC-AP-005', 'APC-AP-007', 'APC-CT-012']);

function describe(finding: Finding): string {
  return `${finding.server ?? finding.file}: ${finding.message.replace(/\.$/, '')}`;
}

export function blastRadius(result: ScanResult): BlastReport {
  const has = (cls: CapabilityClass) => (s: ReturnType<typeof classify>[number]) => s.classes.includes(cls);
  const all = classify(result.files);
  const toServer = (s: (typeof all)[number]): BlastServer => ({ name: s.name, label: s.label, file: s.file, can: s.can, unattended: s.unattended });
  const start = all.filter(has('untrusted-content')).map(toServer);
  const reach = all.filter(has('private-data')).map(toServer);
  const exit = all.filter(has('outbound')).map(toServer);
  const unknown = [...new Set(result.files.flatMap((f) => f.servers.filter((s) => !s.disabled && !identify(s)).map((s) => s.name)))];
  const fullPath = start.length > 0 && reach.length > 0 && exit.length > 0;
  const widened = result.findings.filter((f) => WIDE_RULES.has(f.ruleId)).map(describe);
  const unattended = [
    ...all.filter((s) => s.unattended).map((s) => `${s.name} runs ${s.unattended} without asking`),
    ...result.findings.filter((f) => NO_PROMPT_RULES.has(f.ruleId)).map(describe),
  ];
  const instructionFiles = result.files.filter((f) => f.instructions && f.instructions.scope === 'project').length;
  return { start, reach, exit, unknown, fullPath, widened, unattended: [...new Set(unattended)], instructionFiles, cut: cutOptions(start, reach, exit, fullPath) };
}

function classify(files: ConfigFile[]): { name: string; label: string; file: string; can: string[]; classes: CapabilityClass[]; unattended: string | null }[] {
  const out = [];
  for (const file of files) {
    for (const server of file.servers) {
      if (server.disabled) continue;
      const profile = identify(server);
      if (!profile) continue;
      let unattended: string | null = null;
      if (server.trusted || server.autoApprove === '*') unattended = 'every tool';
      else if (server.autoApprove) unattended = server.autoApprove.join(', ');
      out.push({ name: server.name, label: profile.label, file: file.path, can: profile.can, classes: profile.classes, unattended });
    }
  }
  return out;
}

function names(list: BlastServer[]): string {
  return [...new Set(list.map((s) => s.name))].join(', ');
}

function cutOptions(start: BlastServer[], reach: BlastServer[], exit: BlastServer[], fullPath: boolean): string[] {
  if (!fullPath) return [];
  const options: string[] = [];
  const common = [...new Set(start.map((s) => s.name))].filter((n) => reach.some((s) => s.name === n) && exit.some((s) => s.name === n));
  if (common.length > 0) {
    options.push(`${common.join(', ')} alone covers all three. Give it a read-only token limited to the repositories it needs.`);
  }
  const lists: [string, BlastServer[]][] = [
    ['reading text other people write', start],
    ['reaching your private data', reach],
    ['a way out', exit],
  ];
  const [label, smallest] = lists.reduce((a, b) => (new Set(b[1].map((s) => s.name)).size < new Set(a[1].map((s) => s.name)).size ? b : a));
  // When one server covers all three, removing a list's servers means removing that one; the first option already says so.
  if (common.length === 0) {
    options.push(`Fewest servers to change: ${label} comes only from ${names(smallest)}. Remove it from this session, or make every call to it ask first.`);
  }
  options.push('Or keep the three in separate sessions, so no single agent has all of them.');
  return options;
}

function bullets(list: BlastServer[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const s of list) {
    if (seen.has(s.name)) continue;
    seen.add(s.name);
    out.push(`  - ${s.name} (${s.label})`);
  }
  return out;
}

function capabilities(report: BlastReport): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const s of [...report.start, ...report.reach, ...report.exit]) {
    if (seen.has(s.name)) continue;
    seen.add(s.name);
    out.push(`  - ${s.name}: ${s.can.join('; ')}`);
  }
  return out;
}

export function formatBlast(report: BlastReport): string {
  const lines: string[] = ['If this setup is hijacked', 'A worst case worked out from the config alone. It is not a prediction and not a test.', ''];
  const nothing = report.start.length + report.reach.length + report.exit.length === 0;
  if (nothing) {
    lines.push('No server in these files is one the tool recognises as reading outside text, holding private data or sending data out.');
  } else {
    lines.push('Steering text could come in through (content other people can write):');
    lines.push(...(report.start.length ? bullets(report.start) : ['  - nothing recognised']));
    lines.push('', 'The agent could then reach (your private data):');
    lines.push(...(report.reach.length ? bullets(report.reach) : ['  - nothing recognised']));
    lines.push('', 'And send data or act outside through:');
    lines.push(...(report.exit.length ? bullets(report.exit) : ['  - nothing recognised']));
    lines.push('', 'What each of them can do:', ...capabilities(report));
  }
  if (report.widened.length > 0) {
    lines.push('', 'Reach wider than it needs to be:');
    for (const w of report.widened) lines.push(`  - ${w}`);
  }
  lines.push('', 'Without asking you:');
  if (report.unattended.length > 0) for (const u of report.unattended) lines.push(`  - ${u}`);
  else lines.push('  - nothing is approved in advance in these files, so each call can stop at a prompt (if the client shows one)');
  if (report.instructionFiles > 0) {
    lines.push('', `${report.instructionFiles} instruction file${report.instructionFiles === 1 ? '' : 's'} in the project steer${report.instructionFiles === 1 ? 's' : ''} the agent. Anyone who can change them, or a pull request that does, steers it too.`);
  }
  if (report.unknown.length > 0) lines.push('', `Not recognised, so not counted: ${report.unknown.join(', ')}. Any of them could add to the above.`);
  lines.push('');
  if (report.fullPath) {
    lines.push(
      'Worst case: one poisoned page, issue or file the agent reads could tell it to read your private data and send it out, all in one session.',
      '',
      'To break the path:',
      ...report.cut.map((c) => `  - ${c}`),
    );
  } else if (!nothing) {
    const missing = [report.start.length === 0 ? 'outside text' : '', report.reach.length === 0 ? 'private data' : '', report.exit.length === 0 ? 'a way out' : ''].filter(Boolean);
    lines.push(`No full path from what is recognised: ${missing.join(' and ')} ${missing.length === 1 ? 'is' : 'are'} missing. Adding a server later can complete it.`);
  }
  return lines.join('\n');
}

const SAFE = (s: string): string => s.replace(/["[\]()<>|{}`\\]/g, ' ').replace(/\s+/g, ' ').trim();

/** A Mermaid flowchart of the same story: where it comes in, the agent, what it reaches, how it leaves. */
export function blastMermaid(report: BlastReport): string {
  const out: string[] = ['flowchart LR'];
  const group = (id: string, title: string, list: BlastServer[]): void => {
    out.push(`  subgraph ${id}["${title}"]`);
    if (list.length === 0) out.push(`    ${id}_none["none recognised"]`);
    const seen = new Set<string>();
    list.forEach((s, i) => {
      if (seen.has(s.name)) return;
      seen.add(s.name);
      out.push(`    ${id}_${i}["${SAFE(s.name)}"]${s.unattended ? ':::open' : ''}`);
    });
    out.push('  end');
  };
  group('IN', 'Text others can write', report.start);
  out.push('  AGENT(("Agent"))');
  group('DATA', 'Your private data', report.reach);
  group('OUT', 'A way out', report.exit);
  out.push('  IN --> AGENT', '  AGENT --> DATA', `  AGENT ${report.fullPath ? '==>' : '-.->'} OUT`);
  if (report.fullPath) out.push('  DATA -. "can be carried out" .-> OUT');
  out.push('  classDef open stroke:#c00,stroke-width:2px');
  return out.join('\n');
}

export function blastMarkdown(report: BlastReport): string {
  return `${['## If this setup is hijacked', '', '```mermaid', blastMermaid(report), '```', '', '```text', formatBlast(report), '```'].join('\n')}\n`;
}
