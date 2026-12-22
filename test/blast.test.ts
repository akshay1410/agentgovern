import { describe, expect, it } from 'vitest';
import { blastMarkdown, blastMermaid, blastRadius, formatBlast } from '../src/core/blast';
import { scan } from '../src/core/engine';
import { badgeSvg, gradeFindings } from '../src/core/grade';
import { hardenFiles } from '../src/core/harden';
import { parseConfig } from '../src/core/parse';
import type { Finding } from '../src/core/types';

const scanJson = (mcpServers: Record<string, unknown>) => scan([parseConfig('.mcp.json', JSON.stringify({ mcpServers }), { user: false })]);

const finding = (severity: Finding['severity']): Finding =>
  ({ ruleId: 'APC-X-000', control: 'identity', severity, title: 't', message: 'm', file: 'f' }) as Finding;

describe('blastRadius', () => {
  it('finds a full path when one server reads outside text, holds private data and can send', () => {
    const r = blastRadius(scanJson({ github: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'] } }));
    expect(r.fullPath).toBe(true);
    expect(r.start.map((s) => s.name)).toContain('github');
    expect(r.cut.join(' ')).toContain('github alone covers all three');
    expect(formatBlast(r)).toContain('Worst case');
  });

  it('is not a full path without a way out, and says what is missing', () => {
    const r = blastRadius(scanJson({ files: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp/work'] } }));
    expect(r.fullPath).toBe(false);
    expect(r.cut).toEqual([]);
    expect(formatBlast(r)).toContain('No full path');
  });

  it('lists servers it cannot recognise instead of guessing', () => {
    const r = blastRadius(scanJson({ mine: { command: 'node', args: ['server.js'] } }));
    expect(r.unknown).toEqual(['mine']);
    expect(formatBlast(r)).toContain('Not recognised');
  });

  it('ignores disabled servers', () => {
    const r = blastRadius(scanJson({ github: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], disabled: true } }));
    expect(r.start).toEqual([]);
    expect(r.fullPath).toBe(false);
  });

  it('reports what runs without asking', () => {
    const r = blastRadius(scanJson({ web: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-fetch'], autoApprove: ['*'] } }));
    expect(r.unattended.join(' ')).toMatch(/without asking|auto/i);
  });

  it('makes a Mermaid flowchart with escaped names and a markdown wrapper', () => {
    const r = blastRadius(scanJson({ github: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'] } }));
    const m = blastMermaid(r);
    expect(m.startsWith('flowchart LR')).toBe(true);
    expect(m).toContain('subgraph IN');
    expect(m).toContain('AGENT ==> OUT');
    const md = blastMarkdown(r);
    expect(md).toContain('```mermaid');
    expect(md.match(/```/g)?.length).toBe(4);
    const odd = blastMermaid({ ...r, start: [{ name: 'a"b[c]', label: 'x', file: 'f', can: [], unattended: null }] });
    expect(odd).not.toMatch(/a"b/);
  });
});

describe('gradeFindings', () => {
  it('gives A for no findings and lowers the grade as findings pile up', () => {
    expect(gradeFindings([]).grade).toBe('A');
    expect(gradeFindings(Array.from({ length: 3 }, () => finding('medium'))).grade).toBe('B');
    expect(gradeFindings(Array.from({ length: 6 }, () => finding('medium'))).grade).toBe('C');
  });

  it('never gives better than C with a high finding, D with two, F with four', () => {
    expect(gradeFindings([finding('high')]).grade).toBe('C');
    expect(gradeFindings([finding('high'), finding('high')]).grade).toBe('D');
    expect(gradeFindings(Array.from({ length: 4 }, () => finding('high'))).grade).toBe('F');
  });

  it('keeps the score between 0 and 100', () => {
    expect(gradeFindings(Array.from({ length: 50 }, () => finding('high'))).score).toBe(0);
    expect(gradeFindings([]).score).toBe(100);
  });

  it('counts each severity', () => {
    const g = gradeFindings([finding('high'), finding('medium'), finding('low'), finding('low')]);
    expect([g.high, g.medium, g.low]).toEqual([1, 1, 2]);
  });
});

describe('badgeSvg', () => {
  it('draws a well-formed badge and escapes the label', () => {
    const svg = badgeSvg(gradeFindings([finding('high')]), 'a<b>&"c');
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg.endsWith('</svg>')).toBe(true);
    expect(svg).not.toContain('a<b>');
    expect(svg).toContain('a&lt;b&gt;&amp;&quot;c');
    expect(svg).not.toMatch(/<script|http:\/\/(?!www\.w3\.org)/);
  });
});

describe('hardenFiles', () => {
  it('gives valid JSON for Claude Code with deny rules for secrets and network tools', () => {
    const [file] = hardenFiles(['claude']);
    const json = JSON.parse(file?.content ?? '') as { permissions: { deny: string[]; ask: string[] } };
    expect(file?.path).toBe('.claude/settings.json');
    expect(json.permissions.deny).toEqual(expect.arrayContaining(['Read(./.env)', 'Read(~/.ssh/**)', 'Bash(curl:*)']));
    expect(json.permissions.ask).toContain('Bash(git push:*)');
  });

  it('gives a Codex config that keeps the sandbox on and the network off', () => {
    const [file] = hardenFiles(['codex']);
    expect(file?.path).toBe('.codex/config.toml');
    expect(file?.content).toContain('sandbox_mode = "workspace-write"');
    expect(file?.content).toContain('network_access = false');
  });

  it('gives both when asked and none when asked for none', () => {
    expect(hardenFiles(['claude', 'codex']).map((f) => f.agent)).toEqual(['claude', 'codex']);
    expect(hardenFiles([])).toEqual([]);
  });

  it('produces files that the scanner finds clean', () => {
    const files = hardenFiles(['claude', 'codex']);
    const result = scan(files.map((f) => parseConfig(f.path, f.content, { user: false })));
    expect(result.findings).toEqual([]);
  });
});
