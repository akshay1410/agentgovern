import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { rules } from '../src/core/rules';
import { formatSurvey, surveyTexts } from '../scripts/survey-lib';

const risky = JSON.stringify({ mcpServers: { a: { command: 'npx', args: ['-y', 'pkg'], env: { API_TOKEN: 'sk-abcdefghijklmnop1234' } } } });
const empty = JSON.stringify({ mcpServers: {} });

describe('survey', () => {
  it('counts files, skips empty and broken ones, and reports shares', () => {
    const stats = surveyTexts([
      { path: 'a/.mcp.json', text: risky },
      { path: 'b/.mcp.json', text: empty },
      { path: 'c/.mcp.json', text: '{nope' },
    ]);
    expect(stats.files).toBe(1);
    expect(stats.skipped).toBe(2);
    expect(stats.rules['APC-CT-001']).toEqual({ findings: 1, files: 1 });
    expect(formatSurvey(stats)).toContain('100%');
    expect(JSON.stringify(stats)).not.toContain('sk-abcdefghijklmnop1234');
  });
});

describe('published survey data', () => {
  const data = JSON.parse(readFileSync('data/survey.json', 'utf8')) as {
    sampled: number;
    files: number;
    skipped: number;
    withHigh: number;
    rules: Record<string, number>;
  };

  it('is consistent', () => {
    expect(data.files + data.skipped).toBeLessThanOrEqual(data.sampled);
    expect(data.withHigh).toBeLessThanOrEqual(data.files);
    for (const n of Object.values(data.rules)) expect(n).toBeLessThanOrEqual(data.files);
  });

  it('only names rules that exist', () => {
    const ids = new Set(rules.map((r) => r.id));
    for (const id of Object.keys(data.rules)) expect(ids.has(id)).toBe(true);
  });

  it('is shown on the Learn page and the check page has a Log tab', () => {
    const learn = readFileSync('site/learn/index.html', 'utf8');
    expect(learn).toContain('id="survey"');
    expect(learn).toContain(String(data.files));
    const check = readFileSync('site/check/index.html', 'utf8');
    expect(check).toContain('id="mode-logs"');
    expect(check).toContain('id="logs-input"');
  });
});

describe('connect page', () => {
  const page = readFileSync('site/connect/index.html', 'utf8');
  const version = (JSON.parse(readFileSync('package.json', 'utf8')) as { version: string }).version;
  it('has the anchors other pages link to', () => {
    for (const id of ['assistants', 'ci', 'local', 'prompts']) expect(page).toContain(`id="${id}"`);
  });
  it('pins the current version in every command', () => {
    expect(page).toContain(`agentgovern@${version}`);
    const pins = [...page.matchAll(/agentgovern@v?(\d+\.\d+\.\d+)/g)].map((m) => m[1]);
    expect(pins.length).toBeGreaterThan(5);
    expect(pins.every((p) => p === version)).toBe(true);
  });
});
