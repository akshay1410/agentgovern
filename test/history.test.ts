import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { formatHistory, historySources, scanHistory, secretsInText } from '../src/history';

// Fake credentials are built at run time so no token-shaped string sits in the source.
const ghToken = (n: string): string => `ghp_${n.repeat(36).slice(0, 36)}`;
const anthropicKey = (): string => `sk-ant-${'a1B2c3D4'.repeat(6)}`;
const awsKey = (): string => `AKIA${'Q7W8E9R1T2Y3U4I5'}`;

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'apc-history-'));
});
afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

const put = (rel: string, text: string): string => {
  const abs = join(home, rel);
  mkdirSync(join(abs, '..'), { recursive: true });
  writeFileSync(abs, text);
  return abs;
};

describe('secretsInText', () => {
  it('counts a repeated secret once and different ones separately', () => {
    const a = ghToken('a1');
    const b = ghToken('b2');
    const found = secretsInText(`token is ${a}\nagain ${a}\nand ${b}\n`, 'f');
    expect(found.size).toBe(2);
  });

  it('reads strings inside JSON lines, including nested values and escaped new lines', () => {
    const line = JSON.stringify({ type: 'user', message: { content: [{ type: 'text', text: `run this\nexport KEY=${awsKey()}` }] } });
    expect(secretsInText(line, 'f').size).toBe(1);
  });

  it('never returns the secret itself', () => {
    const t = ghToken('c3');
    const found = secretsInText(`x ${t}`, 'f');
    for (const [hash, kind] of found) {
      expect(hash).not.toContain(t);
      expect(kind).not.toContain(t);
    }
  });

  it('ignores sample and placeholder values', () => {
    const text = ['api_key = "your-api-key-goes-here-1234"', 'sk-ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'ghp_' + 'a'.repeat(36), 'token=${GITHUB_TOKEN}'].join('\n');
    expect(secretsInText(text, 'f').size).toBe(0);
  });

  it('counts a private key header once per file', () => {
    const text = '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n-----BEGIN OPENSSH PRIVATE KEY-----\n';
    expect(secretsInText(text, 'one').size).toBe(1);
  });

  it('handles a very long line without hanging', () => {
    const long = `${'a'.repeat(300000)} ${ghToken('d4')}`;
    const start = Date.now();
    expect(secretsInText(long, 'f').size).toBe(1);
    expect(Date.now() - start).toBeLessThan(2000);
  });

  it('does not flag ordinary prose or code that names a token variable', () => {
    expect(secretsInText('const token = getToken();\nthe password field is required\n', 'f').size).toBe(0);
  });
});

describe('scanHistory', () => {
  it('reports the places that exist and finds secrets in them without printing values', () => {
    const tok = ghToken('e5');
    put('.claude/projects/app/session.jsonl', `${JSON.stringify({ message: `use ${tok}` })}\n${JSON.stringify({ message: 'hello' })}\n`);
    put('.zsh_history', `: 1700000000:0;export AWS_ACCESS_KEY_ID=${awsKey()}\nls\n`);
    const report = scanHistory(historySources(home));
    const claude = report.sources.find((s) => s.id === 'claude');
    const shell = report.sources.find((s) => s.id === 'shell');
    expect(claude?.secrets).toBe(1);
    expect(shell?.secrets).toBe(1);
    expect(report.secrets).toBe(2);
    expect(report.severity).toBe('high');
    const out = formatHistory(report, { home });
    expect(out).toContain('~/.claude/projects');
    expect(out).not.toContain(tok);
    expect(out).not.toContain(awsKey());
    expect(JSON.stringify(report)).not.toContain(tok);
  });

  it('counts the same secret once across files in a source', () => {
    const tok = ghToken('f6');
    put('.codex/sessions/2026/a.jsonl', `${JSON.stringify({ t: tok })}\n`);
    put('.codex/sessions/2026/b.jsonl', `${JSON.stringify({ t: tok })}\n`);
    const report = scanHistory(historySources(home));
    const codex = report.sources.find((s) => s.id === 'codex');
    expect(codex?.secrets).toBe(1);
    expect(codex?.hits.length).toBe(2);
    expect(report.filesWithSecrets).toBe(2);
  });

  it('reports a clean machine and a machine with nothing installed', () => {
    const none = scanHistory(historySources(home));
    expect(none.severity).toBe('none');
    expect(formatHistory(none, { home })).toContain('No session or history folders found');
    put('.codex/sessions/s.jsonl', '{"a":"hello"}\n');
    const clean = scanHistory(historySources(home));
    expect(clean.secrets).toBe(0);
    expect(formatHistory(clean, { home })).toContain('No credentials found in what was read');
  });

  it('does not follow symlinks out of the folder', () => {
    const outside = mkdtempSync(join(tmpdir(), 'apc-outside-'));
    try {
      writeFileSync(join(outside, 'leak.jsonl'), `${JSON.stringify({ t: ghToken('g7') })}\n`);
      mkdirSync(join(home, '.codex', 'sessions'), { recursive: true });
      symlinkSync(outside, join(home, '.codex', 'sessions', 'link'));
      expect(scanHistory(historySources(home)).secrets).toBe(0);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it('stops at the file limit and says so', () => {
    for (let i = 0; i < 5; i++) put(`.codex/sessions/${i}.jsonl`, '{"a":"b"}\n');
    const report = scanHistory(historySources(home), { maxFiles: 3 });
    expect(report.truncated).toBe(true);
    expect(formatHistory(report, { home })).toContain('file limit was reached');
  });

  it('rates a bare variable assignment as medium and a provider key as high', () => {
    put('.gemini/tmp/chat.json', JSON.stringify({ note: 'client_secret = "Zx81kP02mQwe94LnB77tYv03"' }));
    expect(scanHistory(historySources(home)).severity).toBe('medium');
    put('.gemini/tmp/chat2.json', JSON.stringify({ note: anthropicKey() }));
    expect(scanHistory(historySources(home)).severity).toBe('high');
  });
});
