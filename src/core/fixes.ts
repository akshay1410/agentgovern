import { RISKY_TOOL, SKIP_FLAG } from './rules/approval';
import { packageSpec } from './rules/containment';
import { SEVERITY_RANK } from './engine';
import type { ConfigFile, Finding, ScanResult, ServerEntry, Severity } from './types';

/**
 * One suggested change. Nothing here edits a file: `agentgovern fix` only prints these.
 * `before` and `after` are present when the change is mechanical. When they are
 * missing, `change` says what to do and `decision` is true because it needs a person to choose.
 */
export interface Fix {
  ruleId: string;
  severity: Severity;
  file: string;
  /** The server name or the place in the file, for example `github` or `permissions.allow[2]`. */
  where: string;
  change: string;
  before?: string;
  after?: string;
  decision: boolean;
}

interface Ctx {
  finding: Finding;
  file: ConfigFile | undefined;
  server: ServerEntry | undefined;
}

type Fixer = (ctx: Ctx) => Pick<Fix, 'change' | 'before' | 'after' | 'decision'> | undefined;

const json = (v: unknown): string => JSON.stringify(v);

function allowIndex(pointer: string | undefined): number | undefined {
  const m = /allow\[(\d+)\]$/.exec(pointer ?? '');
  return m ? Number(m[1]) : undefined;
}

/** Move one allow rule to the ask list: the same rule, but the person is asked each time. */
function moveToAsk({ finding, file }: Ctx): ReturnType<Fixer> {
  const i = allowIndex(finding.pointer);
  const raw = i === undefined ? undefined : file?.agent?.allow[i];
  if (raw === undefined) return undefined;
  return {
    change: 'Move it from "allow" to "ask": it still works, and you are asked each time. Or narrow it to what you need.',
    before: `"permissions": { "allow": [${json(raw)}] }`,
    after: `"permissions": { "ask": [${json(raw)}] }`,
    decision: false,
  };
}

const FIXERS: Record<string, Fixer> = {
  'APC-AP-001': ({ server }) => {
    if (!server) return undefined;
    if (server.trusted) {
      return { change: 'Remove the setting that trusts every tool from this server (for example "trust": true).', before: '"trust": true', after: '(removed)', decision: false };
    }
    if (server.autoApprove === '*') {
      return { change: 'Replace the wildcard with the names of the read-only tools, or remove the list so every call is confirmed.', before: '"*"', after: '[]', decision: true };
    }
    if (!server.autoApprove) return undefined;
    const keep = server.autoApprove.filter((t) => !RISKY_TOOL.test(t));
    if (keep.length === server.autoApprove.length) return undefined;
    return {
      change: 'Keep only the tools that look read-only. The rest will ask each time.',
      before: json(server.autoApprove),
      after: json(keep),
      decision: false,
    };
  },

  'APC-AP-002': ({ server }) => {
    if (!server) return undefined;
    const kept = server.args.filter((a) => !SKIP_FLAG.test(a));
    if (kept.length === server.args.length) return undefined;
    return {
      change: 'Remove the switch from "args". If the server stops working without it, run that server in a disposable container instead.',
      before: json(server.args),
      after: json(kept),
      decision: false,
    };
  },

  'APC-AP-003': () => ({
    change: 'Use the normal mode. "acceptEdits" or "plan" give fewer prompts without turning every check off.',
    before: '"defaultMode": "bypassPermissions"',
    after: '"defaultMode": "default"',
    decision: false,
  }),

  'APC-AP-004': () => ({
    change: 'Turn it off. Approve each project server once, or list the reviewed ones in "enabledMcpjsonServers".',
    before: '"enableAllProjectMcpServers": true',
    after: '"enableAllProjectMcpServers": false',
    decision: false,
  }),

  'APC-AP-005': () => ({
    change: 'Turn it off. Approve single commands with "chat.tools.terminal.autoApprove" instead.',
    before: '"chat.tools.global.autoApprove": true',
    after: '"chat.tools.global.autoApprove": false',
    decision: false,
  }),

  'APC-AZ-008': ({ finding }) => {
    const key = /^chat\.tools\.terminal\.autoApprove\[("(?:[^"\\]|\\.)*")\]$/.exec(finding.pointer ?? '');
    if (key) {
      return {
        change: 'Remove the entry. Approve only exact commands, for example "git diff": true.',
        before: `${key[1]}: true`,
        after: '(removed)',
        decision: false,
      };
    }
    if (finding.pointer === 'chat.tools.terminal.ignoreDefaultAutoApproveRules') {
      return {
        change: 'Turn it off so the built-in rules that block risky commands apply again.',
        before: '"chat.tools.terminal.ignoreDefaultAutoApproveRules": true',
        after: '"chat.tools.terminal.ignoreDefaultAutoApproveRules": false',
        decision: false,
      };
    }
    return undefined;
  },

  'APC-CT-012': ({ finding }) => {
    const key = /^chat\.tools\.urls\.autoApprove\[("(?:[^"\\]|\\.)*")\]$/.exec(finding.pointer ?? '');
    if (!key) return undefined;
    return {
      change: 'Remove the catch-all pattern and approve the sites you trust, for example "https://docs.example.com/**".',
      before: `${key[1]}: true`,
      after: '(removed)',
      decision: true,
    };
  },

  'APC-AZ-006': moveToAsk,
  'APC-AZ-007': moveToAsk,

  'APC-CT-011': (ctx) => {
    const dir = /additionalDirectories\[(\d+)\]$/.exec(ctx.finding.pointer ?? '');
    if (dir) {
      const value = ctx.file?.agent?.additionalDirectories[Number(dir[1])];
      if (value === undefined) return undefined;
      return {
        change: 'Remove it. Add only the specific folders the agent needs.',
        before: `"additionalDirectories": [${json(value)}]`,
        after: '(removed)',
        decision: false,
      };
    }
    return moveToAsk(ctx);
  },

  'APC-CT-002': ({ server }) => {
    if (!server?.url) return undefined;
    let https: string;
    try {
      const u = new URL(server.url);
      if (u.protocol !== 'http:') return undefined;
      u.protocol = 'https:';
      https = u.toString();
    } catch {
      return undefined;
    }
    return {
      change: 'Use https. Check that the server offers it first; if it does not, do not send a token to it.',
      before: json(server.url),
      after: json(https),
      decision: false,
    };
  },

  'APC-CT-001': ({ server }) => {
    if (!server) return undefined;
    const spec = packageSpec(server);
    if (!spec) return undefined;
    const name = spec.kind === 'npm' ? spec.spec.replace(/(?!^)@.*$/, '') : spec.spec.replace(/[=@<>~!].*$/, '');
    if (spec.kind === 'npm') {
      return {
        change: `Find the current version with "npm view ${name} version", read what changed, then pin it in "args" as ${name}@<version>.`,
        before: json(spec.spec),
        after: json(`${name}@<version>`),
        decision: true,
      };
    }
    if (spec.kind === 'python') {
      return {
        change: `Pin it in "args" as ${name}==<version>. Find the version with "pip index versions ${name}".`,
        before: json(spec.spec),
        after: json(`${name}==<version>`),
        decision: true,
      };
    }
    const image = spec.spec.split(':')[0] ?? spec.spec;
    return {
      change: `Pin a tag you have reviewed, or a digest: ${image}@sha256:<digest>. Find the digest with "docker buildx imagetools inspect ${image}:<tag>".`,
      before: json(spec.spec),
      after: json(`${image}@sha256:<digest>`),
      decision: true,
    };
  },
};

function serverFor(file: ConfigFile | undefined, finding: Finding): ServerEntry | undefined {
  if (!file || !finding.server) return undefined;
  return file.servers.find((s) => s.name === finding.server && (!finding.pointer || s.pointer === finding.pointer)) ?? file.servers.find((s) => s.name === finding.server);
}

/** Turn findings into suggested changes. Findings without a mechanical change carry the rule's own fix text. */
export function suggestFixes(result: ScanResult): Fix[] {
  const out: Fix[] = [];
  for (const finding of result.findings) {
    const file = result.files.find((f) => f.path === finding.file);
    const ctx: Ctx = { finding, file, server: serverFor(file, finding) };
    const made = FIXERS[finding.ruleId]?.(ctx);
    out.push({
      ruleId: finding.ruleId,
      severity: finding.severity,
      file: finding.file,
      where: finding.server ?? (finding.line !== undefined ? `line ${finding.line}` : finding.pointer) ?? '(whole file)',
      ...(made ?? { change: finding.fix, decision: true }),
    });
  }
  return out.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.file.localeCompare(b.file));
}

const CODES = { red: 31, yellow: 33, cyan: 36, dim: 2, bold: 1 } as const;
const paint = (on: boolean, style: keyof typeof CODES, text: string): string => (on ? `\u001b[${CODES[style]}m${text}\u001b[0m` : text);

export function formatFixes(fixes: Fix[], color: boolean): string {
  if (fixes.length === 0) return 'Nothing to fix: no findings.';
  const out: string[] = [];
  for (const f of fixes) {
    const style = f.severity === 'high' ? 'red' : f.severity === 'medium' ? 'yellow' : 'cyan';
    out.push(`${paint(color, 'bold', `${f.file}  ${f.where}`)}  ${f.ruleId} ${paint(color, style, f.severity.toUpperCase())}`);
    out.push(`  ${f.change}`);
    if (f.before !== undefined) out.push(paint(color, 'red', `  - ${f.before}`));
    if (f.after !== undefined) out.push(paint(color, 'cyan', `  + ${f.after}`));
    if (f.decision && f.before === undefined) out.push(paint(color, 'dim', `  Needs your decision. Run "agentgovern explain ${f.ruleId}" for the reasoning.`));
    out.push('');
  }
  const mechanical = fixes.filter((f) => f.before !== undefined && !f.decision).length;
  out.push(
    paint(
      color,
      'dim',
      `${fixes.length} suggested change${fixes.length === 1 ? '' : 's'}, ${mechanical} ready to apply as shown. Nothing was changed: edit the files yourself, then run agentgovern again.`,
    ),
  );
  return out.join('\n');
}

export function formatFixesJson(fixes: Fix[]): string {
  return JSON.stringify({ fixes }, null, 2);
}
