/**
 * Strict starting configs for Claude Code and Codex. They tighten approvals and sandboxing and fence
 * off secrets. They are a starting point, not a guarantee: deny rules and sandboxes reduce what a
 * hijacked agent can do, and neither stops every route.
 */

export type HardenAgent = 'claude' | 'codex';

export interface HardenFile {
  agent: HardenAgent;
  /** Relative to the project folder. */
  path: string;
  content: string;
  /** What the file does, in a sentence. */
  summary: string;
}

const CLAUDE = {
  permissions: {
    defaultMode: 'default',
    allow: ['Bash(git status)', 'Bash(git diff:*)', 'Bash(git log:*)'],
    ask: ['Bash(git push:*)', 'Bash(npm install:*)', 'Bash(npm publish:*)', 'WebFetch'],
    deny: [
      'Read(./.env)',
      'Read(./.env.*)',
      'Read(./secrets/**)',
      'Read(**/*.pem)',
      'Read(**/*.key)',
      'Read(~/.ssh/**)',
      'Read(~/.aws/**)',
      'Read(~/.gnupg/**)',
      'Read(~/.npmrc)',
      'Read(~/.netrc)',
      'Edit(./.claude/**)',
      'Bash(curl:*)',
      'Bash(wget:*)',
      'Bash(ssh:*)',
      'Bash(scp:*)',
      'Bash(nc:*)',
      'Bash(sudo:*)',
      'Bash(rm -rf:*)',
    ],
  },
  enableAllProjectMcpServers: false,
};

const CODEX = `approval_policy = "on-request"
sandbox_mode = "workspace-write"

[sandbox_workspace_write]
network_access = false
`;

export function hardenFiles(agents: HardenAgent[]): HardenFile[] {
  const out: HardenFile[] = [];
  if (agents.includes('claude')) {
    out.push({
      agent: 'claude',
      path: '.claude/settings.json',
      content: `${JSON.stringify(CLAUDE, null, 2)}\n`,
      summary: 'asks before pushing, installing, publishing and fetching; denies reading .env files, keys and cloud credentials; denies network and destructive shell commands; stops the agent editing its own settings',
    });
  }
  if (agents.includes('codex')) {
    out.push({
      agent: 'codex',
      path: '.codex/config.toml',
      content: CODEX,
      summary: 'asks before actions outside the sandbox, limits writes to the workspace, and keeps network access off',
    });
  }
  return out;
}

export const HARDEN_NOTES = [
  'Deny rules and sandboxes reduce what a hijacked agent can do. They do not stop every route, for example a command that is not on a list.',
  'Run "agentgovern ." afterwards to check the result, and merge by hand if you already have these files.',
];
