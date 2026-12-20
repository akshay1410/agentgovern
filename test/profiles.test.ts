import { describe, expect, it } from 'vitest';
import data from '../data/servers.json';
import { identify } from '../src/core/profiles';
import type { ServerEntry } from '../src/core/types';

const server = (command: string, args: string[], url?: string): ServerEntry =>
  ({ name: 'x', path: 'mcpServers.x', command, args, env: {}, ...(url ? { url } : {}) }) as unknown as ServerEntry;

describe('server catalogue', () => {
  it.each([
    ['npx', ['-y', 'mcp-remote', 'https://mcp.atlassian.com/v1/sse'], 'atlassian'],
    ['npx', ['-y', '@zereight/gitlab-mcp'], 'gitlab'],
    ['npx', ['-y', 'agentgovern@0.9.6', 'mcp'], 'agentgovern'],
    ['uvx', ['awslabs.aws-documentation-mcp-server@latest'], 'aws'],
    ['npx', ['-y', 'mongodb-mcp-server'], 'mongodb'],
    ['uvx', ['mcp-grafana'], 'grafana'],
    ['npx', ['-y', 'firecrawl-mcp'], 'firecrawl'],
    ['npx', ['-y', 'chrome-devtools-mcp@latest'], 'browser'],
    ['npx', ['-y', 'mcp-remote', 'https://mcp.vercel.com'], 'vercel'],
    ['npx', ['-y', 'n8n-mcp'], 'n8n'],
  ])('recognises %s %j', (command, args, id) => {
    expect(identify(server(command, args))?.id).toBe(id);
  });

  it('describes every catalogue entry and matches each pattern to one entry only', () => {
    const entries = (data.servers as Array<{ id: string; match: string[]; can: string[] }>);
    expect(entries.length).toBeGreaterThanOrEqual(60);
    for (const e of entries) {
      expect(e.can.length).toBeGreaterThan(0);
      for (const m of e.match) expect(identify(server('npx', ['-y', m]))?.id).toBe(e.id);
    }
  });

  it('recognises a remote server by its address', () => {
    expect(identify(server('', [], 'https://mcp.stripe.com'))?.id).toBe('stripe');
  });
});
