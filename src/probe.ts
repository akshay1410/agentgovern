import { spawn } from 'node:child_process';
import { HIDDEN } from './core/rules/exposure';
import { RISKY_TOOL } from './core/rules/approval';
import { isReference, looksLikeSecret, urlHasPassword } from './core/secrets';
import type { ServerEntry } from './core/types';

/**
 * `agentgovern probe` is the one place the tool starts or contacts a server. It is opt-in, each server is
 * confirmed first, and it only asks for the tool list: it never calls a tool and never calls a model.
 */

export interface ProbedTool {
  name: string;
  /** Looks like it changes things, from its name or its own hints (hints are not verified). */
  mutating: boolean;
  hiddenCharacters: boolean;
}

export interface ProbeResult {
  file: string;
  server: string;
  via: 'stdio' | 'http';
  ok: boolean;
  error?: string;
  serverInfo?: string;
  tools: ProbedTool[];
  /** About how many tokens the tool definitions take in a model's context (characters divided by four). */
  tokens: number;
  autoApproved: string[];
  /** Auto-approved tools that look like they change things. */
  autoApprovedMutating: string[];
  /** Names in the auto-approve list that the server does not offer. */
  autoApproveUnknown: string[];
}

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

const PROTOCOL = '2025-06-18';
const MAX_PAGES = 10;
const ENV_PASSTHROUGH = ['PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'LANG', 'LC_ALL', 'TMPDIR', 'TERM', 'SystemRoot', 'ComSpec', 'PATHEXT', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA'];

interface Rpc {
  request(method: string, params: Rec): Promise<unknown>;
  notify(method: string, params?: Rec): Promise<void>;
  close(): Promise<void>;
}

const withTimeout = <T>(p: Promise<T>, ms: number, what: string): Promise<T> =>
  new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`${what} timed out after ${Math.round(ms / 1000)}s`)), ms);
    p.then(
      (v) => { clearTimeout(t); resolve(v); },
      (e: unknown) => { clearTimeout(t); reject(e instanceof Error ? e : new Error(String(e))); },
    );
  });

const hasPlaceholder = (v: string): boolean => isReference(v) || v.includes('$(');

/** Only what a server needs to start: no shell secrets. Values in the config itself are the server's own. */
export function probeEnv(server: ServerEntry, base: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of ENV_PASSTHROUGH) {
    const v = base[k];
    if (v !== undefined) env[k] = v;
  }
  for (const [k, v] of Object.entries(server.env)) if (!hasPlaceholder(v)) env[k] = v;
  return env;
}

function stdioRpc(server: ServerEntry, cwd: string): Rpc {
  const child = spawn(server.command ?? '', server.args, {
    cwd,
    env: probeEnv(server),
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: false,
  });
  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  let id = 0;
  let buffer = '';
  let errText = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk: string) => {
    errText = (errText + chunk).slice(-2000);
  });
  const lastError = (): string => {
    const line = errText.split('\n').map((l) => l.trim()).filter(Boolean).pop() ?? '';
    return line ? ` It said: ${line.slice(0, 200)}` : '';
  };
  const failAll = (e: Error): void => {
    for (const p of pending.values()) p.reject(e);
    pending.clear();
  };
  child.on('error', (e) => failAll(new Error(`could not start: ${e.message}`)));
  child.on('exit', (code) => failAll(new Error(`the process exited (code ${code ?? 'none'}) before answering.${lastError() || ' Run the command by hand to see its error.'}`)));
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk: string) => {
    buffer += chunk;
    let nl: number;
    while ((nl = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line.startsWith('{')) continue;
      try {
        const msg: unknown = JSON.parse(line);
        if (!isRec(msg) || typeof msg.id !== 'number') continue;
        const p = pending.get(msg.id);
        if (!p) continue;
        pending.delete(msg.id);
        if (isRec(msg.error)) p.reject(new Error(String(msg.error.message ?? 'error from the server')));
        else p.resolve(msg.result);
      } catch {
        /* not JSON-RPC: ignore */
      }
    }
  });
  const send = (msg: Rec): void => {
    child.stdin.write(`${JSON.stringify(msg)}\n`);
  };
  child.stdin.on('error', () => undefined);
  return {
    request: (method, params) =>
      new Promise((resolve, reject) => {
        const n = ++id;
        pending.set(n, { resolve, reject });
        send({ jsonrpc: '2.0', id: n, method, params });
      }),
    notify: (method, params) => {
      send({ jsonrpc: '2.0', method, ...(params ? { params } : {}) });
      return Promise.resolve();
    },
    close: () =>
      new Promise((resolve) => {
        if (child.exitCode !== null) return resolve();
        child.once('exit', () => resolve());
        child.stdin.end();
        child.kill('SIGTERM');
        setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 1500).unref();
      }),
  };
}

function readSse(text: string, id: number): unknown {
  for (const block of text.split(/\r?\n\r?\n/)) {
    const data = block
      .split(/\r?\n/)
      .filter((l) => l.startsWith('data:'))
      .map((l) => l.slice(5).trimStart())
      .join('\n');
    if (!data) continue;
    try {
      const msg: unknown = JSON.parse(data);
      if (isRec(msg) && msg.id === id) return msg;
    } catch {
      /* skip */
    }
  }
  return undefined;
}

function httpRpc(server: ServerEntry, ms: number): Rpc {
  const url = server.url ?? '';
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(server.headers)) if (!hasPlaceholder(v)) headers[k] = v;
  let session: string | undefined;
  let version: string | undefined;
  let id = 0;
  const post = (body: Rec): Promise<Response> =>
    fetch(url, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(ms),
      headers: {
        ...headers,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(session ? { 'mcp-session-id': session } : {}),
        ...(version ? { 'mcp-protocol-version': version } : {}),
      },
      body: JSON.stringify(body),
    });
  return {
    async request(method, params) {
      const n = ++id;
      const res = await post({ jsonrpc: '2.0', id: n, method, params });
      session = res.headers.get('mcp-session-id') ?? session;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      const msg = (res.headers.get('content-type') ?? '').includes('text/event-stream') ? readSse(text, n) : (JSON.parse(text) as unknown);
      if (!isRec(msg)) throw new Error('no answer to the request');
      if (isRec(msg.error)) throw new Error(String(msg.error.message ?? 'error from the server'));
      if (method === 'initialize' && isRec(msg.result) && typeof msg.result.protocolVersion === 'string') version = msg.result.protocolVersion;
      return msg.result;
    },
    async notify(method, params) {
      const res = await post({ jsonrpc: '2.0', method, ...(params ? { params } : {}) });
      await res.text();
    },
    async close() {
      if (!session) return;
      try {
        await fetch(url, { method: 'DELETE', redirect: 'error', signal: AbortSignal.timeout(2000), headers: { ...headers, 'mcp-session-id': session } });
      } catch {
        /* best effort */
      }
    },
  };
}

function summarise(file: string, server: ServerEntry, via: 'stdio' | 'http', rawTools: unknown[], info: string | undefined): ProbeResult {
  const tools: ProbedTool[] = [];
  for (const t of rawTools) {
    if (!isRec(t) || typeof t.name !== 'string') continue;
    const ann = isRec(t.annotations) ? t.annotations : {};
    const mutating = ann.readOnlyHint === true ? false : RISKY_TOOL.test(t.name) || ann.destructiveHint === true;
    const text = `${t.name} ${typeof t.description === 'string' ? t.description : ''} ${JSON.stringify(t.inputSchema ?? '')}`;
    tools.push({ name: t.name, mutating, hiddenCharacters: HIDDEN.test(text) });
  }
  const names = new Set(tools.map((t) => t.name));
  const approved = server.autoApprove === '*' ? tools.map((t) => t.name) : (server.autoApprove ?? []);
  const result: ProbeResult = {
    file,
    server: server.name,
    via,
    ok: true,
    tools,
    tokens: Math.ceil(JSON.stringify(rawTools).length / 4),
    autoApproved: approved,
    autoApprovedMutating: approved.filter((n) => tools.find((t) => t.name === n)?.mutating),
    autoApproveUnknown: server.autoApprove === '*' || !server.autoApprove ? [] : server.autoApprove.filter((n) => !names.has(n)),
  };
  if (info) result.serverInfo = info;
  return result;
}

export async function probeServer(file: string, server: ServerEntry, opts: { cwd: string; timeoutMs: number; version: string }): Promise<ProbeResult> {
  const via = server.transport === 'http' ? 'http' : 'stdio';
  const failed = (error: string): ProbeResult => ({ file, server: server.name, via, ok: false, error, tools: [], tokens: 0, autoApproved: [], autoApprovedMutating: [], autoApproveUnknown: [] });
  let rpc: Rpc | undefined;
  try {
    rpc = via === 'http' ? httpRpc(server, opts.timeoutMs) : stdioRpc(server, opts.cwd);
    const client = rpc;
    return await withTimeout(
      (async () => {
        const init = await client.request('initialize', { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'agentgovern', version: opts.version } });
        await client.notify('notifications/initialized');
        const info = isRec(init) && isRec(init.serverInfo) && typeof init.serverInfo.name === 'string' ? `${init.serverInfo.name}${typeof init.serverInfo.version === 'string' ? ` ${init.serverInfo.version}` : ''}` : undefined;
        const raw: unknown[] = [];
        let cursor: string | undefined;
        for (let page = 0; page < MAX_PAGES; page++) {
          const res = await client.request('tools/list', cursor ? { cursor } : {});
          if (isRec(res) && Array.isArray(res.tools)) raw.push(...(res.tools as unknown[]));
          cursor = isRec(res) && typeof res.nextCursor === 'string' ? res.nextCursor : undefined;
          if (!cursor) break;
        }
        return summarise(file, server, via, raw, info);
      })(),
      opts.timeoutMs,
      'the server',
    );
  } catch (err) {
    return failed((err as Error).message);
  } finally {
    await rpc?.close();
  }
}

const maskArg = (a: string): string => {
  if (urlHasPassword(a)) return a.replace(/:\/\/([^\s/@:]*):[^\s/@]+@/, '://$1:<hidden>@');
  const m = /^(--?[\w-]+)=([\s\S]*)$/.exec(a);
  return m && looksLikeSecret(m[1] ?? '', m[2] ?? '') ? `${m[1]}=<hidden>` : a;
};

/** What will happen, with credentials hidden, so a person can decide. */
export function describeAction(server: ServerEntry): string {
  if (server.transport === 'http') {
    let shown = server.url ?? '';
    try {
      const u = new URL(shown);
      shown = `${u.origin}${u.pathname}`;
    } catch {
      /* show as written */
    }
    return `connect to ${shown} (sends the headers from the config)`;
  }
  return `start \`${[server.command ?? '', ...server.args.map(maskArg)].join(' ')}\` on this machine, as you`;
}

/** Why a server cannot be probed, or undefined when it can. */
export function cannotProbe(server: ServerEntry): string | undefined {
  if (server.disabled) return 'disabled in the config';
  if (server.transport === 'http') {
    if (!server.url || hasPlaceholder(server.url)) return 'the address has a placeholder that this tool cannot fill in';
    if (!/^https?:\/\//i.test(server.url)) return 'the address is not http or https';
    return undefined;
  }
  if (server.transport === 'stdio') {
    if (!server.command) return 'no command';
    if ([server.command, ...server.args].some(hasPlaceholder)) return 'the command has a placeholder that this tool cannot fill in';
    return undefined;
  }
  return 'unknown transport';
}

const fmt = (n: number): string => n.toLocaleString('en-US');
const list = (names: string[], max = 8): string => (names.length > max ? `${names.slice(0, max).join(', ')} and ${names.length - max} more` : names.join(', '));

export function formatProbe(results: ProbeResult[], skipped: { file: string; server: string; reason: string }[]): string {
  const out: string[] = [];
  for (const r of results) {
    out.push(`${r.file}  ${r.server}  (${r.via}${r.serverInfo ? `, ${r.serverInfo}` : ''})`);
    if (!r.ok) {
      out.push(`  Could not list tools: ${r.error ?? 'unknown error'}`, '');
      continue;
    }
    out.push(`  ${fmt(r.tools.length)} tool${r.tools.length === 1 ? '' : 's'}, about ${fmt(r.tokens)} tokens of definitions added to the model's context on every request.`);
    const mutating = r.tools.filter((t) => t.mutating).map((t) => t.name);
    if (mutating.length > 0) out.push(`  Look like they change things (by name or hint): ${list(mutating)}.`);
    if (r.autoApprovedMutating.length > 0) out.push(`  Auto-approved and look like they change things: ${list(r.autoApprovedMutating)}.`);
    if (r.autoApproveUnknown.length > 0) out.push(`  In the auto-approve list but not offered by the server: ${list(r.autoApproveUnknown)}.`);
    const hidden = r.tools.filter((t) => t.hiddenCharacters).map((t) => t.name);
    if (hidden.length > 0) out.push(`  Hidden or direction-changing characters in the definition of: ${list(hidden)}. Treat this server as untrusted.`);
    out.push('');
  }
  for (const s of skipped) out.push(`${s.file}  ${s.server}  skipped: ${s.reason}`);
  if (skipped.length > 0) out.push('');
  const total = results.filter((r) => r.ok).reduce((n, r) => n + r.tokens, 0);
  if (results.some((r) => r.ok)) out.push(`Together: about ${fmt(total)} tokens of tool definitions for ${results.filter((r) => r.ok).length} server${results.filter((r) => r.ok).length === 1 ? '' : 's'}. Names and hints come from the server and are not verified.`);
  return out.join('\n').trimEnd();
}
