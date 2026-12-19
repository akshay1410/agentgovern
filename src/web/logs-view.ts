import { inspectLogs } from '../core/logs';
import { h } from './dom';
import { renderLogs } from './render-logs';

/** A made-up log: some records are complete, most are not, and one carries a credential. */
export function sampleLogs(): string {
  const rows = [
    { time: '2026-12-19T09:00:01Z', user: 'jane@example.test', agent: 'notes-agent', tool: 'files.read', arguments: { path: '/notes/a.md' }, decision: 'allow', result: 'ok' },
    { time: '2026-12-19T09:00:04Z', user: 'jane@example.test', agent: 'notes-agent', tool: 'files.write', arguments: { path: '/notes/b.md' }, decision: 'allow', result: 'ok' },
    { time: '2026-12-19T09:00:09Z', agent: 'notes-agent', tool: 'repo.push', result: 'ok' },
    { time: '2026-12-19T09:00:15Z', tool: 'mail.send', result: 'sent' },
    { ts: '2026-12-19T09:00:20Z', agent: 'notes-agent', tool: 'http.get', arguments: { url: 'https://x.example.test', headers: { authorization: 'Bearer ghp_0123456789abcdefghijklmnopqrstuvwxyz' } } },
  ];
  return `${rows.map((r) => JSON.stringify(r)).join('\n')}\nnot json at all\n`;
}

const byId = <T extends HTMLElement>(id: string): T => {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
};

export function initLogsView(): { load: (text: string) => void } {
  const input = byId<HTMLTextAreaElement>('logs-input');
  const output = byId('logs-output');
  const empty = byId('logs-empty');
  let timer: number | undefined;

  function update(): void {
    const text = input.value;
    if (text.trim() === '') {
      empty.hidden = false;
      output.hidden = true;
      output.replaceChildren();
      return;
    }
    empty.hidden = true;
    output.hidden = false;
    renderLogs(output, inspectLogs(text));
  }

  function load(text: string): void {
    input.value = text;
    update();
  }

  input.addEventListener('input', () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(update, 200);
  });
  input.addEventListener('paste', () => window.setTimeout(update, 0));
  for (const id of ['logs-sample', 'logs-sample-empty']) {
    document.getElementById(id)?.addEventListener('click', () => load(sampleLogs()));
  }
  async function readFile(file: File | undefined): Promise<void> {
    if (!file) return;
    if (file.size > 20_000_000) {
      empty.hidden = true;
      output.hidden = false;
      output.replaceChildren(
        h(
          'section',
          { class: 'card soft' },
          h('h2', {}, 'That file is too large for the page'),
          h('p', { class: 'muted' }, 'Logs over 20 MB are better checked on the command line: agentgovern logs <file>.'),
        ),
      );
      return;
    }
    load(await file.text());
  }
  const picker = byId<HTMLInputElement>('logs-file');
  picker.addEventListener('change', () => {
    void readFile(picker.files?.[0]);
    picker.value = '';
  });
  input.addEventListener('dragover', (e) => {
    e.preventDefault();
    input.classList.add('dragging');
  });
  input.addEventListener('dragleave', () => input.classList.remove('dragging'));
  input.addEventListener('drop', (e) => {
    e.preventDefault();
    input.classList.remove('dragging');
    void readFile(e.dataTransfer?.files?.[0]);
  });
  byId('logs-clear').addEventListener('click', () => {
    load('');
    input.focus();
  });
  return { load };
}
