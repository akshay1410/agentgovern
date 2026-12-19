/**
 * Small script shared by every page: colour theme, copy buttons, tab groups, mobile menu.
 * Runs with no network use. The theme part runs at once so the page never flashes the wrong colours.
 */

type Theme = 'light' | 'dark';

const KEY = 'apc-theme';
const root = document.documentElement;
const dark = window.matchMedia('(prefers-color-scheme: dark)');

function stored(): Theme | null {
  try {
    const value = window.localStorage.getItem(KEY);
    return value === 'light' || value === 'dark' ? value : null;
  } catch {
    return null;
  }
}

function effective(): Theme {
  const set = root.getAttribute('data-theme');
  if (set === 'light' || set === 'dark') return set;
  return dark.matches ? 'dark' : 'light';
}

const saved = stored();
if (saved) root.setAttribute('data-theme', saved);
// ?theme=dark or ?theme=light shows one theme without saving it (used for screenshots and links)
const forced = /[?&]theme=(light|dark)\b/.exec(window.location.search);
if (forced?.[1]) root.setAttribute('data-theme', forced[1]);

function refreshToggles(): void {
  const now = effective();
  for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>('.theme-toggle'))) {
    button.setAttribute('aria-label', now === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
    button.setAttribute('title', now === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
  }
}

function setTheme(next: Theme): void {
  root.setAttribute('data-theme', next);
  try {
    window.localStorage.setItem(KEY, next);
  } catch {
    // storage can be blocked: the choice then lasts for this page only
  }
  refreshToggles();
}

async function copy(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.className = 'sr-only';
    document.body.append(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }
}

function setupCopy(): void {
  for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>('button[data-copy]'))) {
    const label = button.querySelector('.copy-label');
    button.addEventListener('click', () => {
      const code = button.closest('.codeblock')?.querySelector('pre code');
      if (!code) return;
      void copy(code.textContent ?? '').then((ok) => {
        if (label) label.textContent = ok ? 'Copied' : 'Press Ctrl+C';
        button.classList.toggle('done', ok);
        window.setTimeout(() => {
          if (label) label.textContent = 'Copy';
          button.classList.remove('done');
        }, 1600);
      });
    });
  }
}

function guessOs(): string {
  const ua = `${navigator.userAgent} ${navigator.platform}`.toLowerCase();
  if (ua.includes('win')) return 'windows';
  if (ua.includes('mac')) return 'mac';
  return 'linux';
}

function setupTabs(): void {
  const groups = Array.from(document.querySelectorAll<HTMLElement>('.tabgroup'));
  const os = guessOs();
  const all: Array<{ select: (label: string) => void }> = [];

  groups.forEach((group, g) => {
    const panels = Array.from(group.querySelectorAll<HTMLElement>(':scope > [data-label]'));
    if (panels.length === 0) return;
    const list = document.createElement('div');
    list.className = 'tablist';
    list.setAttribute('role', 'tablist');
    const tabs = panels.map((panel, i) => {
      const label = panel.getAttribute('data-label') ?? `Tab ${i + 1}`;
      const tab = document.createElement('button');
      tab.type = 'button';
      tab.className = 'tabbtn';
      tab.setAttribute('role', 'tab');
      tab.id = `tab-${g}-${i}`;
      tab.textContent = label;
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', tab.id);
      list.append(tab);
      return tab;
    });

    const show = (index: number, focus = false): void => {
      panels.forEach((panel, i) => {
        panel.hidden = i !== index;
      });
      tabs.forEach((tab, i) => {
        tab.setAttribute('aria-selected', String(i === index));
        tab.tabIndex = i === index ? 0 : -1;
      });
      if (focus) tabs[index]?.focus();
    };
    const select = (label: string): void => {
      const index = panels.findIndex((p) => p.getAttribute('data-label') === label);
      if (index >= 0) show(index);
    };
    all.push({ select });

    tabs.forEach((tab, i) => {
      tab.addEventListener('click', () => {
        const label = panels[i]?.getAttribute('data-label');
        show(i);
        if (label) for (const other of all) other.select(label);
      });
      tab.addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
        e.preventDefault();
        show((i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length, true);
      });
    });

    group.classList.add('js');
    group.prepend(list);
    const preferred = panels.findIndex((p) => p.getAttribute('data-os') === os);
    show(preferred >= 0 ? preferred : 0);
  });
}

function setupMenu(): void {
  const button = document.querySelector<HTMLButtonElement>('.nav-toggle');
  const header = document.querySelector<HTMLElement>('.top');
  if (!button || !header) return;
  button.addEventListener('click', () => {
    const open = header.getAttribute('data-open') !== 'true';
    header.setAttribute('data-open', String(open));
    button.setAttribute('aria-expanded', String(open));
  });
}

/** Open the tab and the dropdowns that contain the element a link points at, then scroll to it. */
function revealHash(): void {
  const id = decodeURIComponent(window.location.hash.slice(1));
  if (!id) return;
  const target = document.getElementById(id);
  if (!target) return;
  let node: HTMLElement | null = target;
  while (node) {
    if (node instanceof HTMLDetailsElement) node.open = true;
    const label = node.getAttribute('data-label');
    const labelledBy = node.getAttribute('aria-labelledby');
    if (label && labelledBy && node.hidden) document.getElementById(labelledBy)?.click();
    node = node.parentElement;
  }
  target.scrollIntoView();
}

function setupFilters(): void {
  for (const input of Array.from(document.querySelectorAll<HTMLInputElement>('input[data-filter]'))) {
    const selector = input.getAttribute('data-filter') ?? '';
    const count = document.getElementById(`${input.id}-count`);
    const chips = Array.from(document.querySelectorAll<HTMLButtonElement>('button[data-filter-set]'));
    const run = (): void => {
      const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      const items = Array.from(document.querySelectorAll<HTMLElement>(selector));
      let shown = 0;
      for (const item of items) {
        const text = (item.textContent ?? '').toLowerCase();
        // `control:approval` and `severity:high` match the row's own fields, so "high" does not match "highlight".
        const match = words.every((w) => {
          const m = /^(control|severity):(.+)$/.exec(w);
          return m ? (item.dataset[m[1] ?? ''] ?? '') === m[2] : text.includes(w);
        });
        item.hidden = !match;
        if (match && item.tagName === 'TR') shown++;
      }
      if (count) count.textContent = words.length ? `${shown} matching` : '';
      for (const chip of chips) {
        chip.setAttribute('aria-pressed', String(input.value.trim().toLowerCase() === (chip.dataset.filterSet ?? '')));
      }
    };
    input.addEventListener('input', run);
    for (const chip of chips) {
      chip.addEventListener('click', () => {
        input.value = chip.dataset.filterSet ?? '';
        run();
      });
    }
    run();
  }
}

/** Mark the dropdown entry for the section you are reading, and let Escape close menus. */
function setupMenuState(): void {
  const mark = (): void => {
    const here = window.location.pathname.replace(/index\.html$/, '');
    for (const a of Array.from(document.querySelectorAll<HTMLAnchorElement>('.nav .submenu a'))) {
      const url = new URL(a.href, window.location.href);
      const same = url.pathname.replace(/index\.html$/, '') === here && url.hash !== '' && url.hash === window.location.hash;
      if (same) a.setAttribute('aria-current', 'location');
      else a.removeAttribute('aria-current');
    }
  };
  mark();
  window.addEventListener('hashchange', mark);
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const open = document.querySelector<HTMLElement>('.top[data-open="true"]');
    if (open) {
      open.setAttribute('data-open', 'false');
      document.querySelector<HTMLButtonElement>('.nav-toggle')?.setAttribute('aria-expanded', 'false');
    }
    const active = document.activeElement;
    if (active instanceof HTMLElement && active.closest('.submenu')) active.blur();
  });
}

/** Highlight the "On this page" entry for the heading nearest the top of the window. */
function setupToc(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.toc a[href^="#"]'));
  if (links.length === 0 || !('IntersectionObserver' in window)) return;
  const byId = new Map<string, HTMLAnchorElement>();
  for (const link of links) byId.set(decodeURIComponent(link.hash.slice(1)), link);
  const visible = new Set<string>();
  const mark = (): void => {
    const first = Array.from(byId.keys()).find((id) => visible.has(id));
    for (const [id, link] of byId) {
      if (id === first) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target.id);
        else visible.delete(entry.target.id);
      }
      mark();
    },
    { rootMargin: '-80px 0px -65% 0px' },
  );
  for (const id of byId.keys()) {
    const heading = document.getElementById(id);
    if (heading) observer.observe(heading);
  }
}

function ready(): void {
  for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>('.theme-toggle'))) {
    button.addEventListener('click', () => setTheme(effective() === 'dark' ? 'light' : 'dark'));
  }
  refreshToggles();
  dark.addEventListener('change', refreshToggles);
  setupCopy();
  setupTabs();
  setupMenu();
  setupFilters();
  setupMenuState();
  setupToc();
  revealHash();
  window.addEventListener('hashchange', revealHash);
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready);
else ready();
