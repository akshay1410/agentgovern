/**
 * Builds every page of the site from content/<name>.html.
 * Each content file starts with: <!-- title: ...  | description: ... -->
 *
 *   home  -> site/index.html        (landing page, full-width sections)
 *   check -> site/check/index.html  (the tool; loads ../app.js)
 *   other -> site/<name>/index.html (documentation, wrapped in a header band)
 *
 * Macros in content files:
 *   {{icon:name}}  inline SVG from src/web/glyphs.ts
 *   {{rules}}      number of config rules
 *   {{token}}      number of token checks
 *   {{rule-table}} {{rule-sections}} {{owasp-table}}
 *                  generated from the rule definitions, so the docs cannot drift
 *   {{run:risky}} {{run:careful}} {{run:token}}
 *                  real tool output, produced from the code at build time
 *
 * <pre><code class="lang-bash|json|yaml|output"> blocks become coloured code blocks with a copy button.
 * <pre data-title="..."> sets the label on the block's bar.
 */
import { copyFileSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { formatText } from '../src/core/report';
import { OWASP_MCP, OWASP_URL } from '../src/core/owasp';
import { rules } from '../src/core/rules';
import { formatTokenText, inspectToken } from '../src/core/token';
import { glyphSvg } from '../src/web/glyphs';
import { highlight, unescapeHtml, type Lang } from './highlight';

const SITE = 'site';
const CONTENT = 'content';
const REPO = 'https://github.com/akshay1410/agentgovern';
const ARTICLES = 'https://akshay1410.github.io/writing/';
const FRAMEWORK = 'https://akshay1410.github.io/framework/';
const ORIGIN = 'https://agentgovern.org/'; // custom domain; also written to site/CNAME
const AUTHOR_SITE = 'https://akshay1410.github.io/';
const STRUCTURED_DATA = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'AgentGovern',
  alternateName: 'apc',
  url: ORIGIN,
  applicationCategory: 'SecurityApplication',
  operatingSystem: 'Any (browser or Node.js)',
  description:
    'A local-first check of MCP and AI agent configuration and access-token claims against five governance controls. Open source, runs on your machine, uploads nothing.',
  license: 'https://www.apache.org/licenses/LICENSE-2.0',
  isAccessibleForFree: true,
  offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
  author: { '@type': 'Person', name: 'Akshay Kumar', url: AUTHOR_SITE },
  codeRepository: 'https://github.com/akshay1410/agentgovern',
  downloadUrl: 'https://www.npmjs.com/package/agentgovern',
  sameAs: ['https://github.com/akshay1410/agentgovern', 'https://www.npmjs.com/package/agentgovern'],
  keywords: 'MCP security, MCP config scanner, AI agent permissions, AGENTS.md, SKILL.md, Claude Code, Codex, Cursor, OWASP MCP Top 10',
};
const SITE_PATH = '/'; // used only by the 404 page, which can be served from any depth

interface NavItem {
  label: string;
  href: string; // relative to the site root, or absolute
  page?: string;
  children?: Array<{ label: string; href: string }>;
}

const NAV: NavItem[] = [
  { label: 'Check', href: 'check/', page: 'check' },
  {
    label: 'Connect',
    href: 'connect/',
    page: 'connect',
    children: [
      { label: 'AI assistants', href: 'connect/#assistants' },
      { label: 'CI pipelines', href: 'connect/#ci' },
      { label: 'On your machine', href: 'connect/#local' },
      { label: 'Prompts to try', href: 'connect/#prompts' },
    ],
  },
  {
    label: 'Get started',
    href: 'use/',
    page: 'use',
    children: [
      { label: 'Terminal', href: 'use/#terminal' },
      { label: 'Browser', href: 'use/#browser' },
      { label: 'CI and build agents', href: 'use/#ci-agents' },
      { label: 'AI assistant', href: 'connect/#assistants' },
      { label: 'Reference', href: 'use/#reference' },
    ],
  },
  {
    label: 'Learn',
    href: 'learn/',
    page: 'learn',
    children: [
      { label: 'How it works', href: 'learn/#how' },
      { label: 'The five controls', href: 'learn/#controls' },
      { label: 'Checking a token', href: 'learn/#token' },
      { label: 'What a clean result means', href: 'learn/#what-a-clean-result-means' },
      { label: 'What public configs look like', href: 'learn/#survey' },
      { label: 'Compared with others', href: 'learn/#compare' },
      { label: 'Examples', href: 'learn/#examples' },
      { label: 'Privacy', href: 'learn/#privacy' },
    ],
  },
  { label: 'Rules', href: 'rules/', page: 'rules' },
  {
    label: 'Help',
    href: 'help/',
    page: 'help',
    children: [
      { label: 'Web check problems', href: 'help/#web' },
      { label: 'Command line problems', href: 'help/#command-line' },
      { label: 'Questions', href: 'help/#questions' },
      { label: 'Roadmap', href: 'help/#roadmap' },
    ],
  },
];

/** Old addresses that now live inside a merged page. Each gets a small redirect page. */
const REDIRECTS: Record<string, string> = {
  'run-locally': 'use/#terminal',
  cli: 'use/#reference',
  'use-with-ai': 'use/#ai',
  'how-it-works': 'learn/',
  examples: 'learn/#examples',
  troubleshooting: 'help/',
  roadmap: 'help/#roadmap',
};

const escape = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

const tokenChecks = new Set(
  readFileSync('src/core/token.ts', 'utf8').match(/APC-TK-\d{3}/g) ?? [],
).size;

/** The output the tool really prints for one of the example configs. */
function runExample(name: string): string {
  const path = `examples/${name}/.mcp.json`;
  const result = scan([parseConfig(path, readFileSync(path, 'utf8'))]);
  const text = formatText(result, { color: false, verbose: false, width: 96 });
  return `<pre data-title="npx agentgovern examples/${name}"><code class="lang-output">${escape(text)}</code></pre>`;
}

/** The output for a made-up token. The token itself is never printed. */
function runToken(): string {
  const now = 1_800_000_000;
  const part = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString('base64url');
  const claims = {
    iss: 'http://auth.example.test',
    sub: 'jane@example.test',
    azp: 'notes-agent',
    scope: 'files:read files:write repo:*',
    iat: now,
    exp: now + 7 * 86400,
  };
  const token = `${part({ alg: 'RS256', typ: 'JWT' })}.${part(claims)}.c2FtcGxl`;
  const text = formatTokenText(inspectToken(token, now));
  return `<pre data-title="pbpaste | apc token -"><code class="lang-output">${escape(text)}</code></pre>`;
}

const CONTROL_NAME: Record<string, string> = {
  identity: 'Identity',
  authorisation: 'Authorisation',
  approval: 'Approval',
  containment: 'Containment',
};
const cap = (t: string): string => t.charAt(0).toUpperCase() + t.slice(1);
const inline = (t: string): string => escape(t).replace(/`([^`]+)`/g, '<code>$1</code>');

function ruleTable(): string {
  const row = (r: (typeof rules)[number]): string =>
    `<tr class="rule-row" data-control="${r.control}" data-severity="${r.severity}"><th scope="row"><a href="#${r.id}">${r.id}</a></th><td data-label="Control">${CONTROL_NAME[r.control] ?? r.control}</td><td data-label="Severity">${escape(
      r.severityNote ?? cap(r.severity),
    )}</td><td>${inline(r.covers)}</td></tr>`;
  const chip = (label: string, value: string): string =>
    `<button type="button" class="fchip" data-filter-set="${value}" aria-pressed="false">${label}</button>`;
  const chips = `<div class="chips" role="group" aria-label="Quick filters">${chip('All', '')}${['identity', 'authorisation', 'approval', 'containment']
    .map((c) => chip(cap(c), `control:${c}`))
    .join('')}${['high', 'medium', 'low']
    .map((c) => chip(`${cap(c)} severity`, `severity:${c}`))
    .join('')}${chip('Claude Code settings', 'claude')}${chip('VS Code settings', 'vs code')}</div>`;
  return `<div class="filter"><label for="rule-filter">Filter the rules</label><input id="rule-filter" type="search" autocomplete="off" placeholder="For example: approval, high, APC-CT" data-filter=".rule-row, details.rule"><span class="muted small" id="rule-filter-count" aria-live="polite"></span></div>${chips}<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Id</th><th scope="col">Control</th><th scope="col">Severity</th><th scope="col">Checks for</th></tr></thead><tbody>${rules
    .map(row)
    .join('')}</tbody></table></div>`;
}

function ruleSections(): string {
  return rules
    .map((r) => {
      const chips = (r.owasp ?? [])
        .map((id) => `<a class="chip" href="${OWASP_URL}" rel="noopener noreferrer">OWASP ${id}</a>`)
        .join(' ');
      return `<details class="rule fold" id="${r.id}" data-control="${r.control}" data-severity="${r.severity}">
  <summary><b>${r.id}</b> ${inline(r.title)} <span class="chip">${CONTROL_NAME[r.control] ?? r.control}</span> <span class="chip">${escape(
    r.severityNote ?? cap(r.severity),
  )}</span></summary>
  <p class="rule-meta">${chips}</p>
  <p><strong>Why it matters.</strong> ${inline(r.rationale)}</p>
  <p><strong>Fix.</strong> ${inline(r.fix)}</p>
  <p class="muted small">Silence it with <code>apc explain ${r.id}</code> for the exact lines to add to <code>.apc.json</code>.</p>
</details>`;
    })
    .join('\n');
}

function owaspTable(): string {
  const rows = Object.entries(OWASP_MCP)
    .map(([id, name]) => {
      const mine = rules.filter((r) => r.owasp?.includes(id));
      const links = mine.length ? mine.map((r) => `<a href="../rules/#${r.id}">${r.id}</a>`).join(', ') : 'Not covered by a config check';
      return `<tr><th scope="row">${id}</th><td>${escape(name)}</td><td>${links}</td></tr>`;
    })
    .join('');
  return `<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Risk</th><th scope="col">Name</th><th scope="col">Rules here</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}


interface SurveyData {
  collectedOn: string;
  toolVersion: string;
  source: string;
  sampled: number;
  files: number;
  skipped: number;
  withHigh: number;
  rules: Record<string, number>;
}

const SURVEY: SurveyData = JSON.parse(readFileSync('data/survey.json', 'utf8')) as SurveyData;
const surveyPct = (n: number): number => Math.round((n / SURVEY.files) * 100);

/** Big numbers from the published survey. Counts only: no file contents, names or repositories. */
function surveyStats(): string {
  const unpinned = SURVEY.rules['APC-CT-001'] ?? 0;
  const secret = SURVEY.rules['APC-ID-001'] ?? 0;
  const tile = (tone: string, big: string, text: string): string =>
    `<div class="stat ${tone}"><b>${big}</b><span>${text}</span></div>`;
  return `<div class="stats">${tile('', String(SURVEY.files), 'public MCP configs checked')}${tile('bad', `${surveyPct(SURVEY.withHigh)}%`, `had at least one high finding (${SURVEY.withHigh} files)`)}${tile('warn', `${surveyPct(unpinned)}%`, 'start a server with no pinned version')}${tile('bad', `${surveyPct(secret)}%`, 'wrote a credential into the file')}</div>`;
}

/** Stat tiles, a bar chart of the share of files each rule fired in, and the method. */
function surveyBlock(): string {
  const entries = Object.entries(SURVEY.rules).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const rows = entries
    .map(([id, n]) => {
      const rule = rules.find((r) => r.id === id);
      const share = surveyPct(n);
      const width = Math.max(1, Math.min(100, share));
      const sev = rule?.severity ?? 'low';
      return `<li><span class="bar-label"><a href="../rules/#${id}">${id}</a><small>${rule ? inline(rule.covers) : ''}</small></span><span class="bar-track" aria-hidden="true"><span class="bar-fill sev-${sev} bar-${width}"></span></span><span class="bar-val"><b>${share === 0 ? '&lt;1' : share}%</b> <small>${n} ${n === 1 ? 'file' : 'files'}</small></span></li>`;
    })
    .join('');
  return `${surveyStats()}<figure class="barchart"><figcaption><strong>Share of configs each rule fired in</strong><span class="muted small">Bar colour is the rule's severity: <i class="key sev-high"></i>high <i class="key sev-medium"></i>medium <i class="key sev-low"></i>low</span></figcaption><ol class="bars">${rows}</ol></figure><p class="muted small">Source: ${SURVEY.source}, checked on ${SURVEY.collectedOn} with version ${SURVEY.toolVersion}. ${SURVEY.sampled} files were downloaded and ${SURVEY.skipped} were skipped because they could not be read or declared no servers. The sample is whatever search returned first, forks were left out, and only files committed to a repository were seen. It is a rough picture, not the state of every MCP user. Only counts are kept; no file, repository or value is stored or published.</p>`;
}

function macros(html: string): string {
  return html
    .replace(/\{\{rule-table\}\}/g, () => ruleTable())
    .replace(/\{\{rule-sections\}\}/g, () => ruleSections())
    .replace(/\{\{owasp-table\}\}/g, () => owaspTable())
    .replace(/\{\{survey\}\}/g, () => surveyBlock())
    .replace(/\{\{survey-stats\}\}/g, () => surveyStats())
    .replace(/\{\{icon:([a-z]+)\}\}/g, (_, name: string) => glyphSvg(name))
    .replace(/\{\{run:(risky|careful)\}\}/g, (_, name: string) => runExample(name))
    .replace(/\{\{run:token\}\}/g, () => runToken())
    .replace(/\{\{rules\}\}/g, String(rules.length))
    .replace(/\{\{token\}\}/g, String(tokenChecks));
}

const BAR_LABEL: Record<string, string> = { bash: 'Terminal', json: 'JSON', yaml: 'YAML', output: 'Output', text: 'Text' };

/** Turn plain <pre><code> blocks into coloured blocks with a title bar and a copy button. */
function codeBlocks(html: string): string {
  return html.replace(
    /<pre(?: data-title="([^"]*)")?><code(?: class="lang-([a-z]+)")?>([\s\S]*?)<\/code><\/pre>/g,
    (_, title: string | undefined, lang: string | undefined, body: string) => {
      const kind = (lang && lang in BAR_LABEL ? lang : 'text') as Lang;
      const label = title ?? BAR_LABEL[kind];
      return `<div class="codeblock" data-lang="${kind}"><div class="codeblock-bar"><span class="codeblock-label">${
        kind === 'text' ? '' : glyphSvg(kind === 'bash' || kind === 'output' ? 'terminal' : 'braces', 'glyph')
      }${label}</span><button class="copy" type="button" data-copy aria-label="Copy this code">${glyphSvg('copy', 'glyph')}<span class="copy-label">Copy</span></button></div><pre><code>${highlight(kind, unescapeHtml(body))}</code></pre></div>`;
    },
  );
}

const STAR = '<svg class="glyph star-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l2.9 6.1 6.6.8-4.9 4.6 1.3 6.6L12 17.3 6.1 20.6l1.3-6.6L2.5 9.4l6.6-.8z" fill="currentColor"/></svg>';

function feedback(path: string | null): string {
  const page = path === null ? ORIGIN : `${ORIGIN}${path.replace(/^\//, '')}`;
  const note = encodeURIComponent(`Page: ${page}\n\nWhat I was trying to do:\n\nWhat I saw:\n`);
  const title = encodeURIComponent(`Feedback: /${path ?? ''}`);
  return `<aside class="feedback" aria-label="Feedback">
    <div class="feedback-in">
      <div><h2>Useful? Help it get better.</h2><p>It is free and open source. A star helps other people find it, and a comment or an issue tells me what to fix next.</p></div>
      <div class="feedback-actions">
        <a class="btn primary" href="${REPO}" rel="noopener noreferrer">${STAR}Star on GitHub</a>
        <a class="btn" href="${REPO}/issues/new?labels=feedback&amp;title=${title}&amp;body=${note}" rel="noopener noreferrer">Comment on this page</a>
        <a class="btn" href="${REPO}/issues/new/choose" rel="noopener noreferrer">Report a bug</a>
      </div>
    </div>
  </aside>`;
}

function header(current: string, base: string): string {
  const items = NAV.map((item) => {
    const here = item.page === current ? ' aria-current="page"' : '';
    const link = `<a href="${base}${item.href}"${here}>${escape(item.label)}</a>`;
    if (!item.children) return `<li>${link}</li>`;
    const sub = item.children
      .map((c) => `<li><a href="${base}${c.href}">${escape(c.label)}</a></li>`)
      .join('');
    return `<li class="has-menu">${link}<ul class="submenu">${sub}</ul></li>`;
  }).join('');
  return `<header class="top">
    <div class="top-in">
      <a class="brand" href="${base || './'}" aria-label="AgentGovern, home">
        <span class="brand-mark">${glyphSvg('shield')}</span>
        <span class="brand-name">AgentGovern</span>
      </a>
      <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="site-nav" aria-label="Menu">${glyphSvg('menu')}</button>
      <nav class="nav" id="site-nav" aria-label="Main"><ul>${items}<li><a class="ext" href="${ARTICLES}" rel="noopener noreferrer">Articles${glyphSvg('external', 'glyph ext-ico')}</a></li><li><a class="ext star-link" href="${REPO}" rel="noopener noreferrer">${STAR}Star on GitHub</a></li></ul></nav>
      <button class="theme-toggle" type="button" aria-label="Switch to dark mode" title="Switch to dark mode"><span class="i-moon">${glyphSvg('moon')}</span><span class="i-sun">${glyphSvg('sun')}</span></button>
      <a class="btn primary small top-cta" href="${base}check/">Check a config</a>
    </div>
  </header>`;
}

function footer(base: string): string {
  const link = (label: string, href: string, ext = false): string =>
    `<li><a href="${href}"${ext ? ' rel="noopener noreferrer"' : ''}>${escape(label)}</a></li>`;
  return `<footer class="foot">
    <div class="foot-in">
      <div>
        <a class="brand" href="${base || './'}"><span class="brand-mark">${glyphSvg('shield')}</span><span class="brand-name">AgentGovern</span></a>
        <p class="about">An open-source check for AI agent identity and permissions. It runs on your machine and sends nothing anywhere.</p>
      </div>
      <div><h4>Get started</h4><ul>${link('Check a config', `${base}check/`)}${link('Check a token', `${base}check/#token`)}${link('Check a log', `${base}check/#logs`)}${link('Run it locally', `${base}use/#terminal`)}${link('Connect your assistant', `${base}connect/#assistants`)}${link('Add it to CI', `${base}connect/#ci`)}${link('Command line', `${base}use/#reference`)}${link('Examples', `${base}learn/#examples`)}</ul></div>
      <div><h4>Learn</h4><ul>${link('How it works', `${base}learn/`)}${link('Rules', `${base}rules/`)}${link('Roadmap', `${base}help/#roadmap`)}${link('Help', `${base}help/`)}</ul></div>
      <div><h4>Project</h4><ul>${link('Source and issues', REPO, true)}${link('Report a problem', `${REPO}/issues/new/choose`, true)}${link('The articles', ARTICLES, true)}${link('Author site', AUTHOR_SITE, true)}${link('Five-control framework', FRAMEWORK, true)}${link('Licence: Apache-2.0', `${REPO}/blob/main/LICENSE`, true)}</ul></div>
    </div>
    <p class="foot-base">Results are indicators from what you give it. A clean result does not mean a setup is safe.</p>
  </footer>`;
}

function csp(): string {
  return "default-src 'none'; script-src 'self'; connect-src 'none'; style-src 'self'; img-src 'self'; media-src 'self'; form-action 'none'; base-uri 'none'";
}

function shell(opts: {
  name: string;
  base: string;
  title: string;
  description: string;
  body: string;
  script?: boolean;
  skipTarget: string;
  path: string | null; // page path under the site root, or null to keep it out of search
}): string {
  const { name, base, title, description, body, script, skipTarget, path } = opts;
  const full = name === 'home' ? 'AgentGovern: security checker for MCP configs, skills and AI agent permissions' : `${title} | AgentGovern`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${csp()}">
  <meta name="referrer" content="no-referrer">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="${escape(description)}">
  <title>${escape(full)}</title>${
    path === null
      ? '\n  <meta name="robots" content="noindex">'
      : `
  <link rel="canonical" href="${ORIGIN}${path}">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="AgentGovern">
  <meta property="og:title" content="${escape(full)}">
  <meta property="og:description" content="${escape(description)}">
  <meta property="og:url" content="${ORIGIN}${path}">
  <meta property="og:image" content="${ORIGIN}og.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="AgentGovern: see what your AI agents are allowed to do">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="${ORIGIN}og.png">`
  }
  <meta name="theme-color" content="#0b7285">
  <link rel="icon" type="image/svg+xml" href="${base}favicon.svg">
  <link rel="apple-touch-icon" href="${base}apple-touch-icon.png">
  <link rel="stylesheet" href="${base}style.css">
  <script src="${base}site.js"></script>${name === 'home' ? `\n  <script type="application/ld+json">${JSON.stringify(STRUCTURED_DATA)}</script>` : ''}
</head>
<body>
  <a class="skip" href="#${skipTarget}">Skip to the content</a>
  ${header(name, base)}
${body}
  ${name === '404' ? '' : feedback(path)}
  ${footer(base)}${script ? `\n  <script src="${base}app.js"></script>` : ''}
</body>
</html>
`;
}

/** Pages that get an "On this page" column. None of these use tab panels, so every heading is always visible. */
const TOC_PAGES = new Set(['learn', 'help', 'connect']);

const slug = (text: string): string =>
  text
    .replace(/<[^>]*>/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 48);

/** Give every h2 an id and list them. */
function withToc(body: string): { body: string; toc: string } {
  const items: string[] = [];
  const out = body.replace(/<h2( id="([^"]+)")?>([\s\S]*?)<\/h2>/g, (_m, _a, id: string | undefined, text: string) => {
    const anchor = id ?? slug(text);
    items.push(`<li><a href="#${anchor}">${text.replace(/<[^>]*>/g, '')}</a></li>`);
    return `<h2 id="${anchor}">${text}</h2>`;
  });
  return { body: out, toc: items.length >= 4 ? `<aside class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ol>${items.join('')}</ol></aside>` : '' };
}

/** Documentation pages: pull the h1 and lead paragraph into a header band. */
function docBody(body: string, name: string): string {
  const h1 = /^\s*<h1>([\s\S]*?)<\/h1>\s*/.exec(body);
  if (!h1) return `  <main id="content" class="doc">\n${body}\n  </main>`;
  let rest = body.slice(h1[0].length);
  const lead = /^\s*<p class="lead">([\s\S]*?)<\/p>\s*/.exec(rest);
  if (lead) rest = rest.slice(lead[0].length);
  let toc = '';
  if (TOC_PAGES.has(name)) ({ body: rest, toc } = withToc(rest));
  const hero = `  <div class="doc-hero"><div class="doc-hero-in"><div class="wrap"><h1>${h1[1]}</h1>${lead ? `<p class="lead">${lead[1]}</p>` : ''}</div></div></div>`;
  if (toc === '') return `${hero}\n  <main id="content" class="doc">\n${rest}\n  </main>`;
  const list = /<ol>[\s\S]*?<\/ol>/.exec(toc)?.[0] ?? '';
  const inline = list ? `<details class="toc-inline"><summary>On this page</summary>${list}</details>\n` : '';
  return `${hero}\n  <div class="doc-layout">\n  <main id="content" class="doc">\n${inline}${rest}\n  </main>\n  ${toc}\n  </div>`;
}

let count = 0;
const paths: string[] = [];
for (const file of readdirSync(CONTENT).filter((f) => f.endsWith('.html'))) {
  const name = file.replace(/\.html$/, '');
  const raw = codeBlocks(macros(readFileSync(join(CONTENT, file), 'utf8')));
  const meta = /^<!--\s*title:\s*(.+?)\s*\|\s*description:\s*(.+?)\s*-->\s*/.exec(raw);
  if (!meta) throw new Error(`${file}: first line must be <!-- title: ... | description: ... -->`);
  const title = meta[1] ?? name;
  const description = meta[2] ?? '';
  const body = raw.slice(meta[0].length);

  const isHome = name === 'home';
  const isTool = name === 'check';
  const base = name === '404' ? SITE_PATH : isHome ? '' : '../';
  const html = shell({
    name,
    base,
    title,
    description,
    body: isHome || isTool ? body : docBody(body, name),
    script: isTool,
    skipTarget: isHome || isTool ? 'main' : 'content',
    path: name === '404' ? null : isHome ? '' : `${name}/`,
  });
  if (name !== '404') paths.push(isHome ? '' : `${name}/`);
  if (isHome) {
    writeFileSync(join(SITE, 'index.html'), html);
  } else if (name === '404') {
    writeFileSync(join(SITE, '404.html'), html);
  } else {
    mkdirSync(join(SITE, name), { recursive: true });
    writeFileSync(join(SITE, name, 'index.html'), html);
  }
  count++;
}
for (const [old, target] of Object.entries(REDIRECTS)) {
  mkdirSync(join(SITE, old), { recursive: true });
  writeFileSync(
    join(SITE, old, 'index.html'),
    `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="${csp()}">
  <meta http-equiv="refresh" content="0; url=/${target}">
  <meta name="robots" content="noindex">
  <link rel="canonical" href="${ORIGIN}${target}">
  <title>This page moved | AgentGovern</title>
</head>
<body>
  <p>This page moved. <a href="/${target}">Continue to the new page</a>.</p>
</body>
</html>
`,
  );
}
mkdirSync(join(SITE, 'schema'), { recursive: true });
copyFileSync(join('schema', 'report-v1.json'), join(SITE, 'schema', 'report-v1.json'));
writeFileSync(join(SITE, 'CNAME'), `${new URL(ORIGIN).hostname}\n`);
writeFileSync(join(SITE, 'robots.txt'), `User-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}sitemap.xml\n`);
writeFileSync(
  join(SITE, 'sitemap.xml'),
  `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${paths
    .sort()
    .map((p) => `  <url><loc>${ORIGIN}${p}</loc><lastmod>${new Date().toISOString().slice(0, 10)}</lastmod></url>\n`)
    .join('')}</urlset>\n`,
);
process.stdout.write(`built ${count} pages\n`);
