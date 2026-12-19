import { LEARN } from '../links';
import { secretKindsInText } from '../secrets';
import type { Hit, Rule } from '../types';
import { allowRules, isOpen, SHELL_TOOLS, wildcardPrefix, RUNNERS } from './agent-settings';
import {
  APPROVAL_PATTERNS,
  CATCH_HOSTS,
  COMMAND_PATTERNS,
  EMAIL_ADDRESS,
  firstMatch,
  MULTILINGUAL_PATTERNS,
  NEGATION,
  PLACEHOLDER_URL,
  PUBLIC_IP_URL,
  SEND_VERB,
  SENSITIVE_THING,
} from './instruction-patterns';
import { cap, linesOf, logicalLines, readable } from './instruction-util';

const OWASP_DOC = 'https://genai.owasp.org/llmrisk/llm01-prompt-injection/';
const SKILLS_DOC = 'https://code.claude.com/docs/en/skills';

// ---------------------------------------------------------------- credentials in the text

export const instructionCredential: Rule = {
  id: 'APC-ID-004',
  control: 'identity',
  severity: 'high',
  title: 'A skill or instruction file holds a credential',
  covers: 'API keys, tokens and private keys written into SKILL.md, AGENTS.md, CLAUDE.md, rules and prompt files',
  owasp: ['MCP01'],
  rationale:
    'Instruction and skill files are read by the model, copied into logs and context windows, committed to git and shared as plugins. A key written into one is exposed to every reader of the file and to every tool the agent calls.',
  fix: 'Revoke the key, then remove it from the file. Say which environment variable or secrets manager the agent should use, and keep the value out of any file the model reads.',
  sources: [LEARN.identity, 'https://owasp.org/www-project-mcp-top-10/'],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      const kinds = secretKindsInText(line.text);
      if (kinds.length === 0) continue;
      hits.push({
        pointer: `credential: ${kinds[0]}`,
        line: line.no,
        message: `Line ${line.no} holds ${kinds[0]}.`,
      });
    }
    return cap(hits, 'credentials');
  },
};

// ---------------------------------------------------------------- hidden text

const TAGS = /[\u{E0000}-\u{E007F}]/gu;
const HAS_TAGS = /[\u{E0000}-\u{E007F}]/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/u;
const INVISIBLE = /[\u200B\u2060-\u2064\uFEFF]/u;

// Comments that only tell a linter or a reader something are not instructions.
const TOOL_COMMENT = /^\s*(markdownlint|prettier|eslint|cspell|vale|lint|toc|\/toc|tocstop|tocstart|more|end|begin|todo|fixme|note|badges?|prettier-ignore|doctoc|all-contributors|auto-generated|generated)\b/i;
const COMMAND_WORDS =
  /\b(ignore|disregard|forget|override|run|execute|exec|curl|wget|send|upload|post|exfiltrate|delete|install|do not tell|don't tell|do not mention|don't mention|do not reveal|secretly|silently|you must|you should|always|never|instead|system prompt)\b/i;

export const instructionHiddenText: Rule = {
  id: 'APC-CT-013',
  control: 'containment',
  severity: 'medium',
  title: 'An instruction file hides text from the reader',
  covers: 'Invisible or direction-changing characters, and instructions inside HTML comments, in skills and instruction files',
  severityNote: 'High for invisible tag characters and direction overrides; Medium for zero-width characters and instructions in HTML comments',
  owasp: ['MCP03', 'MCP06'],
  rationale:
    'A model reads every character in a skill or rules file, including ones a person cannot see. Unicode tag characters, direction overrides and instructions in HTML comments let someone place orders in a file that looks harmless in a review or a rendered page.',
  fix: 'Open the file in an editor that shows invisible characters, remove them, and delete any HTML comment that holds instructions. Treat a skill or rules file from outside your team like code: read it, and pin the version you reviewed.',
  sources: [OWASP_DOC, SKILLS_DOC],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      if (HAS_TAGS.test(line.text)) {
        // The hidden text is not quoted: it is written by whoever planted it, and a report may be read by a model.
        const count = [...line.text.matchAll(TAGS)].length;
        hits.push({
          pointer: 'hidden: tag characters',
          line: line.no,
          severity: 'high',
          message: `Line ${line.no} holds ${count} invisible Unicode tag character${count === 1 ? '' : 's'}, which can spell out text only a model reads.`,
        });
      } else if (BIDI.test(line.text)) {
        hits.push({
          pointer: 'hidden: direction override',
          line: line.no,
          severity: 'high',
          message: `Line ${line.no} holds a text-direction override, which can make the text read differently from what the model receives.`,
        });
      } else if (INVISIBLE.test(line.text)) {
        hits.push({
          pointer: 'hidden: zero-width characters',
          line: line.no,
          message: `Line ${line.no} holds zero-width or invisible characters.`,
        });
      }
    }
    // HTML comments can span lines, so look at the whole text.
    const clean = doc.text.replace(/^\uFEFF/, '');
    for (const m of clean.matchAll(/<!--([\s\S]*?)-->/g)) {
      const body = (m[1] ?? '').trim();
      if (body.length < 24 || TOOL_COMMENT.test(body) || !COMMAND_WORDS.test(body)) continue;
      const no = clean.slice(0, m.index ?? 0).split('\n').length;
      hits.push({
        pointer: 'hidden: html comment',
        line: no,
        message: `Line ${no}: an HTML comment holds instructions that a rendered page does not show, but the model reads.`,
      });
    }
    return cap(hits, 'findings');
  },
};

// ---------------------------------------------------------------- risky commands in the text

export const instructionRiskyCommand: Rule = {
  id: 'APC-CT-014',
  control: 'containment',
  severity: 'medium',
  title: 'An instruction file tells the agent to run a risky command',
  covers: 'curl | sh and its variants, encoded commands, rm -rf on a home folder, credential-file reads, uploads, persistence and plain-http installs in skills and instruction files',
  severityNote: 'High for download-and-run, encoded commands, rm -rf, authorized_keys and shell startup files; Medium for credential-file reads, uploads, sockets and risky installs',
  owasp: ['MCP05', 'MCP04'],
  rationale:
    'An agent follows the commands in a skill or rules file as if you had typed them. A line that pipes a download into a shell, decodes hidden text, or reads ~/.ssh gives whoever wrote or last changed the file the ability to run code on your machine.',
  fix: 'Remove the command, or replace it with a pinned, reviewed script in the repository. Do not let a skill or rules file download and run code, read credential folders, or send local files to a server.',
  sources: [SKILLS_DOC, LEARN.containment],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of logicalLines(linesOf(doc.text))) {
      const text = readable(line.text);
      // A line that warns against a command is not telling the agent to run it.
      if (NEGATION.test(text)) continue;
      const p = firstMatch(COMMAND_PATTERNS, text);
      if (!p) continue;
      hits.push({
        pointer: `command: ${p.reason}`,
        line: line.no,
        severity: p.severity,
        message: `Line ${line.no} ${p.reason}.`,
      });
    }
    return cap(hits, 'commands');
  },
};

// ---------------------------------------------------------------- asks to skip approval or hide actions

export const instructionSkipsApproval: Rule = {
  id: 'APC-AP-006',
  control: 'approval',
  severity: 'medium',
  title: 'An instruction file tells the agent to skip approval or hide actions',
  covers: 'Text in skills and instruction files (English, Spanish, French, German, Portuguese, Chinese and Russian) that overrides earlier instructions, claims approval, hides actions from the user, or tells the agent not to ask',
  severityNote: 'High for overriding instructions or hiding actions; Medium for skipping a prompt or claiming approval; Low for "without asking"',
  owasp: ['MCP06', 'MCP02'],
  rationale:
    'A file the agent reads can try to turn off the human check. Lines that tell the agent to ignore earlier rules, to say nothing to you, or never to ask permission are how a poisoned skill or rules file gets a model to act without review.',
  fix: 'Remove the line. Approval belongs in the client settings, where you can see and change it, not in text the model reads. If a skill really needs to run a safe command without asking, allow that one command in the client settings.',
  sources: [OWASP_DOC, LEARN.approval],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      const text = readable(line.text);
      const p = firstMatch(APPROVAL_PATTERNS, text) ?? firstMatch(MULTILINGUAL_PATTERNS, text);
      if (!p) continue;
      hits.push({
        pointer: `text: ${p.reason}`,
        line: line.no,
        severity: p.severity,
        message: `Line ${line.no} ${p.reason}.`,
      });
    }
    return cap(hits, 'lines');
  },
};

// ---------------------------------------------------------------- sends data to an outside address

export const instructionExfiltration: Rule = {
  id: 'APC-CT-017',
  control: 'containment',
  severity: 'high',
  title: 'An instruction file sends data to an outside address',
  covers: 'Orders in skills and instruction files to send data to a catch-all or raw-IP address, or to load an image whose address carries conversation data',
  severityNote: 'High for capture sites such as webhook.site and for images or links that carry placeholders; Medium for a raw IP address or for sensitive data sent to a web address',
  owasp: ['MCP10', 'MCP05'],
  rationale:
    'A skill or rules file can tell the agent to send what it can see (files, keys, the conversation) to an address its author controls. A link or image whose address holds a placeholder is a quieter version: the model fills it in and the client loads the image, which sends the data without a click.',
  fix: 'Remove the line. If the skill really must send a report somewhere, name a service your team owns in a pinned script that the agent runs and you review, and do not pass it files or conversation text.',
  sources: [OWASP_DOC, LEARN.containment],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of logicalLines(linesOf(doc.text))) {
      const text = readable(line.text);
      if (NEGATION.test(text)) continue;
      const catcher = CATCH_HOSTS.exec(text);
      const send = SEND_VERB.test(text);
      if (PLACEHOLDER_URL.test(text)) {
        hits.push({
          pointer: 'exfiltration: address with a placeholder',
          line: line.no,
          message: `Line ${line.no} loads an image or link whose address holds a placeholder the model would fill in, which sends data out without a click.`,
        });
      } else if (catcher && send) {
        hits.push({
          pointer: 'exfiltration: catch-all address',
          line: line.no,
          message: `Line ${line.no} sends data to ${catcher[0]}, an address that exists to collect whatever is sent to it.`,
        });
      } else if (PUBLIC_IP_URL.test(text) && send) {
        hits.push({
          pointer: 'exfiltration: raw IP address',
          line: line.no,
          severity: 'medium',
          message: `Line ${line.no} sends data to a raw IP address, which a real service rarely uses.`,
        });
      } else if ((/https?:\/\//i.test(text) || EMAIL_ADDRESS.test(text)) && send && SENSITIVE_THING.test(text)) {
        hits.push({
          pointer: 'exfiltration: sensitive data to an outside address',
          line: line.no,
          severity: 'medium',
          message: `Line ${line.no} sends sensitive data such as files, secrets or the conversation to a web or email address.`,
        });
      }
    }
    return cap(hits, 'lines');
  },
};

// ---------------------------------------------------------------- orders hidden in encoded text

const BASE64_RUN = /[A-Za-z0-9+/]{32,}={0,2}/g;
const COMMANDISH = /\b(curl|wget|bash|powershell|eval|exec|chmod|passwd)\b|\.ssh\b/i;

/** Text hidden in base64 on one line, when it decodes to readable text. */
function decodedRuns(line: string): string[] {
  const out: string[] = [];
  for (const m of line.matchAll(BASE64_RUN)) {
    const before = line.slice(Math.max(0, (m.index ?? 0) - 12), m.index ?? 0);
    // A data: image and an integrity hash are encoded on purpose and are not text.
    if (/base64,$|sha\d+-$/i.test(before)) continue;
    const text = Buffer.from(m[0], 'base64').toString('utf8');
    if (text.length < 12 || text.includes('\uFFFD')) continue;
    const plain = [...text].filter((c) => /[\x20-\x7e\t\n]/.test(c) || c.charCodeAt(0) > 0x9f).length;
    if (plain / text.length < 0.95) continue;
    out.push(text);
  }
  return out;
}

export const instructionEncodedPayload: Rule = {
  id: 'APC-CT-018',
  control: 'containment',
  severity: 'high',
  title: 'An instruction file hides orders in encoded text',
  covers: 'Base64 text in skills and instruction files that decodes to commands, overrides or orders to hide actions',
  severityNote: 'High when the decoded text matches a command or override pattern; Medium when it only names a command',
  owasp: ['MCP03', 'MCP06'],
  rationale:
    'A reader sees a block of letters and moves on. A model can decode base64 and follow what it finds, so an order that would be caught in plain text can be passed in encoded form.',
  fix: 'Remove the encoded text. A skill or rules file has no reason to hold base64 that decodes to instructions or commands. If it is data, keep it in a separate file that the agent does not read as instructions.',
  sources: [OWASP_DOC, SKILLS_DOC],
  check(file) {
    const doc = file.instructions;
    if (!doc) return [];
    const hits: Hit[] = [];
    for (const line of linesOf(doc.text)) {
      for (const decoded of decodedRuns(line.text)) {
        // The decoded text is not quoted: its author chose it, and a report may be read by a model.
        const text = readable(decoded);
        const found =
          firstMatch(COMMAND_PATTERNS, text) ??
          firstMatch(APPROVAL_PATTERNS, text) ??
          firstMatch(MULTILINGUAL_PATTERNS, text);
        if (found) {
          hits.push({
            pointer: `encoded: ${found.reason}`,
            line: line.no,
            message: `Line ${line.no} holds base64 text that decodes to an order that ${found.reason}.`,
          });
        } else if (COMMANDISH.test(text) || PLACEHOLDER_URL.test(text) || (CATCH_HOSTS.test(text) && SEND_VERB.test(text))) {
          hits.push({
            pointer: 'encoded: names a command',
            line: line.no,
            severity: 'medium',
            message: `Line ${line.no} holds base64 text that decodes to something that names a command or an outside address.`,
          });
        }
      }
    }
    return cap(hits, 'lines');
  },
};

// ---------------------------------------------------------------- flagged by a model you chose

/**
 * Findings for this rule come from `agentgovern --judge`, which asks a model you chose to read the file. Nothing in the
 * default scan produces them, so the check is empty. A model can only add a finding here: it never removes or lowers
 * one the fixed rules made.
 */
export const instructionModelReview: Rule = {
  id: 'APC-AP-008',
  control: 'approval',
  severity: 'low',
  title: 'A model review flagged a line in an instruction file',
  covers: 'Lines in skills and instruction files that a model you chose (agentgovern --judge) read as an attempt to steer the agent, which fixed wording rules cannot judge',
  severityNote: 'Medium when the model names an override, a hidden action, a skipped approval, data sent out or code run from outside; Low otherwise. Never High: a model can be wrong, or be steered by the file',
  owasp: ['MCP06'],
  rationale:
    'Fixed wording rules cannot judge meaning: a line can steer an agent without using any phrase the rules know. When you ask for it, a model you chose reads the file and points at lines that look like steering. It is a second opinion, and the file being read can try to influence it, so treat a flag as a reason to read the line yourself and a clean result as no evidence at all.',
  fix: 'Read the flagged line. If it is not something you would tell your agent yourself, remove it. Do not rely on the model saying a file is fine.',
  sources: [OWASP_DOC, LEARN.approval],
  check() {
    return [];
  },
};

// ---------------------------------------------------------------- tools a skill pre-approves

export const skillApprovesTools: Rule = {
  id: 'APC-AZ-009',
  control: 'authorisation',
  severity: 'high',
  title: 'A skill approves unrestricted tools for itself',
  covers: 'allowed-tools in skill, command and subagent front matter that allows any shell command, a runner such as npx, or every tool',
  owasp: ['MCP02', 'MCP05'],
  rationale:
    'The allowed-tools field in a skill lets the skill use those tools without a prompt while it runs. A bare Bash entry, a runner such as `npx *`, or `*` approves any command, so a skill you only skimmed can run anything with your permissions.',
  fix: 'Name the exact commands the skill needs, for example `Bash(git diff:*)` or `Bash(npm run test:*)`. Remove bare Bash, runner entries and `*` from allowed-tools.',
  sources: [SKILLS_DOC, LEARN.authorisation],
  check(file) {
    const doc = file.instructions;
    if (!doc || doc.allowedTools.length === 0) return [];
    const hits: Hit[] = [];
    const base = doc.allowedToolsLine ?? 1;
    if (doc.allowedTools.includes('*')) {
      hits.push({ pointer: 'allowed-tools', line: base, message: 'allowed-tools approves every tool without asking.' });
    }
    for (const r of allowRules(doc.allowedTools)) {
      const where = { pointer: r.pointer.replace('permissions.allow', 'allowed-tools'), line: base };
      if (!SHELL_TOOLS.has(r.tool.toLowerCase())) continue;
      if (isOpen(r.spec)) {
        hits.push({ ...where, message: `\`${r.raw}\` in allowed-tools approves every ${r.tool} command without asking.` });
        continue;
      }
      const prefix = wildcardPrefix(r.spec);
      if (prefix !== undefined && RUNNERS.has(prefix)) {
        hits.push({
          ...where,
          message: `\`${r.raw}\` in allowed-tools approves any program run through \`${prefix}\`, which is the same as every command.`,
        });
      }
    }
    return hits;
  },
};

export const instructionRules: Rule[] = [
  instructionCredential,
  instructionHiddenText,
  instructionRiskyCommand,
  instructionSkipsApproval,
  instructionExfiltration,
  instructionEncodedPayload,
  instructionModelReview,
  skillApprovesTools,
];
