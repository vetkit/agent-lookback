import { type FileRecord, type NetworkRecord, type SecretRecord, type SecretSource } from '../analyze.js';
import { type InventoryFinding, type ToolInventory } from '../inventory.js';
import { AGENT_LABELS, type AgentId } from '../types.js';
import { TOOL_NAME } from '../version.js';

import { type Report } from './model.js';

/**
 * The human report.
 *
 * The default view answers one question in a few seconds: is there something to act on? It shows the four
 * numbers, the few findings that matter most, one line each, and what to do. Everything else is behind
 * `--details`. Design rules: left-aligned, lines under 80 columns, numbers right-aligned in their column so
 * they can be compared, sentence-case headings set apart by space rather than by rules, and colour only for
 * meaning (red: act, yellow: look, green: clear, dim: context). Every string from the inputs was made safe
 * before it got here (`maskForDisplay`); this module only arranges.
 */

export interface RenderOptions {
  color: boolean;
  /** Use typographic signs (`…`, `×`, box corners); plain ASCII otherwise. */
  unicode: boolean;
  /** Show every finding with its sources, the setup of every tool and the limits. */
  details: boolean;
  width: number;
}

const CODES = { bold: 1, dim: 2, red: 31, green: 32, yellow: 33 } as const;
type Style = keyof typeof CODES;
type Paint = (text: string, ...styles: Style[]) => string;

const ESC = String.fromCharCode(27);

function painter(enabled: boolean): Paint {
  return (text, ...styles) =>
    enabled && styles.length > 0 && text !== ''
      ? `${ESC}[${styles.map((s) => CODES[s]).join(';')}m${text}${ESC}[0m`
      : text;
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${Math.round(bytes / 1024 ** 2)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

function count(n: number): string {
  return n.toLocaleString('en-US');
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${count(n)} ${n === 1 ? one : many}`;
}

function list(items: readonly string[]): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]!}`;
}

/**
 * How many columns a character takes in a terminal: none for combining marks, two for East Asian wide
 * characters and emoji, one otherwise. Close enough for clipping and alignment; exactness needs the terminal.
 */
function charWidth(ch: string): number {
  if (/\p{M}/u.test(ch)) return 0;
  const cp = ch.codePointAt(0) ?? 0;
  const wide =
    (cp >= 0x1100 && cp <= 0x115f) ||
    (cp >= 0x2e80 && cp <= 0xa4cf) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe30 && cp <= 0xfe4f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f300 && cp <= 0x1faff) ||
    (cp >= 0x20000 && cp <= 0x3fffd);
  return wide ? 2 : 1;
}

/** Columns `text` takes (no colour sequences in it). */
function textWidth(text: string): number {
  let width = 0;
  for (const ch of text) width += charWidth(ch);
  return width;
}

/** `text` cut to `max` columns from the start, with an ellipsis when something was cut. */
function clip(text: string, max: number): string {
  if (textWidth(text) <= max) return text;
  let out = '';
  let width = 0;
  for (const ch of text) {
    if (width + charWidth(ch) > Math.max(1, max - 1)) break;
    out += ch;
    width += charWidth(ch);
  }
  return `${out}…`;
}

/** Keeps the end of a path, which is the part that identifies the file. */
function clipPath(path: string, max: number): string {
  if (textWidth(path) <= max) return path;
  const chars = [...path];
  let out = '';
  let width = 0;
  for (let i = chars.length - 1; i >= 0; i--) {
    const ch = chars[i]!;
    if (width + charWidth(ch) > Math.max(1, max - 1)) break;
    out = ch + out;
    width += charWidth(ch);
  }
  return `…${out}`;
}

/** `text` padded with spaces to `width` columns. */
function pad(text: string, width: number): string {
  return text + ' '.repeat(Math.max(0, width - textWidth(text)));
}

/** Breaks a sentence into lines no longer than `width`. */
function wrap(text: string, width: number): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    if (line !== '' && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else {
      line = line === '' ? word : `${line} ${word}`;
    }
  }
  if (line !== '') lines.push(line);
  return lines;
}

/**
 * A described command (`cat ×2; node; grep`) boiled down for one line: the step that names a file or a host
 * if there is one, the distinct programs otherwise.
 */
function shortCommand(detail: string): string {
  const steps = detail.split('; ').filter((step) => step !== '…' && step !== '');
  if (steps.length <= 1) return detail;
  const telling = steps.find((step) => step.includes('/') || step.includes('→'));
  if (telling) return telling.replace(/ ×\d+$/, '');
  const programs = [...new Set(steps.map((step) => step.split(' ')[0]!))];
  return programs.slice(0, 3).join(', ');
}

function describeSource(source: SecretSource, room: number, short = false): string {
  switch (source.type) {
    case 'file':
      return `read from ${clipPath(source.detail || 'a file', room - 10)}`;
    case 'command-output':
      return `printed by ${clip(short ? shortCommand(source.detail) : source.detail, room - 11)}`;
    case 'command':
      return short ? 'typed in a command' : `typed in a command (${clip(source.detail, room - 22)})`;
    case 'written':
      return `written by the agent into ${clipPath(source.detail || 'a file', room - 26)}`;
    case 'pasted':
      return 'pasted into a prompt';
    case 'search':
      return 'shown in search results';
    case 'web':
      return `on a fetched page${source.detail ? ` (${source.detail})` : ''}`;
    case 'mcp-output':
      return `returned by the MCP server ${source.detail}`;
    case 'mcp-input':
      return `passed to the MCP server ${source.detail}`;
    default:
      if (source.detail === 'long output saved by the client') return 'in a long tool output';
      return source.detail ? `in tool output (${source.detail})` : 'in tool output';
  }
}

/** A host for a sentence: the placeholder for one that could not be named reads better as words. */
function hostName(host: string): string {
  return host === '‹host›' ? 'a host (not named in the command)' : host;
}

/** Rows shown per list in the default view. */
const TOP = 5;

export function renderReport(report: Report, options: RenderOptions): string {
  const paint = painter(options.color);
  const { details } = options;
  // Under 80 columns in the default view; a little more room for paths in the detailed one.
  const width = Math.max(40, Math.min(options.width - 1, details ? 100 : 78));
  const lines: string[] = [];
  // A line that would not fit is cut rather than left to wrap: wrapped rows lose their alignment.
  const push = (line = ''): void => {
    const text = line.trimEnd();
    // Signs are replaced before the line is measured: `…` is one column, `...` is three.
    lines.push(fit(options.unicode ? text : toAscii(text), width, options.unicode ? '…' : '...'));
  };
  const heading = (title: string, aside = ''): void => {
    push();
    push(`${paint(title, 'bold')}${aside ? paint(`  ${aside}`, 'dim') : ''}`);
  };
  const note = (text: string): void => {
    for (const line of wrap(text, width - 2)) push(paint(`  ${line}`, 'dim'));
  };

  const { totals, sessions, inventory, scanned } = report;
  const thisYear = new Date(report.generatedAt).getFullYear();
  const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });
  const dayYear = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  /** `25 Nov`, with the year only when it is not this one. */
  const date = (ms: number | null): string => {
    if (ms === null) return 'unknown date';
    const d = new Date(ms);
    // Both in local time, like the formatter: the year is left out only when it is this year.
    return d.getFullYear() === thisYear ? day.format(d) : dayYear.format(d);
  };

  // ── what was read ───────────────────────────────────────────────────────────
  push(`${paint(TOOL_NAME, 'bold')} ${paint(report.version, 'dim')}`);
  push();
  if (sessions) {
    if (sessions.scope.length === 0) {
      push('No Claude Code or Codex session logs were found on this machine.');
    } else {
      const parts = sessions.scope.map((s) => `${count(s.sessions)} ${AGENT_LABELS[s.agent]}`);
      const total = sessions.scope.reduce((n, s) => n + s.sessions, 0);
      const first = Math.min(...sessions.scope.map((s) => s.firstAt ?? Number.POSITIVE_INFINITY));
      const last = Math.max(...sessions.scope.map((s) => s.lastAt ?? Number.NEGATIVE_INFINITY));
      const period =
        Number.isFinite(first) && Number.isFinite(last)
          ? date(first) === date(last)
            ? `on ${date(first)}`
            : `from ${date(first)} to ${date(last)}`
          : '';
      const what = `Read ${list(parts)} ${total === 1 ? 'session' : 'sessions'} ${period}`.trim();
      for (const line of wrap(`${what} (${formatBytes(scanned.bytes)}).`, width)) push(line);
    }
  }
  push(paint('Everything stayed on this machine.', 'dim'));

  // ── the four numbers ────────────────────────────────────────────────────────
  interface Row {
    n: number;
    label: string;
    risk: boolean;
    badge?: string;
  }
  const rows: Row[] = [];
  if (sessions) {
    rows.push({
      n: totals.secrets,
      label: `${totals.secrets === 1 ? 'secret was' : 'secrets were'} seen by an agent`,
      risk: true,
      ...(totals.highSecrets > 0
        ? { badge: paint(`${count(totals.highSecrets)} high severity`, 'red') }
        : {}),
    });
    rows.push({
      n: totals.sensitiveFiles,
      label: `sensitive ${totals.sensitiveFiles === 1 ? 'file was' : 'files were'} opened`,
      risk: false,
    });
    rows.push({
      n: totals.networkCommands,
      label: `${totals.networkCommands === 1 ? 'command' : 'commands'} sent a secret or a sensitive file out`,
      risk: true,
    });
  }
  if (inventory) {
    const installed = totals.mcpServers + totals.autoCommands + totals.plugins;
    rows.push({
      n: installed,
      label: 'MCP servers, auto-run commands and plugins set up',
      risk: false,
      ...(setupNotes().length > 0
        ? { badge: paint(`${count(setupNotes().length)} to review`, 'yellow') }
        : {}),
    });
  }
  push();
  const numberWidth = Math.max(...rows.map((r) => count(r.n).length), 1);
  for (const row of rows) {
    const style: Style[] = row.risk ? ['bold', row.n > 0 ? 'red' : 'green'] : ['bold'];
    const number = paint(count(row.n).padStart(numberWidth), ...style);
    const plainBadge = row.badge ? row.badge.replaceAll(ESC, '').replace(/\[[0-9;]*m/g, '') : '';
    // The note goes beside the label when there is room and under it when there is not.
    if (row.badge && 2 + numberWidth + 2 + row.label.length + 3 + plainBadge.length > width) {
      push(`  ${number}  ${row.label}`);
      push(`  ${' '.repeat(numberWidth)}  ${row.badge}`);
    } else {
      push(`  ${number}  ${row.label}${row.badge ? `   ${row.badge}` : ''}`);
    }
  }

  if (sessions) {
    const listed = sessions.secrets.filter((s) => s.severity !== 'low' && !s.likelyTestData);

    // ── secrets ───────────────────────────────────────────────────────────────
    if (listed.length > 0) {
      const shown = details ? listed : listed.slice(0, TOP);
      heading(
        'Secrets an agent saw',
        shown.length < listed.length ? `${shown.length} of ${count(listed.length)}` : '',
      );
      if (details) {
        note(
          'What an agent reads is sent to its model provider and stays in plain text in the session log. ' +
            'Values are never shown; the id is a fingerprint that is new in every run. A realistic sample looks like a live ' +
            'key, so check where each one came from.',
        );
        for (const secret of shown) secretBlock(secret);
      } else {
        secretRows(shown);
      }
    }
    // Values that look like test data are left out of the count. Say so, or "0 secrets" would mislead.
    const aside: string[] = [];
    if (totals.testDataSecrets > 0) {
      aside.push(`${count(totals.testDataSecrets)} seen only in test files, example files or fetched pages`);
    }
    if (totals.lowSecrets > 0) {
      aside.push(
        plural(
          totals.lowSecrets,
          'test key, expired token or key id',
          'test keys, expired tokens or key ids',
        ),
      );
    }
    if (aside.length > 0 && (details || listed.length === 0)) {
      if (listed.length === 0) heading('Secrets an agent saw');
      else push();
      note(`Not counted: ${aside.join(', ')}. --json lists them.`);
    }

    // ── network ───────────────────────────────────────────────────────────────
    if (sessions.network.length > 0) {
      const shown = details ? sessions.network : sessions.network.slice(0, TOP);
      heading(
        'Sent over the network',
        shown.length < totals.networkCommands ? `${shown.length} of ${count(totals.networkCommands)}` : '',
      );
      for (const item of shown) networkRow(item);
    }

    // ── sensitive files ───────────────────────────────────────────────────────
    if (sessions.sensitiveFiles.length > 0) {
      const shown = details ? sessions.sensitiveFiles : sessions.sensitiveFiles.slice(0, TOP);
      heading(
        'Sensitive files opened',
        shown.length < sessions.sensitiveFiles.length
          ? `${shown.length} of ${count(sessions.sensitiveFiles.length)}`
          : '',
      );
      fileRows(shown);
    }

    // ── the rest of what agents did ───────────────────────────────────────────
    const also: string[] = [];
    if (totals.remoteScripts > 0) {
      also.push(`${plural(totals.remoteScripts, 'remote script')} piped straight into a shell`);
    }
    if (sessions.configChanges.length > 0) {
      also.push(
        `${plural(sessions.configChanges.length, 'agent or startup config file')} changed by an agent`,
      );
    }
    if (sessions.installs.total > 0) also.push(`${plural(sessions.installs.total, 'package install')}`);
    if (also.length > 0) {
      heading('Also');
      if (!details) {
        for (const line of wrap(`${also.join(', ')}.`, width - 2)) push(`  ${line}`);
      } else {
        if (totals.remoteScripts > 0) {
          const from = [...new Set(sessions.remoteScripts.map((s) => s.url).filter(Boolean))].slice(0, 6);
          push(`  ${plural(totals.remoteScripts, 'remote script')} piped straight into a shell`);
          if (from.length > 0) push(paint(`    from ${clip(from.join(', '), width - 9)}`, 'dim'));
        }
        if (sessions.configChanges.length > 0) {
          push(
            `  ${plural(sessions.configChanges.length, 'agent or startup config file')} changed by an agent`,
          );
          for (const change of sessions.configChanges) {
            push(
              paint(
                `    ${clipPath(change.path, width - 26)}  ${change.writes}×, ${date(change.lastAt)}`,
                'dim',
              ),
            );
          }
        }
        if (sessions.installs.total > 0) {
          const by = sessions.installs.byEcosystem.map((e) => `${e.ecosystem} ${count(e.count)}`).join(', ');
          push(`  ${plural(sessions.installs.total, 'package install')} ${paint(`(${by})`, 'dim')}`);
        }
      }
    }
  }

  // ── setup ───────────────────────────────────────────────────────────────────
  if (inventory) {
    if (details) {
      heading('Set up for your agents');
      if (inventory.tools.length === 0) push(paint('  No agent configuration found.', 'dim'));
      for (const tool of inventory.tools) toolBlock(tool);
      if (inventory.projects.length > 0) {
        const servers = inventory.projects.reduce((n, p) => n + p.mcpServers.length, 0);
        push();
        push(
          `  ${paint('Projects', 'bold')}  ${paint(`${plural(inventory.projects.length, 'project')} with agent files, ${plural(servers, 'MCP server')}`, 'dim')}`,
        );
        findingRows(
          inventory.projects.flatMap((p) => p.findings.map((f) => ({ ...f, path: `${p.path}/${f.path}` }))),
        );
      }
    } else {
      const notes = setupNotes();
      if (notes.length > 0) {
        heading('Worth a look in your setup');
        for (const item of notes.slice(0, TOP + 1)) {
          const mark = item.level === 'act' ? paint('!', 'bold', 'red') : paint('!', 'yellow');
          const [first, ...rest] = wrap(item.text, width - 4);
          push(`  ${mark} ${first ?? ''}`);
          for (const line of rest) push(`    ${line}`);
        }
        if (notes.length > TOP + 1) push(paint(`    and ${notes.length - TOP - 1} more`, 'dim'));
      } else if (inventory.tools.length === 0) {
        heading('Setup');
        push(paint('  No agent configuration found.', 'dim'));
      }
    }
  }

  // ── what to do ──────────────────────────────────────────────────────────────
  const steps = nextSteps(report);
  if (steps.length > 0) {
    heading('What to do');
    (details ? steps : steps.slice(0, 3)).forEach((step, i) => {
      const [first, ...rest] = wrap(step, width - 5);
      push(`  ${paint(`${i + 1}.`, 'bold')} ${first ?? ''}`);
      for (const line of rest) push(`     ${line}`);
    });
  } else if (sessions && sessions.scope.length > 0 && totals.secrets === 0 && totals.networkCommands === 0) {
    push();
    push(paint('Nothing to act on in the session logs that are still on disk.', 'green'));
  }

  // ── footer ──────────────────────────────────────────────────────────────────
  push();
  if (details) {
    note(
      'Limits: session logs are read for Claude Code and Codex; other agents appear in the setup list only. ' +
        'Only what is still on disk is covered (Claude Code removes transcripts after 30 days by default), ' +
        'and only what the logs record: a child process or an MCP server acting on its own leaves no trace.',
    );
  } else {
    for (const line of wrap(
      `Run ${TOOL_NAME} --details for every finding, --share for a card you can post, --json for the data.`,
      width,
    )) {
      push(paint(line, 'dim'));
    }
  }
  return lines.join('\n');

  // ── pieces ──────────────────────────────────────────────────────────────────

  function severity(level: SecretRecord['severity']): string {
    return level === 'high' ? paint('high  ', 'bold', 'red') : paint('medium', 'yellow');
  }

  /** One line per secret: severity, what it is, how often, when, where it came from. */
  function secretRows(secrets: readonly SecretRecord[]): void {
    const labelWidth = Math.min(26, Math.max(...secrets.map((s) => textWidth(s.label))));
    const timesWidth = Math.max(...secrets.map((s) => count(s.occurrences).length)) + 1;
    const dateWidth = Math.max(...secrets.map((s) => date(s.lastAt).length));
    const room = width - 2 - 6 - 2 - labelWidth - 2 - timesWidth - 2 - dateWidth - 2;
    for (const secret of secrets) {
      const source = secret.sources[0];
      const sent = secret.sentTo[0];
      const where = sent
        ? paint(clip(`sent to ${hostName(sent.host)}`, room), 'yellow')
        : paint(source ? clip(describeSource(source, room, true), room) : '', 'dim');
      push(
        `  ${severity(secret.severity)}  ${paint(pad(clip(secret.label, labelWidth), labelWidth), 'bold')}  ` +
          `${`${count(secret.occurrences)}×`.padStart(timesWidth)}  ${paint(pad(date(secret.lastAt), dateWidth), 'dim')}  ${where}`,
      );
    }
  }

  function secretBlock(secret: SecretRecord): void {
    push();
    push(
      `  ${severity(secret.severity)}  ${paint(secret.label, 'bold')}  ${paint(`#${secret.fingerprint}`, 'dim')}`,
    );
    const agents = list(secret.agents.map((a: AgentId) => AGENT_LABELS[a]));
    const seen = `seen ${count(secret.occurrences)}× in ${plural(secret.sessions, 'session')} of ${agents}, last on ${date(secret.lastAt)}`;
    for (const line of wrap(seen, width - 10)) push(paint(`          ${line}`, 'dim'));
    for (const source of secret.sources) {
      const times = source.count > 1 ? `, ${source.count}×` : '';
      push(
        paint(
          `          ${clip(describeSource(source, width - 12 - times.length), width - 12 - times.length)}${times}`,
          'dim',
        ),
      );
    }
    if (secret.sentTo.length > 0) {
      push(
        `          ${paint(`sent to ${clip(secret.sentTo.map((h) => hostName(h.host)).join(', '), width - 20)}`, 'yellow')}`,
      );
    }
    if (secret.mcpServers.length > 0) {
      push(
        `          ${paint(`passed to the MCP server ${clip(secret.mcpServers.join(', '), width - 36)}`, 'yellow')}`,
      );
    }
  }

  function networkRow(item: NetworkRecord): void {
    const risky = item.hosts.some((h) => h.class === 'exfil-service');
    const hosts = item.hosts.map((h) => hostName(h.host)).join(', ') || 'a host';
    const carried = [...item.secrets, ...item.files.map((f) => clipPath(f, 36))].join(', ');
    const where = risky ? `${hosts}, a paste, tunnel or webhook service` : hosts;
    const head = `to ${where}`;
    push(
      `  ${paint(clip(head, width - 12), 'bold', ...(risky ? (['red'] as const) : []))}  ${paint(date(item.at), 'dim')}`,
    );
    push(paint(`    carried ${clip(carried, width - 14)}`, 'dim'));
  }

  function fileRows(files: readonly FileRecord[]): void {
    const timesWidth = Math.max(...files.map((f) => count(f.reads).length)) + 1;
    const kindWidth = Math.max(...files.map((f) => textWidth(f.description)));
    // The kind sits right after the longest path, not at the far edge.
    const room = Math.max(16, width - 2 - timesWidth - 2 - 2 - kindWidth);
    const pathWidth = Math.min(room, Math.max(...files.map((f) => textWidth(f.path))));
    for (const file of files) {
      push(
        `  ${paint(`${count(file.reads)}×`.padStart(timesWidth), 'bold')}  ${pad(clipPath(file.path, pathWidth), pathWidth)}  ${paint(file.description, 'dim')}`,
      );
    }
  }

  function findingRows(findings: readonly InventoryFinding[]): void {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 } as const;
    const sorted = findings
      .filter((f) => f.severity !== 'INFO')
      .sort((a, b) => order[a.severity] - order[b.severity]);
    for (const finding of sorted) {
      const high = finding.severity === 'CRITICAL' || finding.severity === 'HIGH';
      push(
        `    ${high ? paint('!', 'bold', 'red') : paint('!', 'yellow')} ${clip(finding.title, width - 8)}`,
      );
      push(
        paint(`      ${clipPath(finding.path + (finding.line ? `:${finding.line}` : ''), width - 8)}`, 'dim'),
      );
    }
  }

  function toolBlock(tool: ToolInventory): void {
    const parts: string[] = [];
    if (tool.mcpServers.length > 0) parts.push(plural(tool.mcpServers.length, 'MCP server'));
    if (tool.autoCommands.length > 0) parts.push(plural(tool.autoCommands.length, 'auto-run command'));
    if (tool.plugins.length > 0) parts.push(plural(tool.plugins.length, 'plugin'));
    if (tool.extensions.length > 0) parts.push(plural(tool.extensions.length, 'extension'));
    if (tool.instructionFiles > 0) parts.push(plural(tool.instructionFiles, 'instruction file'));
    if (parts.length === 0) parts.push(plural(tool.files.length, 'configuration file'));
    push();
    push(`  ${paint(tool.label, 'bold')}  ${paint(parts.join(', '), 'dim')}`);
    const row = (label: string, value: string): void => push(`    ${paint(label.padEnd(8), 'dim')} ${value}`);
    if (tool.mcpServers.length > 0) {
      const names = tool.mcpServers.map((s) => {
        const text = s.transport === 'http' ? `${s.name} (remote)` : s.name;
        return s.package && !s.package.pinned ? `${text} (unpinned)` : text;
      });
      for (const [i, line] of wrap(names.join(', '), width - 14).entries()) row(i === 0 ? 'MCP' : '', line);
    }
    if (tool.plugins.length > 0) row('Plugins', clip(tool.plugins.map((p) => p.name).join(', '), width - 14));
    if (tool.extensions.length > 0)
      row('Editor', clip(tool.extensions.map((e) => e.id).join(', '), width - 14));
    for (const command of tool.autoCommands) {
      row('Runs', `${clip(command.command, width - 40)} ${paint(`(${command.where})`, 'dim')}`);
    }
    for (const bypass of tool.approvalBypass) {
      push(`    ${paint('!', 'bold', 'red')} ${paint('approval prompts are off:', 'red')} ${bypass}`);
    }
    if (tool.riskyPermissions.length > 0) {
      push(
        `    ${paint('!', 'yellow')} ${plural(tool.riskyPermissions.length, 'broad allow rule')} ${paint('(shell or network without asking)', 'dim')}`,
      );
    }
    findingRows(tool.findings);
  }

  /** The few things in the setup that deserve attention, most serious first. */
  function setupNotes(): { level: 'act' | 'look'; text: string }[] {
    const notes: { level: 'act' | 'look'; text: string }[] = [];
    for (const tool of inventory?.tools ?? []) {
      if (tool.approvalBypass.length > 0) {
        notes.push({ level: 'act', text: `${tool.label}: approval prompts are off` });
      }
    }
    for (const tool of inventory?.tools ?? []) {
      const unpinned = tool.mcpServers.filter((s) => s.package && !s.package.pinned).map((s) => s.name);
      if (unpinned.length > 0) {
        notes.push({
          level: 'look',
          text: `${tool.label}: ${unpinned.length === 1 ? 'the MCP server' : 'the MCP servers'} ${list(unpinned.slice(0, 4))}${unpinned.length > 4 ? ' and others' : ''} ${unpinned.length === 1 ? 'downloads' : 'download'} a package with no fixed version at every start`,
        });
      }
      const titles = new Map<string, number>();
      for (const finding of tool.findings) {
        if (finding.severity === 'INFO' || finding.severity === 'LOW') continue;
        titles.set(finding.title, (titles.get(finding.title) ?? 0) + 1);
      }
      for (const [title, n] of titles) {
        notes.push({
          level: 'look',
          text: `${tool.label}: ${title.charAt(0).toLowerCase()}${title.slice(1)}${n > 1 ? ` (${n} places)` : ''}`,
        });
      }
      if (tool.riskyPermissions.length > 0) {
        notes.push({
          level: 'look',
          text: `${tool.label}: ${plural(tool.riskyPermissions.length, 'allow rule')} let${tool.riskyPermissions.length === 1 ? 's' : ''} the shell or the network run without asking`,
        });
      }
    }
    for (const project of inventory?.projects ?? []) {
      const high = project.findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length;
      if (high > 0)
        notes.push({ level: 'look', text: `${project.path}: ${plural(high, 'finding')} in its agent files` });
    }
    return notes;
  }
}

/** Cuts a line to `max` columns, keeping colour sequences whole and closing them. */
function fit(line: string, max: number, ellipsis: string): string {
  const plain = line.replace(new RegExp(`${ESC}\\[[0-9;]*m`, 'g'), '');
  if (textWidth(plain) <= max) return line;
  let width = 0;
  let out = '';
  for (let i = 0; i < line.length;) {
    if (line[i] === ESC) {
      const end = line.indexOf('m', i);
      if (end === -1) break;
      out += line.slice(i, end + 1);
      i = end + 1;
      continue;
    }
    const ch = String.fromCodePoint(line.codePointAt(i)!);
    if (width + charWidth(ch) > max - ellipsis.length) break;
    out += ch;
    width += charWidth(ch);
    i += ch.length;
  }
  return `${out}${ellipsis}${line.includes(ESC) ? `${ESC}[0m` : ''}`;
}

/** Signs used inside the report text itself, for terminals that cannot draw them. */
const ASCII_SIGNS: Readonly<Record<string, string>> = {
  '→': '->',
  '←': '<-',
  '×': 'x',
  '…': '...',
  '‹': '<',
  '›': '>',
};

function toAscii(text: string): string {
  return text.replace(/[→←×…‹›]/g, (sign) => ASCII_SIGNS[sign] ?? sign);
}

function nextSteps(report: Report): string[] {
  const steps: string[] = [];
  const { totals, sessions, inventory } = report;
  if (totals.highSecrets > 0) {
    steps.push(
      totals.highSecrets === 1
        ? 'Rotate the high-severity secret. It is in plain text in the session logs and was sent to the model provider.'
        : `Rotate the ${count(totals.highSecrets)} high-severity secrets. They are in plain text in the session logs and were sent to the model provider.`,
    );
  }
  const exfil = sessions?.network.some((n) => n.hosts.some((h) => h.class === 'exfil-service')) ?? false;
  if (exfil) {
    steps.push(
      'Check the commands that sent data to a paste, tunnel or webhook service. Did you ask for them?',
    );
  }
  if ((inventory?.tools ?? []).some((t) => t.approvalBypass.length > 0)) {
    steps.push('Turn approval prompts back on, except in throwaway environments.');
  }
  if (totals.sensitiveFiles > 0) {
    steps.push(
      'Keep credentials out of reach: a secret manager or the keychain instead of .env files and dotfiles.',
    );
  }
  const unpinned = (inventory?.tools ?? []).some((t) =>
    t.mcpServers.some((s) => s.package && !s.package.pinned),
  );
  if (unpinned)
    steps.push('Pin MCP server packages to a version, so an update cannot change what runs unnoticed.');
  if (totals.secrets > 0 || totals.sensitiveFiles > 0) {
    steps.push('Delete session logs you no longer need. They keep everything the agent read.');
  }
  return steps;
}

/** A short summary without paths, names or hosts: safe to post. */
export function renderShare(report: Report, options: Pick<RenderOptions, 'color' | 'unicode'>): string {
  const paint = painter(options.color);
  const box = options.unicode
    ? { tl: '╭', tr: '╮', bl: '╰', br: '╯', h: '─', v: '│' }
    : { tl: '+', tr: '+', bl: '+', br: '+', h: '-', v: '|' };
  const { totals, sessions } = report;
  const sessionCount = sessions?.scope.reduce((n, s) => n + s.sessions, 0) ?? 0;
  const rows: { n: number; text: string; risk: boolean }[] = [];
  if (sessions) {
    rows.push({ n: sessionCount, text: 'agent sessions read', risk: false });
    rows.push({
      n: totals.secrets,
      text: `secrets seen by an agent (${totals.highSecrets} high)`,
      risk: true,
    });
    rows.push({ n: totals.sensitiveFiles, text: 'sensitive files opened', risk: false });
    rows.push({ n: totals.networkCommands, text: 'commands sent a secret out', risk: true });
  }
  if (report.inventory) {
    rows.push({ n: totals.mcpServers, text: 'MCP servers installed', risk: false });
    rows.push({ n: totals.autoCommands, text: 'commands that run on their own', risk: false });
  }
  const title = 'What my coding agents touched';
  const footer = `npx ${TOOL_NAME}`;
  const pad = Math.max(...rows.map((r) => count(r.n).length));
  const inner = Math.max(title.length + 4, footer.length + 4, ...rows.map((r) => pad + r.text.length + 6));
  const { tl, tr, bl, br, h, v } = box;
  const edge = (text: string): string => paint(text, 'dim');
  const out: string[] = [];
  out.push(edge(`${tl}${h} `) + paint(title, 'bold') + edge(` ${h.repeat(inner - title.length - 3)}${tr}`));
  out.push(edge(v) + ' '.repeat(inner) + edge(v));
  for (const row of rows) {
    const number = paint(
      count(row.n).padStart(pad),
      'bold',
      ...(row.risk ? ([row.n > 0 ? 'red' : 'green'] as const) : []),
    );
    const visible = 2 + pad + 2 + row.text.length;
    out.push(`${edge(v)}  ${number}  ${row.text}${' '.repeat(inner - visible)}${edge(v)}`);
  }
  out.push(edge(v) + ' '.repeat(inner) + edge(v));
  out.push(edge(`${bl}${h.repeat(inner - footer.length - 3)} `) + paint(footer, 'dim') + edge(` ${h}${br}`));
  const text = out.join('\n');
  return options.unicode ? text : toAscii(text);
}
