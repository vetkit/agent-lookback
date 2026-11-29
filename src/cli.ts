import { statSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { type Report } from './report/model.js';
import { formatBytes, renderReport, renderShare } from './report/terminal.js';
import { run } from './run.js';
import { displayName, displayText } from './secrets.js';
import { type AgentId } from './types.js';
import { TOOL_NAME, VERSION } from './version.js';

/** Argument parsing and output. Kept apart from `bin.ts` so tests can call it with their own streams. */

export interface CliStreams {
  out: (text: string) => void;
  err: (text: string) => void;
  isTTY: boolean;
  errIsTTY: boolean;
  columns: number;
  /** Width of the terminal that standard error writes to, for the progress line. */
  errColumns?: number;
  env: Record<string, string | undefined>;
}

const HELP = `${TOOL_NAME}: what your AI coding agents read, sent and have installed

Usage
  npx ${TOOL_NAME} [options]

It reads the session logs Claude Code and Codex already keep on this machine and the
configuration of the coding agents installed here. Nothing is sent anywhere, there is
no account and no telemetry.

Options
  --days <n>        only look at the last n days (default: everything still on disk)
  --agent <list>    session logs to read: claude-code, codex (default: both)
  --no-sessions     skip the session logs, only list what is set up
  --no-inventory    skip the setup list, only read the session logs
  --details         every finding with its sources, the setup of every tool, the limits
  --share           print a short summary with no paths, names or hosts
  --json            print the full report as JSON
  --fail-on <lvl>   exit with code 1 when something is found. high: a high-severity
                    secret or setup finding. any: anything the report lists
  --home <dir>      inspect another home directory
  --no-color        plain text
  -v, --version     print the version
  -h, --help        print this help

Secret values are never printed or stored: each one is shown as a type and a short
fingerprint that is new in every run.`;

const AGENTS: readonly AgentId[] = ['claude-code', 'codex'];

const ESC = String.fromCharCode(27);
const CLEAR_LINE = `${ESC}[2K`;
const SPINNER = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/** Box and block characters need a UTF-8 terminal; everything else gets plain ASCII. */
function supportsUnicode(env: Record<string, string | undefined>): boolean {
  if (env.TERM === 'dumb' || env.TERM === 'linux') return false;
  const locale = env.LC_ALL || env.LC_CTYPE || env.LANG || '';
  if (/utf-?8/i.test(locale)) return true;
  // Terminals that are UTF-8 whatever the locale says.
  return Boolean(env.WT_SESSION || env.TERM_PROGRAM || env.KITTY_WINDOW_ID || env.WEZTERM_PANE);
}

/**
 * `⠹ Reading session logs 61% ━━━━━━━━━╌╌╌╌╌╌  1.2 of 2.0 GB`, never wider than the terminal: a line that
 * wraps cannot be redrawn in place, and every update would leave a copy behind.
 */
function progressLine(
  done: number,
  total: number,
  frame: number,
  style: { color: boolean; unicode: boolean; columns: number },
): string {
  const ratio = total === 0 ? 1 : Math.min(1, done / total);
  const paint = (text: string, code: number): string =>
    style.color ? `${ESC}[${code}m${text}${ESC}[0m` : text;
  const percent = `${Math.floor(ratio * 100)}%`.padStart(4);
  const spinner = style.unicode ? `${SPINNER[frame % SPINNER.length]!} ` : '';
  const available = Math.max(0, style.columns - 1);
  // The longest wording that fits; on a very narrow terminal only the percentage is left.
  const label = [`Reading session logs ${percent}`, `Reading ${percent}`, percent.trim()].find(
    (text) => spinner.length + text.length <= available,
  );
  if (label === undefined) return '';
  let line = (spinner ? paint(spinner, 36) : '') + label;
  const room = available - spinner.length - label.length;
  const detail = `  ${formatBytes(done)} of ${formatBytes(total)}`;
  const cells = Math.min(24, room - 1 - (room >= 24 + 1 + detail.length ? detail.length : 0));
  if (cells >= 8) {
    const filled = Math.round(ratio * cells);
    line += ` ${
      style.unicode
        ? paint('━'.repeat(filled), 36) + paint('╌'.repeat(cells - filled), 2)
        : `${'#'.repeat(filled)}${'.'.repeat(cells - filled)}`
    }`;
    if (room >= cells + 1 + detail.length) line += paint(detail, 2);
  }
  return line;
}

class UsageError extends Error {}

function parseAgents(value: string | undefined): AgentId[] {
  if (value === undefined) return [...AGENTS];
  const wanted = value
    .split(',')
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean)
    .map((v) => (v === 'claude' ? 'claude-code' : v));
  const unknown = wanted.filter((v) => !(AGENTS as readonly string[]).includes(v));
  if (unknown.length > 0 || wanted.length === 0) {
    throw new UsageError(`--agent takes claude-code, codex or both (got "${displayName(value, 60)}")`);
  }
  return wanted as AgentId[];
}

function parseDays(value: string | undefined): number | null {
  if (value === undefined) return null;
  const days = Number(value);
  if (!Number.isFinite(days) || days <= 0 || days > 3650)
    throw new UsageError(`--days takes a number of days (got "${displayName(value, 60)}")`);
  return days;
}

function shouldFail(report: Report, level: string | undefined): boolean {
  if (level === undefined) return false;
  const { totals } = report;
  if (level === 'high') return totals.highSecrets > 0 || totals.findingsHigh > 0;
  return (
    totals.secrets > 0 ||
    totals.sensitiveFiles > 0 ||
    totals.networkCommands > 0 ||
    totals.remoteScripts > 0 ||
    totals.findingsHigh > 0 ||
    totals.findingsOther > 0
  );
}

/** Runs the command and returns the process exit code. */
export async function main(argv: readonly string[], streams: CliStreams): Promise<number> {
  let values;
  try {
    ({ values } = parseArgs({
      args: [...argv],
      allowPositionals: false,
      options: {
        days: { type: 'string' },
        agent: { type: 'string' },
        'no-sessions': { type: 'boolean' },
        'no-inventory': { type: 'boolean' },
        details: { type: 'boolean' },
        share: { type: 'boolean' },
        json: { type: 'boolean' },
        'fail-on': { type: 'string' },
        home: { type: 'string' },
        'no-color': { type: 'boolean' },
        version: { type: 'boolean', short: 'v' },
        help: { type: 'boolean', short: 'h' },
      },
    }));
    if (values.help) {
      streams.out(HELP);
      return 0;
    }
    if (values.version) {
      streams.out(VERSION);
      return 0;
    }
    if (values['fail-on'] !== undefined && values['fail-on'] !== 'high' && values['fail-on'] !== 'any') {
      throw new UsageError(`--fail-on takes high or any (got "${displayName(values['fail-on'], 60)}")`);
    }
    const views = [
      values.json ? '--json' : '',
      values.share ? '--share' : '',
      values.details ? '--details' : '',
    ].filter(Boolean);
    if (views.length > 1)
      throw new UsageError(`${views.join(' and ')} are different views of the report; pick one`);
    if (values['no-sessions'] && values['no-inventory']) {
      throw new UsageError('--no-sessions and --no-inventory together leave nothing to do');
    }

    const home = resolve(values.home ?? homedir());
    if (values.home !== undefined) {
      let isDirectory = false;
      try {
        isDirectory = statSync(home).isDirectory();
      } catch {
        // Reported below.
      }
      if (!isDirectory) throw new UsageError(`--home: ${displayName(values.home, 200)} is not a directory`);
    }
    const agents = parseAgents(values.agent);
    const days = parseDays(values.days);
    // Colour follows the usual conventions: NO_COLOR and --no-color switch it off, FORCE_COLOR switches it on
    // for output that is not a terminal (a pager, a CI log).
    const forced = streams.env.FORCE_COLOR !== undefined && streams.env.FORCE_COLOR !== '0';
    const color =
      !values['no-color'] &&
      !streams.env.NO_COLOR &&
      streams.env.TERM !== 'dumb' &&
      (streams.isTTY || forced);
    const unicode = supportsUnicode(streams.env);
    const progress = streams.errIsTTY && !values.json;
    const errColor = progress && !values['no-color'] && !streams.env.NO_COLOR && streams.env.TERM !== 'dumb';

    let lastShown = 0;
    let frame = 0;
    const report = await run({
      home,
      agents,
      days,
      sessions: !values['no-sessions'],
      inventory: !values['no-inventory'],
      // The tools' own overrides apply only to the real home directory.
      claudeDir: values.home === undefined ? streams.env.CLAUDE_CONFIG_DIR : undefined,
      codexDir: values.home === undefined ? streams.env.CODEX_HOME : undefined,
      onProgress: (done, total) => {
        if (!progress) return;
        const now = Date.now();
        if (now - lastShown < 80 && done < total) return;
        lastShown = now;
        streams.err(
          `\r${CLEAR_LINE}${progressLine(done, total, frame++, { color: errColor, unicode, columns: streams.errColumns ?? 80 })}`,
        );
      },
    });
    if (progress) streams.err(`\r${CLEAR_LINE}`);
    if (report.scanned.unreadable > 0) {
      const n = report.scanned.unreadable;
      streams.err(
        `${TOOL_NAME}: ${n} session ${n === 1 ? 'file' : 'files'} could not be read and ${n === 1 ? 'was' : 'were'} skipped.\n`,
      );
    }

    if (values.json) streams.out(JSON.stringify(report, null, 2));
    else if (values.share) streams.out(renderShare(report, { color, unicode }));
    else {
      const details = values.details === true;
      streams.out(renderReport(report, { color, unicode, details, width: streams.columns }));
    }

    return shouldFail(report, values['fail-on']) ? 1 : 0;
  } catch (error) {
    if (error instanceof UsageError || (error instanceof TypeError && 'code' in error)) {
      streams.err(
        `${TOOL_NAME}: ${displayText(error.message, 300)}\nRun ${TOOL_NAME} --help for the options.\n`,
      );
      return 2;
    }
    streams.err(
      `${TOOL_NAME}: ${displayText(error instanceof Error ? error.message : String(error), 300)}\n`,
    );
    return 2;
  }
}
