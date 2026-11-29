import { stat } from 'node:fs/promises';

import { Analyzer } from './analyze.js';
import { takeInventory } from './inventory.js';
import { computeTotals, type Report } from './report/model.js';
import { maskForDisplay } from './secrets.js';
import { findSessionFiles, readSavedOutput, readSessionFile } from './sessions/index.js';
import { type AgentId } from './types.js';
import { TOOL_NAME, VERSION } from './version.js';

export interface LookbackOptions {
  /** Absolute path of the home directory to inspect. */
  home: string;
  /** Agents whose session logs are read. */
  agents?: readonly AgentId[];
  /** Only look at the last N days. Default: everything still on disk. */
  days?: number | null;
  sessions?: boolean;
  inventory?: boolean;
  claudeDir?: string | undefined;
  codexDir?: string | undefined;
  /** Called as files are read: bytes done, bytes in total. */
  onProgress?: (doneBytes: number, totalBytes: number, files: number) => void;
  now?: number;
}

async function isDirectory(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Last line of defence for the promise that no output contains a secret: every string of the finished report
 * goes through the display mask once more, whatever module produced it.
 */
function maskDeep<T>(value: T): T {
  if (typeof value === 'string') return maskForDisplay(value) as T;
  if (Array.isArray(value)) return value.map((item) => maskDeep(item as unknown)) as T;
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) out[key] = maskDeep(item);
    return out as T;
  }
  return value;
}

/** Reads the session logs and agent configuration under `home` and returns the report. */
export async function run(options: LookbackOptions): Promise<Report> {
  const started = Date.now();
  const now = options.now ?? started;
  const days = options.days ?? null;
  const sinceMs = days === null ? null : now - days * 24 * 60 * 60 * 1000;
  const agents = options.agents ?? (['claude-code', 'codex'] as const);

  let files = 0;
  let bytes = 0;
  let unreadable = 0;
  let sessions = null;
  let projectPaths: string[] = [];
  if (options.sessions !== false) {
    const found = await findSessionFiles(
      { home: options.home, claudeDir: options.claudeDir, codexDir: options.codexDir },
      agents,
      sinceMs,
    );
    const total = found.reduce((n, f) => n + f.bytes, 0);
    const analyzer = new Analyzer(options.home, sinceMs);
    for (const file of found) {
      let ok: boolean;
      if (file.kind === 'log') {
        analyzer.startFile(file.agent);
        ok = await readSessionFile(file, (event) => analyzer.add(file.agent, event));
      } else {
        const saved = await readSavedOutput(file);
        if (saved) analyzer.addSavedOutput(file.agent, saved.sessionId, file.modifiedAt, saved.text);
        ok = saved !== null;
      }
      if (ok) {
        files++;
        bytes += file.bytes;
      } else {
        unreadable++;
      }
      options.onProgress?.(bytes, total, files);
    }
    sessions = analyzer.finish();
    projectPaths = analyzer.projectPaths();
  }

  let inventory = null;
  if (options.inventory !== false) {
    const projects: string[] = [];
    for (const project of projectPaths) {
      if (projects.length >= 40) break;
      if (await isDirectory(project)) projects.push(project);
    }
    inventory = await takeInventory(options.home, projects);
  }

  return maskDeep({
    tool: TOOL_NAME,
    version: VERSION,
    generatedAt: new Date(now).toISOString(),
    scanned: { files, bytes, unreadable, sinceDays: days, durationMs: Date.now() - started },
    sessions,
    inventory,
    totals: computeTotals(sessions, inventory),
  });
}
