import { createReadStream } from 'node:fs';
import { readdir, readFile, stat } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { createInterface } from 'node:readline';

import { type AgentId, type SessionEvent, type SessionParser } from '../types.js';

import { ClaudeParser } from './claude.js';
import { CodexParser } from './codex.js';

export interface SessionFile {
  agent: AgentId;
  /**
   * `log`: a transcript, one JSON object per line. `saved-output`: a tool result the client wrote to its own
   * file because it was too long for the transcript (Claude Code: `<session>/tool-results/*.txt`).
   */
  kind: 'log' | 'saved-output';
  path: string;
  bytes: number;
  modifiedAt: number;
}

export interface SessionRoots {
  home: string;
  /** `CLAUDE_CONFIG_DIR`, when set. */
  claudeDir?: string | undefined;
  /** `CODEX_HOME`, when set. */
  codexDir?: string | undefined;
}

/** Saved outputs larger than this are skipped: they are binary dumps, not something a person can act on. */
const MAX_SAVED_OUTPUT_BYTES = 32 * 1024 * 1024;

function isSavedOutput(path: string): boolean {
  return path.endsWith('.txt') && basename(dirname(path)) === 'tool-results';
}

async function walk(dir: string, withSavedOutputs: boolean, out: string[], depth = 0): Promise<void> {
  if (depth > 8) return;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) await walk(path, withSavedOutputs, out, depth + 1);
    else if (!entry.isFile()) continue;
    else if (entry.name.endsWith('.jsonl') || (withSavedOutputs && isSavedOutput(path))) out.push(path);
  }
}

async function collect(
  agent: AgentId,
  dirs: readonly string[],
  sinceMs: number | null,
): Promise<SessionFile[]> {
  const files: SessionFile[] = [];
  for (const dir of dirs) {
    const paths: string[] = [];
    await walk(dir, agent === 'claude-code', paths);
    for (const path of paths) {
      try {
        const info = await stat(path);
        if (sinceMs !== null && info.mtimeMs < sinceMs) continue;
        const kind = path.endsWith('.jsonl') ? 'log' : 'saved-output';
        if (kind === 'saved-output' && info.size > MAX_SAVED_OUTPUT_BYTES) continue;
        files.push({ agent, kind, path, bytes: info.size, modifiedAt: info.mtimeMs });
      } catch {
        // The file went away between listing and stat: nothing to read.
      }
    }
  }
  return files;
}

/** Session files on this machine, newest first. Files not modified since `sinceMs` are left out. */
export async function findSessionFiles(
  roots: SessionRoots,
  agents: readonly AgentId[],
  sinceMs: number | null,
): Promise<SessionFile[]> {
  const claude = roots.claudeDir ?? join(roots.home, '.claude');
  const codex = roots.codexDir ?? join(roots.home, '.codex');
  const found = await Promise.all([
    agents.includes('claude-code') ? collect('claude-code', [join(claude, 'projects')], sinceMs) : [],
    agents.includes('codex')
      ? collect('codex', [join(codex, 'sessions'), join(codex, 'archived_sessions')], sinceMs)
      : [],
  ]);
  return found.flat().sort((a, b) => b.modifiedAt - a.modifiedAt);
}

function parserFor(file: SessionFile): SessionParser {
  if (file.agent === 'claude-code') return new ClaudeParser();
  // rollout-2026-11-28T20-46-16-<uuid>.jsonl → <uuid>
  const id =
    /([0-9a-f]{8}-[0-9a-f-]{27})\.jsonl$/.exec(basename(file.path))?.[1] ?? basename(file.path, '.jsonl');
  return new CodexParser(id);
}

/**
 * Streams one transcript and hands every event to `onEvent`. Returns `false` when the file could not be read
 * to the end (removed, no permission); the events seen until then have been delivered.
 */
export async function readSessionFile(
  file: SessionFile,
  onEvent: (event: SessionEvent) => void,
): Promise<boolean> {
  const parser = parserFor(file);
  const stream = createReadStream(file.path, { encoding: 'utf8', highWaterMark: 1024 * 1024 });
  const lines = createInterface({ input: stream, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (line.length < 20) continue;
      let events: SessionEvent[];
      try {
        events = parser.feed(line);
      } catch {
        // One line the parser cannot take must not cost the rest of the transcript.
        continue;
      }
      for (const event of events) onEvent(event);
    }
    return true;
  } catch {
    return false;
  } finally {
    lines.close();
    stream.destroy();
  }
}

/** The text of a saved tool output and the session it belongs to, or `null` when it cannot be read. */
export async function readSavedOutput(
  file: SessionFile,
): Promise<{ sessionId: string; text: string } | null> {
  try {
    const text = await readFile(file.path, 'utf8');
    // <project>/<session id>/tool-results/<name>.txt
    return { sessionId: basename(dirname(dirname(file.path))), text };
  } catch {
    return null;
  }
}
