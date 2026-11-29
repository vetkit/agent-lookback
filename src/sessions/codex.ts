import { type CallEvent, type SessionEvent, type SessionParser } from '../types.js';

import { asObject, asText, blocksText, type Json, parseLine, parseTime } from './json.js';

/**
 * Codex rollout files (`~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`). `response_item` lines are the
 * conversation: tool calls, their outputs and user messages. `session_meta` and `turn_context` give the
 * session id and the working directory. Event mirrors and compaction snapshots repeat content and are skipped.
 */

const SHELL_TOOLS = new Set([
  'shell',
  'exec',
  'exec_command',
  'shell_command',
  'local_shell',
  'container.exec',
  'unified_exec',
]);

/** `["bash", "-lc", "ls"]` → `ls`; any other list is joined. */
function commandText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (!Array.isArray(value)) return '';
  const parts = value.filter((part): part is string => typeof part === 'string');
  if (parts.length >= 3 && /(?:^|\/)(?:ba|z)?sh$/.test(parts[0]!) && /^-[a-z]*c$/.test(parts[1]!)) {
    return parts.slice(2).join(' ');
  }
  return parts.join(' ');
}

function patchTarget(patch: string): string {
  return /^\*\*\* (?:Update|Add|Delete) File: (.+)$/m.exec(patch)?.[1]?.trim() ?? '';
}

type CallShape = Pick<CallEvent, 'kind' | 'command' | 'filePath' | 'mcpServer' | 'text'>;

function describeCall(name: string, input: string, args: Json | null): CallShape {
  if (name === 'apply_patch') {
    const patch = input || asText(args?.input) || asText(args?.patch);
    const target = patchTarget(patch);
    return { kind: 'write', ...(target ? { filePath: target } : {}), text: patch };
  }
  if (SHELL_TOOLS.has(name)) {
    const command = input || commandText(args?.command) || commandText(args?.cmd);
    // Older Codex versions ran `apply_patch` through the shell tool: the patch body is file content.
    if (/^\s*apply_patch\b/.test(command)) {
      const target = patchTarget(command);
      return { kind: 'write', ...(target ? { filePath: target } : {}), text: command };
    }
    return { kind: 'shell', command, text: command };
  }
  const mcp = /^(?:mcp__)?([A-Za-z0-9_-]+?)__/.exec(name);
  if (mcp) return { kind: 'mcp', mcpServer: mcp[1]!, text: input || stringify(args ?? {}) };
  return { kind: 'other', text: '' };
}

function outputText(output: unknown): string {
  if (typeof output === 'string') {
    if (output.startsWith('{')) {
      const inner = parseLine(output);
      if (inner && typeof inner.output === 'string') return inner.output;
    }
    return output;
  }
  const object = asObject(output);
  if (object) return asText(object.output) || blocksText(object.content);
  return blocksText(output);
}

function stringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return '';
  }
}

export class CodexParser implements SessionParser {
  private project: string | null = null;
  private sessionId = '';

  constructor(fallbackSessionId = '') {
    this.sessionId = fallbackSessionId;
  }

  feed(line: string): SessionEvent[] {
    if (
      !line.includes('"response_item"') &&
      !line.includes('"session_meta"') &&
      !line.includes('"turn_context"')
    ) {
      return [];
    }
    const entry = parseLine(line);
    const payload = asObject(entry?.payload);
    if (!entry || !payload) return [];

    if (entry.type === 'session_meta') {
      this.sessionId = asText(payload.id) || asText(payload.session_id) || this.sessionId;
      this.project = asText(payload.cwd) || this.project;
      return [];
    }
    if (entry.type === 'turn_context') {
      this.project = asText(payload.cwd) || this.project;
      return [];
    }
    if (entry.type !== 'response_item') return [];

    const base = { at: parseTime(entry.timestamp), project: this.project, sessionId: this.sessionId };
    const kind = asText(payload.type);
    const id = asText(payload.call_id) || asText(payload.id);

    switch (kind) {
      case 'function_call': {
        const name = asText(payload.name);
        const rawArgs = payload.arguments;
        const args = typeof rawArgs === 'string' ? parseLine(rawArgs) : asObject(rawArgs);
        // A call may run in its own directory; relative paths in it start there.
        const workdir = asText(args?.workdir) || asText(args?.cwd);
        const project = workdir.startsWith('/') ? workdir : base.project;
        return [{ type: 'call', ...base, project, id, tool: name, ...describeCall(name, '', args) }];
      }
      case 'custom_tool_call': {
        const name = asText(payload.name);
        return [
          { type: 'call', ...base, id, tool: name, ...describeCall(name, asText(payload.input), null) },
        ];
      }
      case 'local_shell_call': {
        const command = commandText(asObject(payload.action)?.command);
        return [{ type: 'call', ...base, id, tool: 'local_shell', kind: 'shell', command, text: command }];
      }
      case 'function_call_output':
      case 'custom_tool_call_output':
      case 'local_shell_call_output':
        return [{ type: 'result', ...base, id, text: outputText(payload.output) }];
      case 'message': {
        if (payload.role !== 'user') return [];
        const text = blocksText(payload.content);
        return text ? [{ type: 'user', ...base, text }] : [];
      }
      default:
        return [];
    }
  }
}
