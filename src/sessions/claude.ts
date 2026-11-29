import { type CallEvent, type SessionEvent, type SessionParser, type ToolKind } from '../types.js';

import { asObject, asText, blocksText, type Json, parseLine, parseTime } from './json.js';

/**
 * Claude Code transcripts (`~/.claude/projects/<project>/<session>.jsonl`). Only conversation lines are read:
 * `assistant` lines carry tool calls, `user` lines carry tool results and what the person typed. The other
 * line types repeat that content for the client's own bookkeeping and are skipped.
 */

function describeCall(
  name: string,
  input: Json,
): Pick<CallEvent, 'kind' | 'command' | 'filePath' | 'url' | 'mcpServer' | 'text'> {
  const path = asText(input.file_path) || asText(input.notebook_path) || asText(input.path);
  switch (name) {
    case 'Bash': {
      const command = asText(input.command);
      return { kind: 'shell', command, text: command };
    }
    case 'Read':
      return { kind: 'read', filePath: path, text: '' };
    case 'Write':
      return { kind: 'write', filePath: path, text: asText(input.content) };
    case 'Edit':
      return { kind: 'write', filePath: path, text: asText(input.new_string) };
    case 'MultiEdit': {
      const edits = Array.isArray(input.edits) ? input.edits : [];
      return {
        kind: 'write',
        filePath: path,
        text: edits.map((edit) => asText(asObject(edit)?.new_string)).join('\n'),
      };
    }
    case 'NotebookEdit':
      return { kind: 'write', filePath: path, text: asText(input.new_source) };
    case 'WebFetch': {
      const url = asText(input.url);
      return { kind: 'fetch', url, text: url };
    }
    case 'WebSearch':
      return { kind: 'search', text: asText(input.query) };
    case 'Grep':
    case 'Glob':
      return { kind: 'search', ...(path ? { filePath: path } : {}), text: '' };
    default: {
      const mcp = /^mcp__(.+?)__/.exec(name);
      if (mcp) return { kind: 'mcp', mcpServer: mcp[1]!, text: stringify(input) };
      return { kind: 'other' satisfies ToolKind, text: '' };
    }
  }
}

/** JSON text of a tool input; `''` when it cannot be serialized (nesting deep enough to overflow the stack). */
function stringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return '';
  }
}

export class ClaudeParser implements SessionParser {
  feed(line: string): SessionEvent[] {
    if (!line.includes('"type":"assistant"') && !line.includes('"type":"user"')) return [];
    const entry = parseLine(line);
    if (!entry || (entry.type !== 'assistant' && entry.type !== 'user')) return [];
    const message = asObject(entry.message);
    if (!message) return [];

    const base = {
      at: parseTime(entry.timestamp),
      project: asText(entry.cwd) || null,
      sessionId: asText(entry.sessionId),
    };
    const content = message.content;
    const events: SessionEvent[] = [];

    if (entry.type === 'assistant') {
      if (!Array.isArray(content)) return events;
      for (const raw of content) {
        const block = asObject(raw);
        if (block?.type !== 'tool_use') continue;
        const name = asText(block.name);
        events.push({
          type: 'call',
          ...base,
          id: asText(block.id),
          tool: name,
          ...describeCall(name, asObject(block.input) ?? {}),
        });
      }
      return events;
    }

    const typedByUser = entry.isMeta !== true;
    if (typeof content === 'string') {
      if (typedByUser && content) events.push({ type: 'user', ...base, text: content });
      return events;
    }
    if (!Array.isArray(content)) return events;
    for (const raw of content) {
      const block = asObject(raw);
      if (!block) continue;
      if (block.type === 'tool_result') {
        events.push({
          type: 'result',
          ...base,
          id: asText(block.tool_use_id),
          text: blocksText(block.content),
        });
      } else if (block.type === 'text' && typedByUser) {
        const text = asText(block.text);
        if (text) events.push({ type: 'user', ...base, text });
      }
    }
    return events;
  }
}
