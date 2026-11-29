import { describe, expect, it } from 'vitest';

import { CodexParser } from './codex.js';

const line = (type: string, payload: Record<string, unknown>): string =>
  JSON.stringify({ timestamp: '2026-11-21T08:00:00.000Z', type, payload });

describe('CodexParser', () => {
  it('takes the session id and working directory from the metadata lines', () => {
    const parser = new CodexParser('fallback');
    parser.feed(line('session_meta', { id: 'abc', cwd: '/work/one' }));
    const [first] = parser.feed(
      line('response_item', {
        type: 'local_shell_call',
        call_id: 'c1',
        action: { command: ['bash', '-lc', 'ls'] },
      }),
    );
    expect(first).toMatchObject({
      type: 'call',
      kind: 'shell',
      command: 'ls',
      project: '/work/one',
      sessionId: 'abc',
    });
    parser.feed(line('turn_context', { cwd: '/work/two' }));
    const [second] = parser.feed(
      line('response_item', { type: 'custom_tool_call', call_id: 'c2', name: 'exec', input: 'cat .env' }),
    );
    expect(second).toMatchObject({ kind: 'shell', command: 'cat .env', project: '/work/two' });
  });

  it('reads function calls with JSON arguments', () => {
    const parser = new CodexParser('s');
    const [shell] = parser.feed(
      line('response_item', {
        type: 'function_call',
        call_id: 'c1',
        name: 'shell',
        arguments: JSON.stringify({ command: ['cat', 'a.txt'] }),
      }),
    );
    expect(shell).toMatchObject({ type: 'call', id: 'c1', kind: 'shell', command: 'cat a.txt' });
    const [patch] = parser.feed(
      line('response_item', {
        type: 'custom_tool_call',
        call_id: 'c2',
        name: 'apply_patch',
        input: '*** Begin Patch\n*** Update File: src/a.ts\n+x\n*** End Patch',
      }),
    );
    expect(patch).toMatchObject({ kind: 'write', filePath: 'src/a.ts' });
    const [mcp] = parser.feed(
      line('response_item', {
        type: 'function_call',
        call_id: 'c3',
        name: 'mcp__linear__create',
        arguments: '{"a":1}',
      }),
    );
    expect(mcp).toMatchObject({ kind: 'mcp', mcpServer: 'linear' });
  });

  it('reads outputs in their string, wrapped and block forms', () => {
    const parser = new CodexParser('s');
    const out = (output: unknown) =>
      parser.feed(line('response_item', { type: 'function_call_output', call_id: 'c1', output }))[0];
    expect(out('plain')).toMatchObject({ type: 'result', id: 'c1', text: 'plain' });
    expect(out(JSON.stringify({ output: 'wrapped', metadata: {} }))).toMatchObject({ text: 'wrapped' });
    expect(out({ content: [{ type: 'text', text: 'blocks' }] })).toMatchObject({ text: 'blocks' });
  });

  it('reports user messages and skips everything else', () => {
    const parser = new CodexParser('s');
    expect(
      parser.feed(
        line('response_item', {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'hi' }],
        }),
      ),
    ).toMatchObject([{ type: 'user', text: 'hi' }]);
    expect(
      parser.feed(
        line('response_item', {
          type: 'message',
          role: 'assistant',
          content: [{ type: 'output_text', text: 'x' }],
        }),
      ),
    ).toEqual([]);
    expect(parser.feed(line('event_msg', { type: 'item_completed' }))).toEqual([]);
    expect(parser.feed(line('compacted', { message: 'has "response_item" inside' }))).toEqual([]);
  });
});
