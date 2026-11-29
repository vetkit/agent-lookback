import { describe, expect, it } from 'vitest';

import { ClaudeParser } from './claude.js';

const base = { cwd: '/work/app', sessionId: 's1', timestamp: '2026-11-20T10:00:00.000Z' };
const assistant = (content: unknown[]): string =>
  JSON.stringify({ type: 'assistant', ...base, message: { role: 'assistant', content } });
const user = (content: unknown, extra: Record<string, unknown> = {}): string =>
  JSON.stringify({ type: 'user', ...base, ...extra, message: { role: 'user', content } });

describe('ClaudeParser', () => {
  it('turns tool_use blocks into calls', () => {
    const events = new ClaudeParser().feed(
      assistant([
        { type: 'text', text: 'Looking.' },
        { type: 'tool_use', id: 't1', name: 'Bash', input: { command: 'cat .env' } },
        { type: 'tool_use', id: 't2', name: 'Read', input: { file_path: '/work/app/.env' } },
        {
          type: 'tool_use',
          id: 't3',
          name: 'Edit',
          input: { file_path: 'a.ts', old_string: 'x', new_string: 'y' },
        },
        {
          type: 'tool_use',
          id: 't4',
          name: 'WebFetch',
          input: { url: 'https://example.org/x', prompt: 'p' },
        },
        { type: 'tool_use', id: 't5', name: 'mcp__github__create_issue', input: { title: 'hi' } },
        { type: 'tool_use', id: 't6', name: 'Agent', input: { prompt: 'do' } },
      ]),
    );
    expect(events.map((e) => (e.type === 'call' ? [e.id, e.kind] : null))).toEqual([
      ['t1', 'shell'],
      ['t2', 'read'],
      ['t3', 'write'],
      ['t4', 'fetch'],
      ['t5', 'mcp'],
      ['t6', 'other'],
    ]);
    expect(events[0]).toMatchObject({
      command: 'cat .env',
      project: '/work/app',
      sessionId: 's1',
      at: Date.parse(base.timestamp),
    });
    expect(events[1]).toMatchObject({ filePath: '/work/app/.env' });
    expect(events[2]).toMatchObject({ text: 'y' });
    expect(events[4]).toMatchObject({ mcpServer: 'github', text: '{"title":"hi"}' });
  });

  it('turns tool_result blocks into results, with string or block content', () => {
    const events = new ClaudeParser().feed(
      user([
        { type: 'tool_result', tool_use_id: 't1', content: 'A=1' },
        {
          type: 'tool_result',
          tool_use_id: 't2',
          content: [
            { type: 'text', text: 'one' },
            { type: 'text', text: 'two' },
          ],
        },
      ]),
    );
    expect(events).toMatchObject([
      { type: 'result', id: 't1', text: 'A=1' },
      { type: 'result', id: 't2', text: 'one\ntwo' },
    ]);
  });

  it('reports what the person typed, not client-generated messages', () => {
    const parser = new ClaudeParser();
    expect(parser.feed(user('here is my key'))).toMatchObject([{ type: 'user', text: 'here is my key' }]);
    expect(parser.feed(user([{ type: 'text', text: 'pasted' }]))).toMatchObject([
      { type: 'user', text: 'pasted' },
    ]);
    expect(parser.feed(user('caveat text', { isMeta: true }))).toEqual([]);
  });

  it('skips bookkeeping lines and broken JSON', () => {
    const parser = new ClaudeParser();
    expect(parser.feed(JSON.stringify({ type: 'api-request-blob', message: { content: 'x' } }))).toEqual([]);
    expect(parser.feed('{"type":"assistant", broken')).toEqual([]);
    expect(
      parser.feed(JSON.stringify({ type: 'system', note: 'has "type":"user" inside a string' })),
    ).toEqual([]);
  });
});
