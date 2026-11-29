import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { type CliStreams, main } from './cli.js';
import { type Report } from './report/model.js';
import { createTestHome } from './test-home.js';
import { FAKE } from './test-values.js';

const { home } = createTestHome();
afterAll(() => rmSync(home, { recursive: true, force: true }));

async function runCli(args: string[], isTTY = false): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const streams: CliStreams = {
    out: (text) => void (out += `${text}\n`),
    err: (text) => void (err += text),
    isTTY,
    errIsTTY: false,
    columns: 100,
    env: {},
  };
  const code = await main(['--home', home, ...args], streams);
  return { code, out, err };
}

const SECRET_VALUES = [
  FAKE.stripeLive,
  FAKE.github,
  FAKE.openai,
  FAKE.anthropic,
  FAKE.privateKey.split('\n')[1]!,
  // Not counted as findings, but still credentials: a hook command, a password flag, a key in a URL path.
  FAKE.huggingface,
  FAKE.password,
  FAKE.pathKey,
];

describe('command', () => {
  it('prints a short report by default: the numbers, the top findings, what to do', async () => {
    const { code, out, err } = await runCli([]);
    expect(code).toBe(0);
    expect(err).toBe('');
    expect(out).toContain('Read 1 Claude Code and 1 Codex sessions on 20 Nov');
    expect(out).toMatch(/\b4 {2}secrets were seen by an agent {3}4 high severity/);
    expect(out).toMatch(/\b2 {2}sensitive files were opened/);
    expect(out).toMatch(/\b2 {2}commands sent a secret or a sensitive file out/);
    expect(out).toContain('Stripe live key');
    expect(out).toContain('sent to api.stripe.com');
    expect(out).toContain('uploads.example.org');
    expect(out).toContain('~/.ssh/id_ed25519');
    expect(out).toContain('in a long tool output');
    expect(out).toContain('Claude Code: approval prompts are off');
    expect(out).toContain('What to do');
    expect(out).toContain('--details');
    // Explanations, fingerprints and the full setup list belong to --details.
    expect(out).not.toContain('#');
    expect(out).not.toContain('Limits:');
    expect(out).not.toContain('Plugins');
    expect(out.split('\n').length).toBeLessThan(50);
  });

  it('prints everything with --details', async () => {
    const { out } = await runCli(['--details']);
    expect(out).toMatch(/#[0-9a-f]{10}/);
    expect(out).toContain('read from ~/code/shop/.env');
    expect(out).toContain('Not counted: 1 seen only in test files, example files or fetched pages');
    expect(out).toContain('Set up for your agents');
    expect(out).toContain('Plugins');
    expect(out).toContain('approval prompts are off:');
    expect(out).toContain('Limits:');
  });

  it('keeps every line within the width and free of trailing spaces', async () => {
    for (const [args, locale] of [
      [[], 'en_US.UTF-8'],
      [['--details'], 'en_US.UTF-8'],
      // In plain ASCII an ellipsis is three characters and an arrow two: lines must still fit.
      [[], 'C'],
      [['--details'], 'C'],
    ] as [string[], string][]) {
      for (const columns of [41, 60, 80, 100, 200]) {
        let out = '';
        await main(['--home', home, ...args], {
          out: (text) => void (out += `${text}\n`),
          err: () => undefined,
          isTTY: false,
          errIsTTY: false,
          columns,
          env: { LANG: locale },
        });
        const limit = Math.max(40, Math.min(columns - 1, args.length > 0 ? 100 : 78));
        for (const line of out.split('\n')) {
          expect([...line].length, `${columns}: ${line}`).toBeLessThanOrEqual(limit);
          expect(line, `${columns}: trailing space`).toBe(line.trimEnd());
        }
      }
    }
  });

  it('uses typographic signs on a UTF-8 terminal and plain ASCII elsewhere', async () => {
    const render = async (env: Record<string, string>, args: string[] = []): Promise<string> => {
      let out = '';
      await main(['--home', home, ...args], {
        out: (t) => void (out += t),
        err: () => undefined,
        isTTY: false,
        errIsTTY: false,
        columns: 100,
        env,
      });
      return out;
    };
    expect(await render({ LANG: 'en_US.UTF-8' })).toContain('×');
    for (const args of [[], ['--details'], ['--share']]) {
      // eslint-disable-next-line no-control-regex
      expect(await render({ LANG: 'C' }, args), args.join(' ')).toMatch(/^[\u0000-\u007f]*$/);
    }
    expect(await render({ LANG: 'en_US.UTF-8' }, ['--share'])).toContain('╭');
    expect(await render({}, ['--share'])).toContain('+-');
  });

  it('shows progress on one line that fits the terminal, and never mixes it into the report', async () => {
    const strip = (text: string): string =>
      text.replaceAll(new RegExp(`${String.fromCharCode(27)}\\[[0-9;?]*[A-Za-z]`, 'g'), '');
    for (const errColumns of [8, 20, 24, 28, 30, 50, 80, 140]) {
      let out = '';
      let err = '';
      await main(['--home', home], {
        out: (t) => void (out += t),
        err: (t) => void (err += t),
        isTTY: true,
        errIsTTY: true,
        columns: 100,
        errColumns,
        env: { LANG: 'en_US.UTF-8' },
      });
      if (errColumns >= 30) expect(err).toContain('Reading session logs');
      expect(err).toContain('100%');
      // Redrawn in place: carriage returns, never a line feed.
      expect(err).not.toContain('\n');
      for (const frame of strip(err).split('\r')) {
        expect([...frame].length, `${errColumns}: ${frame}`).toBeLessThan(errColumns);
      }
      expect(out).not.toContain('Reading session logs');
    }

    let quiet = '';
    await main(['--home', home, '--json'], {
      out: () => undefined,
      err: (t) => void (quiet += t),
      isTTY: true,
      errIsTTY: true,
      columns: 100,
      env: {},
    });
    expect(quiet).toBe('');
  });

  it('honours FORCE_COLOR when the output is not a terminal', async () => {
    let out = '';
    await main(['--home', home], {
      out: (t) => void (out += t),
      err: () => undefined,
      isTTY: false,
      errIsTTY: false,
      columns: 100,
      env: { FORCE_COLOR: '1' },
    });
    expect(out).toContain(String.fromCharCode(27));
  });

  it('says what it left out when only test data was seen', async () => {
    const quiet = mkdtempSync(join(tmpdir(), 'agent-lookback-quiet-'));
    const log = join(quiet, '.claude/projects/p/s.jsonl');
    mkdirSync(join(quiet, '.claude/projects/p'), { recursive: true });
    const line = (type: string, content: unknown): string =>
      JSON.stringify({
        type,
        cwd: '/work/app',
        sessionId: 's',
        timestamp: '2026-11-20T10:00:00Z',
        message: { content },
      });
    writeFileSync(
      log,
      [
        line('assistant', [
          { type: 'tool_use', id: 't1', name: 'Read', input: { file_path: '/work/app/test/keys.ts' } },
        ]),
        line('user', [{ type: 'tool_result', tool_use_id: 't1', content: `const k = '${FAKE.github}'` }]),
        line('user', `my test key is ${FAKE.stripeTest}`),
      ].join('\n'),
    );
    try {
      let out = '';
      await main(['--home', quiet, '--no-inventory'], {
        out: (t) => void (out += t),
        err: () => undefined,
        isTTY: false,
        errIsTTY: false,
        columns: 100,
        env: {},
      });
      expect(out).toMatch(/\b0 {2}secrets were seen by an agent/);
      expect(out.replace(/\n\s+/g, ' ')).toContain(
        'Not counted: 1 seen only in test files, example files or fetched pages, 1 test key, expired token or key id.',
      );
      expect(out).toContain('Nothing to act on');
    } finally {
      rmSync(quiet, { recursive: true, force: true });
    }
  });

  it('keeps columns aligned and lines within the width for wide characters', async () => {
    const wide = mkdtempSync(join(tmpdir(), 'agent-lookback-wide-'));
    mkdirSync(join(wide, '.claude/projects/p'), { recursive: true });
    const dir = `/work/${'項目'.repeat(30)}`;
    writeFileSync(
      join(wide, '.claude/projects/p/s.jsonl'),
      JSON.stringify({
        type: 'assistant',
        cwd: dir,
        sessionId: 's',
        timestamp: '2026-11-20T10:00:00Z',
        message: {
          content: [{ type: 'tool_use', id: 't1', name: 'Read', input: { file_path: `${dir}/.env` } }],
        },
      }),
    );
    try {
      let out = '';
      await main(['--home', wide, '--no-inventory'], {
        out: (t) => void (out += t),
        err: () => undefined,
        isTTY: false,
        errIsTTY: false,
        columns: 80,
        env: { LANG: 'en_US.UTF-8' },
      });
      const columns = (line: string): number =>
        [...line].reduce(
          (n, ch) => n + ((ch.codePointAt(0) ?? 0) >= 0x2e80 && (ch.codePointAt(0) ?? 0) <= 0xa4cf ? 2 : 1),
          0,
        );
      for (const line of out.split('\n')) expect(columns(line), line).toBeLessThanOrEqual(78);
      // No half of a surrogate pair, whatever was cut.
      expect(out).not.toMatch(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/);
    } finally {
      rmSync(wide, { recursive: true, force: true });
    }
  });

  it('never prints a secret value, in any format', async () => {
    for (const args of [[], ['--details'], ['--json'], ['--share']]) {
      const { out } = await runCli(args);
      for (const value of SECRET_VALUES) expect(out, args.join(' ')).not.toContain(value);
      // No fragment either: neither the first nor the last third of any value.
      for (const value of SECRET_VALUES) {
        const third = Math.floor(value.length / 3);
        expect(out, args.join(' ')).not.toContain(value.slice(0, third + 4));
        expect(out, args.join(' ')).not.toContain(value.slice(-third - 4));
      }
    }
  });

  it('never prints control characters taken from the logs', async () => {
    for (const args of [[], ['--details'], ['--share']]) {
      const { out } = await runCli(args);
      // eslint-disable-next-line no-control-regex
      expect(out, args.join(' ')).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f]/);
    }
    expect((await runCli(['--json'])).out).not.toContain('\\u001b');
  });

  it('prints plain text when not a terminal and colour when it is', async () => {
    expect((await runCli([])).out).not.toContain('\u001b[');
    expect((await runCli([], true)).out).toContain('\u001b[');
    expect((await runCli(['--no-color'], true)).out).not.toContain('\u001b[');
  });

  it('prints the full data as JSON', async () => {
    const { out } = await runCli(['--json']);
    const report = JSON.parse(out) as Report;
    expect(report.tool).toBe('agent-lookback');
    expect(report.totals).toMatchObject({
      secrets: 4,
      highSecrets: 4,
      testDataSecrets: 1,
      sensitiveFiles: 2,
      networkCommands: 2,
      remoteScripts: 1,
      packageInstalls: 1,
      mcpServers: 6,
      plugins: 1,
      extensions: 1,
    });
    expect(report.sessions!.secrets.map((s) => s.kind).sort()).toEqual([
      'anthropic-key',
      'github-token',
      'openai-key',
      'private-key',
      'stripe-key',
    ]);
    const hosted = report.inventory!.tools.flatMap((t) => t.mcpServers).find((s) => s.name === 'hosted');
    expect(hosted!.url).toBe('https://actions.example.org');
    expect(report.sessions!.scope.map((s) => s.agent).sort()).toEqual(['claude-code', 'codex']);
  });

  it('prints a summary with no paths, names or hosts', async () => {
    const { out } = await runCli(['--share']);
    expect(out).toContain('4  secrets seen by an agent (4 high)');
    expect(out).not.toContain('/');
    expect(out).not.toContain('stripe');
    expect(out).not.toContain('.env');
  });

  it('limits what is read', async () => {
    const codexOnly = JSON.parse((await runCli(['--json', '--agent', 'codex'])).out) as Report;
    expect(codexOnly.sessions!.scope.map((s) => s.agent)).toEqual(['codex']);
    expect(codexOnly.totals.secrets).toBe(1);

    const noSessions = JSON.parse((await runCli(['--json', '--no-sessions'])).out) as Report;
    expect(noSessions.sessions).toBeNull();
    expect(noSessions.inventory).not.toBeNull();

    const noInventory = JSON.parse((await runCli(['--json', '--no-inventory'])).out) as Report;
    expect(noInventory.inventory).toBeNull();
    expect(noInventory.totals.mcpServers).toBe(0);
  });

  it('sets the exit code with --fail-on', async () => {
    expect((await runCli(['--fail-on', 'high'])).code).toBe(1);
    expect((await runCli(['--fail-on', 'any', '--no-sessions'])).code).toBe(1);
    expect(
      (await runCli(['--no-inventory', '--agent', 'codex', '--days', '1', '--fail-on', 'high'])).code,
    ).toBe(0);
  });

  it('explains wrong arguments in words and exits with 2', async () => {
    const cases: [string[], string][] = [
      [['--days', 'soon'], '--days takes a number of days (got "soon")'],
      [['--days', '0'], '--days takes a number of days (got "0")'],
      [['--agent', 'gpt'], '--agent takes claude-code, codex or both (got "gpt")'],
      [['--fail-on', 'maybe'], '--fail-on takes high or any (got "maybe")'],
      [['--bogus'], "Unknown option '--bogus'"],
      [['--no-sessions', '--no-inventory'], 'leave nothing to do'],
      [['--json', '--share'], '--json and --share are different views of the report; pick one'],
      [['--share', '--details'], 'pick one'],
    ];
    for (const [args, message] of cases) {
      const { code, err, out } = await runCli(args);
      expect(code, args.join(' ')).toBe(2);
      expect(err, args.join(' ')).toContain(message);
      expect(err).toContain('--help');
      expect(out).toBe('');
    }
  });

  it('does not repeat control characters from an argument in its error message', async () => {
    const esc = String.fromCharCode(27);
    const { err } = await runCli(['--agent', `x${esc}[2J${esc}]0;t${String.fromCharCode(7)}`]);
    // eslint-disable-next-line no-control-regex
    expect(err).not.toMatch(/[\u0000-\u0008\u000b-\u001f]/);
  });

  it('prints help and version', async () => {
    expect((await runCli(['--help'])).out).toContain('Usage');
    expect((await runCli(['--version'])).out.trim()).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('reports an empty machine without failing', async () => {
    const empty = mkdtempSync(join(tmpdir(), 'agent-lookback-empty-'));
    let out = '';
    const streams: CliStreams = {
      out: (t) => void (out += t),
      err: () => undefined,
      isTTY: false,
      errIsTTY: false,
      columns: 100,
      env: {},
    };
    try {
      expect(await main(['--home', empty], streams)).toBe(0);
      expect(out).toContain('No Claude Code or Codex session logs were found');
      expect(out).toContain('No agent configuration found');
      expect(out).not.toContain('What to do');
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it('refuses a home directory that does not exist', async () => {
    let err = '';
    const streams: CliStreams = {
      out: () => undefined,
      err: (t) => void (err += t),
      isTTY: false,
      errIsTTY: false,
      columns: 100,
      env: {},
    };
    expect(await main(['--home', '/nonexistent-home-for-agent-lookback'], streams)).toBe(2);
    expect(err).toContain('is not a directory');
  });

  it('accepts a relative home directory', async () => {
    const previous = process.cwd();
    process.chdir(home);
    try {
      let out = '';
      const streams: CliStreams = {
        out: (t) => void (out += t),
        err: () => undefined,
        isTTY: false,
        errIsTTY: false,
        columns: 100,
        env: {},
      };
      expect(await main(['--home', '.', '--json'], streams)).toBe(0);
      expect((JSON.parse(out) as Report).totals.sensitiveFiles).toBe(2);
    } finally {
      process.chdir(previous);
    }
  });

  it('honours NO_COLOR only when it is not empty', async () => {
    const run = async (env: Record<string, string>): Promise<string> => {
      let out = '';
      await main(['--home', home], {
        out: (t) => void (out += t),
        err: () => undefined,
        isTTY: true,
        errIsTTY: false,
        columns: 100,
        env,
      });
      return out;
    };
    expect(await run({ NO_COLOR: '1' })).not.toContain('\u001b[');
    expect(await run({ NO_COLOR: '' })).toContain('\u001b[');
  });
});
