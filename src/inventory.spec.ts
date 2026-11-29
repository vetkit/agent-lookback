import { rmSync } from 'node:fs';

import { afterAll, describe, expect, it } from 'vitest';

import { takeInventory } from './inventory.js';
import { createTestHome } from './test-home.js';

const { home, project } = createTestHome();
afterAll(() => rmSync(home, { recursive: true, force: true }));

describe('takeInventory', () => {
  it('lists MCP servers, automatic commands, permissions, plugins and extensions per tool', async () => {
    const inventory = await takeInventory(home, [project]);
    const claude = inventory.tools.find((t) => t.tool === 'claude-code');
    expect(claude).toBeDefined();
    expect(claude!.label).toBe('Claude Code');
    expect(claude!.files.sort()).toEqual(['~/.claude.json', '~/.claude/settings.json']);
    expect(claude!.mcpServers.map((s) => [s.name, s.transport, s.package?.pinned])).toEqual([
      ['files', 'stdio', false],
      ['pinned', 'stdio', true],
      ['remote', 'http', undefined],
      ['hosted', 'http', undefined],
    ]);
    expect(claude!.mcpServers[0]).toMatchObject({ source: '~/.claude.json' });
    expect(claude!.autoCommands.map((c) => c.command)).toEqual(['/usr/local/bin/notify-me', '‹command›']);
    expect(claude!.approvalBypass.length).toBeGreaterThan(0);
    expect(claude!.riskyPermissions.length).toBeGreaterThan(0);
    expect(claude!.plugins).toEqual([{ name: 'helper@market', version: '1.0.0' }]);
    expect(claude!.findings.length).toBeGreaterThan(0);

    const cursor = inventory.tools.find((t) => t.tool === 'cursor');
    expect(cursor!.mcpServers.map((s) => s.name)).toEqual(['search']);
    expect(cursor!.extensions).toEqual([{ id: 'acme.tool', version: '0.1.0' }]);
  });

  it('reads the agent files of the projects it is given', async () => {
    const inventory = await takeInventory(home, [project]);
    expect(inventory.projects).toHaveLength(1);
    expect(inventory.projects[0]).toMatchObject({ path: '~/code/shop', files: ['.mcp.json'] });
    expect(inventory.projects[0]!.mcpServers.map((s) => s.name)).toEqual(['db']);
  });

  it('returns nothing for a home directory without agents', async () => {
    const inventory = await takeInventory('/nonexistent-home-for-agent-lookback', []);
    expect(inventory).toEqual({ tools: [], projects: [] });
  });
});
