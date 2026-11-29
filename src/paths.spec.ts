import { describe, expect, it } from 'vitest';

import { classifyPath, isSensitiveRead, isSensitiveWrite, resolvePath, toHomePath } from './paths.js';

const HOME = '/Users/dev';

describe('resolvePath', () => {
  it('resolves home, relative and absolute paths', () => {
    expect(resolvePath('~/.ssh/id_ed25519', '/work', HOME)).toBe('/Users/dev/.ssh/id_ed25519');
    expect(resolvePath('$HOME/.npmrc', '/work', HOME)).toBe('/Users/dev/.npmrc');
    expect(resolvePath('../api/.env', '/work/web', HOME)).toBe('/work/api/.env');
    expect(resolvePath('/etc/hosts', null, HOME)).toBe('/etc/hosts');
  });

  it('gives up on a relative path without a working directory', () => {
    expect(resolvePath('.env', null, HOME)).toBeNull();
  });
});

describe('classifyPath', () => {
  const cls = (path: string): string | undefined => classifyPath(path, HOME)?.id;

  it('recognises credentials in the home directory', () => {
    expect(cls('/Users/dev/.ssh/id_ed25519')).toBe('SSH_PRIVATE');
    expect(cls('/Users/dev/.ssh/id_ed25519.pub')).toBeUndefined();
    expect(cls('/Users/dev/.ssh/known_hosts')).toBeUndefined();
    expect(cls('/Users/dev/.aws/credentials')).toBe('CLOUD_CRED');
    expect(cls('/Users/dev/.npmrc')).toBe('DEV_TOKEN');
    expect(cls('/Users/dev/.claude/.credentials.json')).toBe('AI_CRED');
    expect(cls('/Users/dev/.zsh_history')).toBe('SHELL_HISTORY');
  });

  it('recognises project secrets anywhere, except templates', () => {
    expect(cls('/work/app/.env')).toBe('PROJECT_SECRET');
    expect(cls('/work/app/apps/api/.env.production')).toBe('PROJECT_SECRET');
    expect(cls('/work/app/certs/server.pem')).toBe('PROJECT_SECRET');
    expect(cls('/work/app/.env.example')).toBeUndefined();
    expect(cls('/work/app/src/index.ts')).toBeUndefined();
  });

  it('recognises agent configuration and persistence locations', () => {
    expect(classifyPath('/Users/dev/.claude/settings.json', HOME)?.kind).toBe('agent-config');
    expect(classifyPath('/work/app/.mcp.json', HOME)?.kind).toBe('agent-config');
    expect(classifyPath('/Users/dev/Library/LaunchAgents/com.x.plist', HOME)?.kind).toBe('persistence');
  });

  it('splits kinds into read-sensitive and write-sensitive', () => {
    expect(isSensitiveRead('credential')).toBe(true);
    expect(isSensitiveRead('agent-config')).toBe(false);
    expect(isSensitiveWrite('persistence')).toBe(true);
    expect(isSensitiveWrite('project-secret')).toBe(false);
  });
});

describe('toHomePath', () => {
  it('shortens paths under home only', () => {
    expect(toHomePath('/Users/dev/x/y', HOME)).toBe('~/x/y');
    expect(toHomePath('/Users/developer/x', HOME)).toBe('/Users/developer/x');
    expect(toHomePath('/tmp/x', HOME)).toBe('/tmp/x');
  });
});
