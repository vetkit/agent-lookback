import { describe, expect, it } from 'vitest';

import { expandBraces, globToRegExp } from './glob.js';

describe('expandBraces', () => {
  it('expands alternatives and multiplies groups', () => {
    expect(expandBraces('a{b,c}d')).toEqual(['abd', 'acd']);
    expect(expandBraces('{x,y}/{1,2}')).toEqual(['x/1', 'x/2', 'y/1', 'y/2']);
    expect(expandBraces('~/.cargo/credentials{,.toml}')).toEqual([
      '~/.cargo/credentials',
      '~/.cargo/credentials.toml',
    ]);
    expect(expandBraces('plain')).toEqual(['plain']);
  });
});

describe('globToRegExp', () => {
  it('keeps * and ? inside one segment', () => {
    const re = globToRegExp('~/.ssh/*.pub');
    expect(re.test('~/.ssh/id_ed25519.pub')).toBe(true);
    expect(re.test('~/.ssh/keys/id.pub')).toBe(false);
    expect(globToRegExp('a?c').test('abc')).toBe(true);
    expect(globToRegExp('a?c').test('a/c')).toBe(false);
  });

  it('lets ** span zero or more segments', () => {
    const re = globToRegExp('~/.aws/sso/cache/**');
    expect(re.test('~/.aws/sso/cache/a.json')).toBe(true);
    expect(re.test('~/.aws/sso/cache/x/y/a.json')).toBe(true);
    expect(globToRegExp('**/.env').test('.env')).toBe(true);
    expect(globToRegExp('**/.env').test('apps/api/.env')).toBe(true);
    expect(globToRegExp('**/.env').test('apps/api/.envrc')).toBe(false);
  });

  it('treats regex characters literally', () => {
    expect(globToRegExp('a.b').test('axb')).toBe(false);
    expect(globToRegExp('a+(b)').test('a+(b)')).toBe(true);
  });
});
