import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * The promise in the README is that nothing leaves the machine. This spec fails the build if any code that
 * ends up in the published bundle starts using a network, process or dynamic-code API: the command's own
 * source, and the rule code it bundles (`vendor/` in the public repository, the rule package in vetkit's
 * monorepo).
 */
const FORBIDDEN = [
  /from\s+['"]node:(?:http|https|http2|net|tls|dns|dgram|child_process|worker_threads|vm|cluster)['"]/,
  /from\s+['"](?:http|https|http2|net|tls|dns|dgram|child_process|worker_threads|vm|cluster)['"]/,
  /\bfetch\s*\(/,
  /\bWebSocket\b/,
  /\bXMLHttpRequest\b/,
  /\beval\s*\(/,
  /new Function\s*\(/,
  /\brequire\s*\(/,
  /\bimport\s*\(/,
];

function sources(dir: string, extension: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sources(path, extension);
    const isSpec = entry.name.endsWith(`.spec${extension}`);
    return entry.name.endsWith(extension) && !entry.name.endsWith('.d.ts') && !isSpec ? [path] : [];
  });
}

function check(files: readonly string[]): void {
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    for (const pattern of FORBIDDEN) expect(pattern.test(text), `${file} matches ${pattern}`).toBe(false);
  }
}

describe('offline guarantee', () => {
  const here = import.meta.dirname;

  it('holds for the source of the command', () => {
    const files = sources(here, '.ts');
    expect(files.length).toBeGreaterThan(10);
    check(files);
  });

  it('holds for the rule code that is bundled with it', () => {
    const vendor = join(here, '../vendor');
    const rulePackage = join(here, '../../agent-rules/src');
    const files = existsSync(vendor) ? sources(vendor, '.js') : sources(rulePackage, '.ts');
    expect(files.length).toBeGreaterThan(0);
    check(files);
  });
});
