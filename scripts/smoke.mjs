// Runs the built command against an empty home directory and checks its exit codes and output.
// Needs `npm run build` first. Reads nothing from the real home directory.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const bin = new URL('../dist/bin.js', import.meta.url).pathname;
const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });
const check = (condition, message) => {
  if (!condition) throw new Error(message);
};

const version = run('--version');
check(
  version.status === 0 && version.stdout.trim() === pkg.version,
  `--version printed ${version.stdout.trim()}`,
);
check(run('--help').stdout.includes('Usage'), '--help has no usage section');

const home = mkdtempSync(join(tmpdir(), 'agent-lookback-smoke-'));
try {
  const text = run('--home', home);
  check(text.status === 0, `exit code ${text.status} on an empty home: ${text.stderr}`);
  check(text.stdout.includes('No Claude Code or Codex session logs were found'), 'unexpected report text');

  const json = run('--home', home, '--json');
  const report = JSON.parse(json.stdout);
  check(report.tool === pkg.name && report.version === pkg.version, 'wrong tool or version in --json');
  check(report.totals.secrets === 0 && report.scanned.files === 0, 'an empty home reported findings');

  check(run('--home', home, '--share').stdout.includes(`npx ${pkg.name}`), '--share has no install hint');
} finally {
  rmSync(home, { recursive: true, force: true });
}

check(run('--home', join(home, 'missing')).status === 2, 'a missing home directory did not exit with 2');
check(run('--bogus').status === 2, 'an unknown option did not exit with 2');

process.stdout.write(`ok: ${pkg.name} ${pkg.version}\n`);
