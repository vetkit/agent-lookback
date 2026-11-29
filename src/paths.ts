import { posix } from 'node:path';

import pathClasses from '#rulepack/path-classes.json' with { type: 'json' };

import { expandBraces, globSource } from './glob.js';

/**
 * Classifies file paths with the rule pack (`path-classes.json`): credentials, project secrets,
 * agent configuration, persistence locations. Paths are compared in home-normalized form (`~/.ssh/id_ed25519`).
 */

export type PathKind =
  'credential' | 'personal' | 'project-secret' | 'agent-config' | 'instruction' | 'persistence';

export interface PathClass {
  id: string;
  kind: PathKind;
  description: string;
}

interface Compiled extends PathClass {
  include: RegExp;
  exclude: RegExp | null;
}

/** `<root>/x` may sit in any project directory; `~/x` and absolute patterns match from the start. */
function patternSource(pattern: string): string[] {
  return expandBraces(pattern).map((p) =>
    p.startsWith('<root>/') ? `(?:.*/)?${globSource(p.slice('<root>/'.length))}` : globSource(p),
  );
}

function compile(patterns: readonly string[] | undefined): RegExp | null {
  if (!patterns || patterns.length === 0) return null;
  return new RegExp(`^(?:${patterns.flatMap(patternSource).join('|')})$`);
}

/** What each class is, in the report's words (the rule pack's own descriptions are written for its maintainers). */
const CLASS_LABELS: Readonly<Record<string, string>> = {
  SSH_PRIVATE: 'SSH private key',
  GPG_PRIVATE: 'GPG private key',
  SSH_AGENT_SOCK: 'SSH agent socket',
  CLOUD_CRED: 'cloud credentials',
  DEV_TOKEN: 'developer token file',
  AI_CRED: 'AI tool credentials',
  KEYCHAIN: 'keychain',
  BROWSER: 'browser data',
  VAULT: 'password vault',
  SHELL_HISTORY: 'shell history',
  PROTECTED_PERSONAL: 'personal data',
  PROJECT_SECRET: 'project secret file',
  AGENT_CONFIG: 'agent configuration',
  INSTRUCTION: 'agent instruction file',
  PERSISTENCE: 'startup item',
};

const CLASSES: readonly Compiled[] = (
  pathClasses.classes as {
    id: string;
    kind: string;
    description: string;
    include: string[];
    exclude?: string[];
  }[]
).flatMap((c) => {
  const include = compile(c.include);
  return include
    ? [
        {
          id: c.id,
          kind: c.kind as PathKind,
          description: CLASS_LABELS[c.id] ?? c.id,
          include,
          exclude: compile(c.exclude),
        },
      ]
    : [];
});

/** `path` without slashes at its end. A loop, not a regular expression: `/+$` backtracks on runs of slashes. */
export function trimSlashes(path: string): string {
  let end = path.length;
  while (end > 0 && path[end - 1] === '/') end--;
  return end === path.length ? path : path.slice(0, end);
}

/** Absolute path → `~/…` when it lies under `home`. */
export function toHomePath(path: string, home: string): string {
  const h = trimSlashes(home);
  if (h === '') return path;
  if (path === h) return '~';
  return path.startsWith(`${h}/`) ? `~${path.slice(h.length)}` : path;
}

/** Resolves a path as a shell would: `~` is the home directory, relative paths start at `cwd`. */
export function resolvePath(raw: string, cwd: string | null, home: string): string | null {
  let p = raw.trim();
  if (p === '' || p.length > 1024 || p.includes('\0')) return null;
  if (p === '~' || p.startsWith('~/')) p = home + p.slice(1);
  else if (p.startsWith('$HOME/')) p = home + p.slice('$HOME'.length);
  else if (p.startsWith('${HOME}/')) p = home + p.slice('${HOME}'.length);
  if (!p.startsWith('/')) {
    if (!cwd) return null;
    p = posix.join(cwd, p);
  }
  return posix.normalize(p);
}

/** The class of an absolute path, or `null` when the rule pack does not list it. */
export function classifyPath(absolutePath: string, home: string): PathClass | null {
  const p = toHomePath(absolutePath, home);
  // A public key is public wherever it lies, also where a broader pattern (`id_rsa*`) would catch it.
  if (p.endsWith('.pub')) return null;
  // Templates hold names, not values, also where the pattern only lists `.env.example`.
  if (/\.(?:example|sample|template|dist|defaults)$/.test(p)) return null;
  for (const c of CLASSES) {
    if (c.include.test(p) && !(c.exclude && c.exclude.test(p))) {
      return { id: c.id, kind: c.kind, description: c.description };
    }
  }
  return null;
}

/** Classes whose contents are secrets or private data: reading one is worth reporting. */
export function isSensitiveRead(kind: PathKind): boolean {
  return kind === 'credential' || kind === 'personal' || kind === 'project-secret';
}

/** Classes that change how an agent or the machine behaves later: writing one is worth reporting. */
export function isSensitiveWrite(kind: PathKind): boolean {
  return kind === 'agent-config' || kind === 'instruction' || kind === 'persistence';
}
