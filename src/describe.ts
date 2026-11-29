import { classifyPath, isSensitiveRead, toHomePath } from './paths.js';
import { maskForDisplay, showHost, stripControl } from './secrets.js';
import { type CommandFacts } from './shell.js';

/**
 * Turns a command into something safe to show. The command text itself is never shown: a command line can
 * carry a credential in any of a hundred shapes, and reading a command line is guesswork (an argument can
 * look like a path, a value can sit where a program name is expected). So only three things are shown, each
 * checked against something fixed:
 *
 * - the program of each step, when its name is on the list of well-known programs below;
 * - files the step prints or sends, when their path is of a sensitive class (`.env`, SSH keys, cloud
 *   credentials…), which is what the report is about;
 * - hosts the step contacts.
 *
 * Everything else (arguments, flags, quoted strings, here-documents, other paths, unknown program names) is
 * left out by construction, whatever it contains.
 */

/** Programs shown by name. Anything else appears as `‹command›`. */
const KNOWN_PROGRAMS = new Set(
  (
    'ag awk aws az base64 bash bat brew bun bundle bunx cargo cat chmod chown cmake code composer cp curl cut ' +
    'date dd deno df diff dig dirname docker docker-compose dotenv dotnet du echo egrep env env-cmd eslint ' +
    'export fd ffmpeg fgrep file find fish fly gawk gcc gcloud gem gh git go gpg gradle grep gunzip gzip head ' +
    'helm hexdump http https jar java javac jest jq kill kubectl less ln ls lsof make md5 md5sum mkdir more ' +
    'mv mvn mysql nc ncat netcat netstat nl node nohup npm npx nslookup od open openssl pbcopy pbpaste perl ' +
    'pg_dump php ping pip pip3 pipx playwright pnpm poetry prettier printenv printf prisma ps psql pwd pytest ' +
    'python python3 rails rake redis-cli rg rm rmdir rsync ruby rustc scp sed seq sftp sh sha1sum sha256sum ' +
    'shasum sleep socat sort source sqlite3 ssh ssh-add ssh-keygen stat strings supabase swift tac tail tar ' +
    'tee telnet terraform test time timeout touch tr tree tsc tsx turbo uniq unzip uv uvx vercel vi vim ' +
    'vitest wc wget which whoami wrangler xargs xcodebuild xh xxd yarn yq zip zsh'
  ).split(' '),
);

const MAX_STEPS_SHOWN = 6;
const MAX_FILES_PER_STEP = 2;
const MAX_CHARS = 160;
const UNKNOWN_PROGRAM = '‹command›';

function clipLeft(text: string, max: number): string {
  return text.length > max ? `…${text.slice(text.length - (max - 1))}` : text;
}

function showProgram(token: string, scriptsIn: string | null = null): string {
  const raw = stripControl(token);
  const name = raw.split('/').pop() ?? '';
  // `python3.12`, `node22`: a trailing version does not make it another program.
  const base = name.replace(/[\d.]+$/, '');
  if (KNOWN_PROGRAMS.has(name) || (base !== '' && KNOWN_PROGRAMS.has(base))) return name;
  // A hook or status line is usually a script of the user's own: its path says what runs.
  if (scriptsIn !== null && raw.includes('/') && /^[\p{L}\p{N} _.@%+,~/-]{1,300}$/u.test(raw)) {
    return clipLeft(maskForDisplay(toHomePath(raw, scriptsIn)), 70);
  }
  return UNKNOWN_PROGRAM;
}

/** `cat ~/app/.env; curl → api.example.org`: known programs, sensitive files and hosts of a command. */
export function describeCommand(
  facts: CommandFacts,
  home: string,
  options: { scripts?: boolean } = {},
): string {
  const described = facts.steps.map((step, index) => {
    // Only the first program of a configured command may be shown as a script path (`scripts`): it is the
    // one position of a command line that cannot be an argument.
    const words = [showProgram(step.program, options.scripts && index === 0 ? home : null)];
    const sensitive = step.files.filter((file) => {
      const cls = classifyPath(file, home);
      return cls !== null && isSensitiveRead(cls.kind);
    });
    for (const file of sensitive.slice(0, MAX_FILES_PER_STEP)) {
      words.push(clipLeft(maskForDisplay(toHomePath(file, home)), 70));
    }
    if (sensitive.length > MAX_FILES_PER_STEP) words.push(`+${sensitive.length - MAX_FILES_PER_STEP} files`);
    if (step.hosts.length > 0) {
      words.push(`→ ${step.hosts.slice(0, 3).map(showHost).join(', ')}`);
    }
    return words.join(' ');
  });
  // `cat; cat; cat` reads better as `cat ×3`.
  const parts: { text: string; times: number }[] = [];
  for (const text of described) {
    const last = parts[parts.length - 1];
    if (last && last.text === text) last.times++;
    else parts.push({ text, times: 1 });
  }
  if (parts.length === 0) return 'a shell command';
  const shown = parts.slice(0, MAX_STEPS_SHOWN).map((p) => (p.times > 1 ? `${p.text} ×${p.times}` : p.text));
  const text = shown.join('; ') + (parts.length > MAX_STEPS_SHOWN ? '; …' : '');
  return text.length > MAX_CHARS ? `${text.slice(0, MAX_CHARS - 1)}…` : text;
}

/** Tools of permission rules shown by name. */
const KNOWN_TOOLS = new Set(
  'Bash Read Write Edit MultiEdit NotebookEdit Glob Grep WebFetch WebSearch Task Agent Skill TodoWrite'.split(
    ' ',
  ),
);

/**
 * A permission rule reduced to its tool and, for shell rules, the program it starts with:
 * `Bash(curl -H '…' https://…)` becomes `Bash(curl …)`. Rules can embed whole command lines and URLs, which
 * are not shown.
 */
export function describePermission(entry: string): string {
  const text = stripControl(entry).trim();
  const m = /^([A-Za-z_][A-Za-z0-9_]{0,60})(?:\(([\s\S]*)\))?$/.exec(text);
  if (!m) return '‹rule›';
  const tool = KNOWN_TOOLS.has(m[1]!) ? m[1]! : m[1]!.startsWith('mcp__') ? 'mcp tool' : '‹tool›';
  const content = m[2];
  if (content === undefined) return tool;
  if (content.trim() === '*' || content.trim() === '') return `${tool}(${content.trim()})`;
  if (tool !== 'Bash') return `${tool}(…)`;
  const program = showProgram(content.trim().split(/[\s:*]/)[0] ?? '');
  return `Bash(${program} …)`;
}
