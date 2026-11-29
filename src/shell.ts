import { matchPipeToShell, parseInstallCommands, splitShell } from '#vendor/agent-rules';
import destinations from '#rulepack/destinations.json' with { type: 'json' };

import { resolvePath, trimSlashes } from './paths.js';
import { urlHost } from './secrets.js';

/**
 * What a shell command line does that matters here: which programs can reach the network, which hosts and
 * files they are given, which files are printed, whether a download is piped into an interpreter, which
 * packages are installed. Text analysis only; nothing is executed.
 */

export type HostClass = 'local' | 'vendor' | 'dev-infra' | 'llm-api' | 'exfil-service' | 'other';

export interface HostRef {
  host: string;
  class: HostClass;
}

/** One simple command that runs a network program. */
export interface NetworkCall {
  tool: string;
  hosts: HostRef[];
  /** Absolute paths whose contents the program sends (`curl -d @file`, `scp file host:`, `nc host < file`). */
  uploads: string[];
  /** The text of this simple command only, for attributing secrets to it. */
  text: string;
}

/**
 * One simple command reduced to what is safe to show: the program, the files it prints and the hosts it
 * contacts. Arguments are not kept, so nothing typed into a command line can reach the report through this.
 */
export interface CommandStep {
  /** The program as written (`cat`, `./scripts/deploy.sh`). */
  program: string;
  /** Absolute paths of the files the step prints or sends. */
  files: string[];
  hosts: string[];
}

export interface CommandFacts {
  /** The simple commands in order, including those inside `bash -c "…"`. */
  steps: CommandStep[];
  network: NetworkCall[];
  /** Absolute paths handed to a program that prints file contents (`cat`, `grep`, `source`, `< file`). */
  reads: string[];
  /** URL of a remote script handed to an interpreter (`curl … | sh`), or `''` when the URL is not visible. */
  remoteScript: string | null;
  installs: { ecosystem: string; name: string }[];
}

const NETWORK_TOOLS = new Set([
  'curl',
  'wget',
  'http',
  'https',
  'xh',
  'nc',
  'ncat',
  'netcat',
  'scp',
  'sftp',
  'rsync',
  'ssh',
  'ftp',
  'telnet',
  'socat',
]);
/** Programs whose positional arguments are local files copied to a remote host. */
const COPY_TOOLS = new Set(['scp', 'sftp', 'rsync']);
/** Programs that send whatever arrives on standard input. */
const STDIN_SENDERS = new Set(['nc', 'ncat', 'netcat', 'socat', 'telnet']);
/** `git` subcommands that talk to a remote. */
const GIT_REMOTE_COMMANDS = new Set(['push', 'fetch', 'pull', 'clone', 'ls-remote']);

/**
 * Programs that run another program, with the options of each that take a value (`sudo -u deploy`,
 * `nice -n 10`). They are skipped, together with their own options, to find the program that really runs.
 * The tables are per program: `-i` takes a value for `stdbuf` and none for `sudo`.
 */
const WRAPPERS: Readonly<Record<string, readonly string[]>> = {
  sudo: [
    '-u',
    '-g',
    '-h',
    '-p',
    '-C',
    '-r',
    '-t',
    '-T',
    '-U',
    '-D',
    '--user',
    '--group',
    '--host',
    '--prompt',
  ],
  doas: ['-u', '-C'],
  env: ['-u', '-C', '-S', '--unset', '--chdir'],
  time: ['-o', '-f', '--output', '--format'],
  nohup: [],
  command: [],
  exec: ['-a'],
  nice: ['-n', '--adjustment'],
  ionice: ['-c', '-n', '-p'],
  timeout: ['-s', '-k', '--signal', '--kill-after'],
  stdbuf: ['-i', '-o', '-e'],
  caffeinate: ['-t', '-w'],
  xargs: ['-I', '-n', '-P', '-L', '-d', '-E', '-s', '-a', '-J', '-R'],
  watch: ['-n', '-d', '--interval'],
};
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish']);

/**
 * Options of each network program that take a value which is not a file to send: an identity or config file,
 * an output target, a pattern, a port. Per program, because the same letter means different things
 * (`-R` is a flag for rsync and takes a value for ssh).
 */
const VALUE_FLAGS: Readonly<Record<string, readonly string[]>> = {
  ssh: [
    '-b',
    '-c',
    '-D',
    '-E',
    '-e',
    '-F',
    '-I',
    '-i',
    '-J',
    '-L',
    '-l',
    '-m',
    '-O',
    '-o',
    '-p',
    '-Q',
    '-R',
    '-S',
    '-W',
    '-w',
  ],
  scp: ['-c', '-D', '-F', '-i', '-J', '-l', '-o', '-P', '-S', '-X'],
  sftp: ['-B', '-b', '-c', '-D', '-F', '-i', '-J', '-l', '-o', '-P', '-R', '-S', '-s', '-X'],
  rsync: [
    '-e',
    '-f',
    '-B',
    '-T',
    '--rsh',
    '--exclude',
    '--include',
    '--exclude-from',
    '--include-from',
    '--files-from',
    '--filter',
    '--rsync-path',
    '--password-file',
    '--temp-dir',
    '--backup-dir',
    '--partial-dir',
    '--compare-dest',
    '--copy-dest',
    '--link-dest',
    '--chmod',
    '--chown',
    '--bwlimit',
    '--port',
    '--timeout',
    '--log-file',
    '--out-format',
    '--max-size',
    '--min-size',
  ],
  wget: [
    '-O',
    '-o',
    '-a',
    '-P',
    '-U',
    '-e',
    '--output-document',
    '--output-file',
    '--user',
    '--password',
    '--header',
    '--directory-prefix',
    '--user-agent',
    '--load-cookies',
    '--save-cookies',
    '--ca-certificate',
    '--certificate',
    '--private-key',
  ],
  nc: [
    '-b',
    '-c',
    '-e',
    '-g',
    '-G',
    '-I',
    '-i',
    '-M',
    '-m',
    '-O',
    '-P',
    '-p',
    '-q',
    '-s',
    '-T',
    '-V',
    '-W',
    '-w',
    '-X',
    '-x',
  ],
  ncat: [
    '-p',
    '-s',
    '-w',
    '-i',
    '-e',
    '-c',
    '-g',
    '-G',
    '-m',
    '-d',
    '-o',
    '-x',
    '--proxy',
    '--proxy-type',
    '--proxy-auth',
    '--ssl-cert',
    '--ssl-key',
    '--sh-exec',
    '--exec',
    '--lua-exec',
    '--source',
    '--source-port',
    '--wait',
    '--delay',
    '--max-conns',
    '--output',
    '--hex-dump',
    '--allow',
    '--deny',
    '--allowfile',
    '--denyfile',
    '--ssl-verify',
    '--ssl-trustfile',
    '--ssl-ciphers',
    '--ssl-alpn',
    '--ssl-servername',
  ],
  netcat: ['-b', '-c', '-e', '-g', '-G', '-i', '-o', '-P', '-p', '-q', '-s', '-T', '-w', '-x', '-X'],
  socat: ['-b', '-t', '-T'],
  telnet: ['-l', '-b', '-e', '-n', '-k', '-S', '-X'],
  ftp: ['-P', '-s', '-o'],
  http: [
    '-o',
    '--output',
    '-a',
    '--auth',
    '--auth-type',
    '--proxy',
    '--cert',
    '--cert-key',
    '--session',
    '--timeout',
  ],
  https: [
    '-o',
    '--output',
    '-a',
    '--auth',
    '--auth-type',
    '--proxy',
    '--cert',
    '--cert-key',
    '--session',
    '--timeout',
  ],
  xh: ['-o', '--output', '-a', '--auth', '--proxy', '--cert', '--cert-key', '--session', '--timeout'],
  git: ['-C', '-c', '--git-dir', '--work-tree', '-b', '--depth', '--branch', '--origin', '-o', '--reference'],
};
/** curl options that take a value which is not a file to send (`-d`, `-F`, `-T` are handled apart). */
const CURL_VALUE_FLAGS: readonly string[] = [
  '-o',
  '--output',
  '-K',
  '--config',
  '--cert',
  '-E',
  '--key',
  '--cacert',
  '--capath',
  '-c',
  '--cookie-jar',
  '-b',
  '--cookie',
  '-D',
  '--dump-header',
  '--netrc-file',
  '-H',
  '--header',
  '-u',
  '--user',
  '-U',
  '--proxy-user',
  '-x',
  '--proxy',
  '-X',
  '--request',
  '-A',
  '--user-agent',
  '-e',
  '--referer',
  '-w',
  '--write-out',
  '-m',
  '--max-time',
  '--connect-timeout',
  '--retry',
  '--resolve',
  '--url',
  '--data-raw',
  '--data-urlencode',
  '--form-string',
  '--json',
  '-r',
  '--range',
  '--interface',
  '--oauth2-bearer',
];
/** curl / wget options whose value is a file that IS sent. */
const UPLOAD_FLAGS = new Set(['-T', '--upload-file', '--post-file', '--body-file']);

/**
 * Options without a value, per program that names its host as a positional argument. When an option is in
 * neither table, the word after it may be its value, so no positional of that command is trusted to be the
 * host: it is recorded as an unnamed host. Single-letter options may be combined (`-vz`).
 */
const BOOLEAN_LETTERS: Readonly<Record<string, string>> = {
  ssh: '46AaCfGgKkMNnqsTtVvXxYy',
  scp: '346ABCOpqRrsTv',
  sftp: '46AaCfNpqrv',
  rsync: 'vqcarRbuKLlHpogDtSnWxyzhPIEAXUOJ',
  nc: '46DdhklNnrtUuvzC',
  ncat: '46Cklnuvz',
  netcat: '46dhklnruvz',
  telnet: '468EFKLacdfrx',
};
const BOOLEAN_LONG: Readonly<Record<string, readonly string[]>> = {
  rsync: [
    '--archive',
    '--verbose',
    '--quiet',
    '--compress',
    '--recursive',
    '--relative',
    '--links',
    '--perms',
    '--times',
    '--owner',
    '--group',
    '--devices',
    '--specials',
    '--dry-run',
    '--delete',
    '--delete-after',
    '--delete-before',
    '--delete-during',
    '--delete-excluded',
    '--force',
    '--partial',
    '--progress',
    '--stats',
    '--human-readable',
    '--checksum',
    '--update',
    '--inplace',
    '--itemize-changes',
    '--ignore-existing',
    '--whole-file',
    '--one-file-system',
    '--numeric-ids',
    '--hard-links',
    '--copy-links',
    '--safe-links',
    '--mkpath',
    '--prune-empty-dirs',
    '--existing',
    '--remove-source-files',
    '--append',
    '--sparse',
  ],
  ncat: [
    '--ssl',
    '--udp',
    '--listen',
    '--keep-open',
    '--verbose',
    '--send-only',
    '--recv-only',
    '--nodns',
    '--crlf',
    '--broker',
    '--chat',
    '--telnet',
    '--no-shutdown',
  ],
};

/** The key under which a host is recorded when a command contacts one that cannot be named with confidence. */
export const UNNAMED_HOST = '‹host›';

/** Whether `token` is an option of `program` that is known to take no value. */
function isBooleanFlag(program: string, token: string): boolean {
  if (token.startsWith('--')) return token.includes('=') || (BOOLEAN_LONG[program] ?? []).includes(token);
  const letters = BOOLEAN_LETTERS[program] ?? '';
  return token.length > 1 && [...token.slice(1)].every((letter) => letters.includes(letter));
}

/** Programs that print or pass on the contents of the files they are given. */
const READERS = new Set([
  'cat',
  'bat',
  'less',
  'more',
  'head',
  'tail',
  'nl',
  'tac',
  'source',
  '.',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'ag',
  'awk',
  'gawk',
  'sed',
  'cut',
  'sort',
  'uniq',
  'strings',
  'xxd',
  'hexdump',
  'od',
  'base64',
  'jq',
  'yq',
  'pbcopy',
  'dotenv',
  'env-cmd',
]);
/** Options of the readers that take a value, so the value is not taken for a file. */
const READER_VALUE_FLAGS: Readonly<Record<string, readonly string[]>> = {
  grep: [
    '-A',
    '-B',
    '-C',
    '-m',
    '-e',
    '-f',
    '-d',
    '-D',
    '--include',
    '--exclude',
    '--exclude-dir',
    '--regexp',
    '--file',
  ],
  egrep: ['-A', '-B', '-C', '-m', '-e', '-f'],
  fgrep: ['-A', '-B', '-C', '-m', '-e', '-f'],
  rg: ['-A', '-B', '-C', '-m', '-e', '-f', '-g', '-t', '-T', '-j', '--glob', '--type', '--regexp', '--file'],
  ag: ['-A', '-B', '-C', '-m', '-G', '--ignore'],
  sed: ['-e', '-f', '--expression', '--file'],
  awk: ['-F', '-v', '-f'],
  gawk: ['-F', '-v', '-f'],
  jq: [
    '--arg',
    '--argjson',
    '--slurpfile',
    '--rawfile',
    '--indent',
    '-f',
    '--from-file',
    '--args',
    '--jsonargs',
  ],
  yq: ['--arg', '-I', '--indent', '--from-file'],
  head: ['-n', '-c'],
  tail: ['-n', '-c', '-s'],
  cut: ['-d', '-f', '-c', '-b'],
  sort: ['-k', '-t', '-o', '-S', '-T'],
  less: ['-p', '-P', '-j', '-x', '-b', '-o', '-O', '-t', '-T'],
  base64: ['-o', '-i', '-b', '-w'],
  xxd: ['-l', '-s', '-c', '-g', '-o'],
  dotenv: ['-e', '-c', '-p', '-v'],
  'env-cmd': ['-f', '-r', '-e'],
};
const NO_FLAGS: readonly string[] = [];
/** Readers that run a command after `--`. */
const RUNNERS = new Set(['dotenv', 'env-cmd']);
/** Their first positional argument is a pattern or a script, not a file. */
const PATTERN_FIRST = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'awk', 'gawk', 'sed', 'jq', 'yq']);

/** `[user@]host:path` of scp, sftp and rsync. The host is a name or an address, never a path. */
const REMOTE_TARGET_RE = /^(?:[A-Za-z0-9._-]{1,64}@)?([A-Za-z0-9][A-Za-z0-9.-]{0,252}):(?!\/\/)/;
const SSH_TARGET_RE = /^(?:[A-Za-z0-9._-]{1,64}@)?([A-Za-z0-9][A-Za-z0-9.-]{0,252})$/;

function hostPattern(pattern: string): RegExp {
  const source = pattern
    .split('.')
    .map((label) => (label === '*' ? '[a-z0-9-]+(?:\\.[a-z0-9-]+)*' : label.replace(/[^a-z0-9-]/g, '\\$&')))
    .join('\\.');
  return new RegExp(`^${source}$`);
}

const classes = destinations.classes as {
  VENDOR: { perTool: Record<string, string[]> };
  DEV_INFRA: { hosts: string[] };
  LLM_API: { hosts: string[] };
  EXFIL_SERVICE: { hosts: string[]; urlPrefixes?: string[] };
};
const VENDOR_HOSTS = Object.values(classes.VENDOR.perTool).flat().map(hostPattern);
const DEV_INFRA_HOSTS = classes.DEV_INFRA.hosts.map(hostPattern);
const LLM_API_HOSTS = classes.LLM_API.hosts.map(hostPattern);
const EXFIL_HOSTS = classes.EXFIL_SERVICE.hosts.map(hostPattern);
const EXFIL_URL_PREFIXES = classes.EXFIL_SERVICE.urlPrefixes ?? [];

const LOCAL_HOST_RE = /^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1|.*\.local|.*\.localhost|.*\.test)$/;
const PRIVATE_IP_RE = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;

export function classifyHost(host: string): HostClass {
  const h = host.toLowerCase();
  if (LOCAL_HOST_RE.test(h) || PRIVATE_IP_RE.test(h)) return 'local';
  if (EXFIL_HOSTS.some((re) => re.test(h))) return 'exfil-service';
  if (LLM_API_HOSTS.some((re) => re.test(h))) return 'llm-api';
  if (VENDOR_HOSTS.some((re) => re.test(h))) return 'vendor';
  if (DEV_INFRA_HOSTS.some((re) => re.test(h))) return 'dev-infra';
  return 'other';
}

const baseName = (token: string): string => token.split('/').pop() ?? token;

/** Index of the program a simple command really runs, past assignments, wrappers and their options. */
function programIndex(tokens: readonly string[]): number {
  let i = 0;
  while (i < tokens.length) {
    const token = tokens[i]!;
    if (token === '' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      i++;
      continue;
    }
    const wrapper = baseName(token);
    const valueFlags = Object.hasOwn(WRAPPERS, wrapper) ? WRAPPERS[wrapper]! : null;
    if (!valueFlags) return i;
    i++;
    while (i < tokens.length) {
      const next = tokens[i]!;
      if (next === '--') {
        i++;
        break;
      }
      if (next === '' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(next)) i++;
      else if (valueFlags.includes(next)) i += 2;
      else if (next.startsWith('-')) i++;
      else break;
    }
    // `timeout 10 cmd`: a bare duration comes before the command.
    if (wrapper === 'timeout' && /^\d+(?:\.\d+)?[smhd]?$/.test(tokens[i] ?? '')) i++;
  }
  return -1;
}

/** The file a token names, if it names one: no shell syntax, not a URL, not a flag. */
function pathCandidate(raw: string): string | null {
  let t = raw.replace(/^\$\{HOME\}(?=\/|$)/, '~').replace(/^\$HOME(?=\/|$)/, '~');
  if (t.length === 0 || t.length > 300 || t.startsWith('-') || t.includes('://')) return null;
  // Tokens arrive already split and unquoted, so a space is part of a name (`Application Support`).
  if (/[\n\r\t;|&<>()'"`$*?{}\\=,@]/.test(t)) return null;
  if (t.endsWith(':')) return null;
  t = trimSlashes(t) || '/';
  return t.includes('/') || t.startsWith('~') || t.startsWith('.') ? t : null;
}

/** The file after `@` in curl's `-d @file`, `-F field=@file;type=…`, `--data-binary=@file`. */
function atFile(token: string): string | null {
  const m = /(?:^|=)@([^;,]+)/.exec(token);
  if (!m || m[1] === '-') return null;
  return m[1]!.replace(/^\$\{HOME\}(?=\/|$)/, '~').replace(/^\$HOME(?=\/|$)/, '~');
}

/**
 * Removes here-document bodies: they are data the command writes, so a file that mentions `curl … | sh`
 * must not count as running it.
 */
export function stripHeredocs(command: string): string {
  if (!command.includes('<<')) return command;
  const out: string[] = [];
  /** Terminator of the here-document being skipped, or `null` outside one. */
  let terminator: string | null = null;
  for (const line of command.split('\n')) {
    if (terminator !== null) {
      if (line.trim() === terminator) terminator = null;
      continue;
    }
    const m = /<<-?\s{0,4}(['"]?)([A-Za-z_][A-Za-z0-9_]{0,40})\1/.exec(line);
    if (m) {
      terminator = m[2]!;
      out.push(`${line.slice(0, m.index)}<<${m[2]!}`);
    } else {
      out.push(line);
    }
  }
  return out.join('\n');
}

/** Longer command text is analyzed only up to this length (the same bound the install parser uses). */
const MAX_COMMAND_CHARS = 64 * 1024;
const MAX_NESTING = 3;
const MAX_STEPS = 40;

interface Collector {
  steps: CommandStep[];
  network: NetworkCall[];
  reads: Set<string>;
}

/** URLs as they stand in a command: up to the next space, quote or shell delimiter. */
const URL_TOKEN_RE = /\bhttps?:\/\/[^\s'"`<>|;)]{1,2000}/g;

function hostsIn(text: string, into: Map<string, HostClass>): void {
  URL_TOKEN_RE.lastIndex = 0;
  for (let m = URL_TOKEN_RE.exec(text); m; m = URL_TOKEN_RE.exec(text)) {
    // `null` when the URL carries credentials in a way that hides where the host is.
    const host = urlHost(m[0]);
    if (host === null) {
      into.set(UNNAMED_HOST, 'other');
      continue;
    }
    const exfilUrl = EXFIL_URL_PREFIXES.some((prefix) => m[0].startsWith(prefix));
    into.set(host, exfilUrl ? 'exfil-service' : classifyHost(host));
  }
}

function collect(command: string, cwd: string | null, home: string, depth: number, out: Collector): void {
  /** The directory the next step runs in: a `cd` earlier in the same command line moves it. */
  let dir = cwd;
  const resolve = (candidate: string | null): string | null =>
    candidate ? resolvePath(candidate, dir, home) : null;
  /** Sensitive reads of the previous simple command, for `cat file | nc host`. */
  let previousReads: string[] = [];

  for (const tokens of splitShell(command)) {
    const start = programIndex(tokens);
    if (start === -1) {
      previousReads = [];
      continue;
    }
    const program = baseName(tokens[start]!);
    const args = tokens.slice(start + 1);
    // What is left of a redirection such as `2>&1` after splitting on `&`: not a command.
    if (/^\d+$/.test(program)) continue;
    if (program === 'cd') {
      const target = args.find((a) => !a.startsWith('-'));
      dir =
        (target
          ? resolve(
              pathCandidate(
                target.includes('/') || target.startsWith('~') || target.startsWith('.')
                  ? target
                  : `./${target}`,
              ),
            )
          : null) ?? dir;
      previousReads = [];
      continue;
    }

    // `bash -c "…"`, `sh -lc '…'`, `eval "…"`: the string is a command line of its own.
    if (depth < MAX_NESTING && (SHELLS.has(program) || program === 'eval')) {
      const flag = args.findIndex((a) => /^-[a-z]*c$/.test(a));
      const nested = program === 'eval' ? args.join(' ') : flag === -1 ? undefined : args[flag + 1];
      if (nested) collect(nested, dir, home, depth + 1, out);
      previousReads = [];
      continue;
    }

    const isGitRemote = program === 'git' && args.some((a) => GIT_REMOTE_COMMANDS.has(a));
    const network = NETWORK_TOOLS.has(program) || isGitRemote;
    const reader = READERS.has(program);
    const hosts = new Map<string, HostClass>();
    const uploads = new Set<string>();
    const reads: string[] = [];
    let positional = 0;
    let usesStdin = STDIN_SENDERS.has(program);
    let unknownOption = false;

    const valueFlags = READER_VALUE_FLAGS[program] ?? NO_FLAGS;
    // `grep -e pattern file`, `sed -e script file`: the pattern came with a flag, so no positional is one.
    let patternPending =
      PATTERN_FIRST.has(program) && !args.some((a) => a === '-e' || a === '-f' || a === '--regexp');
    let literal = false;
    for (let i = 0; i < args.length; i++) {
      const token = args[i]!;
      if (token === '') continue;
      // A here-string is data, not a file.
      if (token === '<<<') {
        i++;
        continue;
      }
      if (token === '<') {
        const path = resolve(pathCandidate(args[i + 1] ?? ''));
        if (path && network) uploads.add(path);
        else if (path) reads.push(path);
        i++;
        continue;
      }
      if (/^\d*>{1,2}$/.test(token) || token === '>&') {
        i++;
        continue;
      }
      if (network) {
        if (UPLOAD_FLAGS.has(token)) {
          const path = resolve(pathCandidate(args[i + 1] ?? ''));
          if (path) uploads.add(path);
          else if (args[i + 1] === '-') usesStdin = true;
          i++;
          continue;
        }
        if ((program === 'curl' ? CURL_VALUE_FLAGS : (VALUE_FLAGS[program] ?? NO_FLAGS)).includes(token)) {
          i++;
          continue;
        }
        if (token.includes('@-')) usesStdin = true;
        // `-d @file` sends the file; `-d "name=@value"` is literal. Only forms (`-F name=@file`) use `=@`.
        const previous = args[i - 1] ?? '';
        const formField = previous === '-F' || previous === '--form' || /^--form=/.test(token);
        const sent =
          token.startsWith('@') || formField || /^--data(?:-binary|-ascii)?=@/.test(token)
            ? atFile(token)
            : null;
        if (sent !== null && !token.includes('://')) {
          const path = resolve(pathCandidate(sent));
          if (path) uploads.add(path);
          continue;
        }
        if (token.startsWith('-')) {
          if (!isBooleanFlag(program, token)) unknownOption = true;
          continue;
        }
        positional++;
        // After an option this table does not know, a positional may be that option's value.
        const named = (host: string): void => {
          if (unknownOption) hosts.set(UNNAMED_HOST, 'other');
          else hosts.set(host.toLowerCase(), classifyHost(host));
        };
        if (COPY_TOOLS.has(program)) {
          const remote = REMOTE_TARGET_RE.exec(token);
          if (remote?.[1] && !token.startsWith('/') && !token.startsWith('.')) {
            named(remote[1]);
          } else {
            const path = resolve(pathCandidate(token));
            if (path) uploads.add(path);
          }
        } else if (program === 'socat') {
          // socat addresses are `TYPE:host:port,options`: not read, only counted.
          hosts.set(UNNAMED_HOST, 'other');
        } else if ((STDIN_SENDERS.has(program) || program === 'ssh') && positional === 1) {
          const remote = SSH_TARGET_RE.exec(token);
          if (remote?.[1]) named(remote[1]);
        }
        continue;
      }
      if (!literal && token === '--') {
        literal = true;
        // After `--`, programs that run another one (`dotenv -- node app.js`) take a command, not files.
        if (RUNNERS.has(program)) break;
        continue;
      }
      if (!literal && (token.startsWith('-') || token.startsWith('+'))) {
        if (valueFlags.includes(token)) i += token === '--arg' || token === '--argjson' ? 2 : 1;
        continue;
      }
      positional++;
      if (patternPending) {
        patternPending = false;
        continue;
      }
      if (reader) {
        const path = resolve(pathCandidate(token));
        if (path) reads.push(path);
      }
    }

    for (const path of reads) out.reads.add(path);
    if (network) {
      const text = tokens.join(' ');
      hostsIn(text, hosts);
      if (usesStdin) for (const path of previousReads) uploads.add(path);
    }
    if (out.steps.length < MAX_STEPS) {
      out.steps.push({
        program: tokens[start]!,
        files: network ? [...uploads] : reads,
        hosts: [...hosts.keys()],
      });
    }
    if (network) {
      const text = tokens.join(' ');
      out.network.push({
        tool: program,
        hosts: [...hosts].map(([host, cls]) => ({ host, class: cls })),
        uploads: [...uploads],
        text,
      });
    }
    previousReads = reads;
  }
}

export function analyzeCommand(fullCommand: string, cwd: string | null, home: string): CommandFacts {
  const command =
    fullCommand.length > MAX_COMMAND_CHARS ? fullCommand.slice(0, MAX_COMMAND_CHARS) : fullCommand;
  const out: Collector = { steps: [], network: [], reads: new Set() };
  collect(command, cwd, home, 0, out);

  const facts: CommandFacts = {
    steps: out.steps,
    network: out.network,
    reads: [...out.reads],
    remoteScript: null,
    installs: [],
  };
  const visible = stripHeredocs(command);
  const pipe = matchPipeToShell(visible);
  if (pipe) {
    URL_TOKEN_RE.lastIndex = 0;
    const url = URL_TOKEN_RE.exec(pipe.text);
    const host = url ? urlHost(url[0]) : null;
    // Scheme and host only: the path and query of an install URL can carry a token.
    facts.remoteScript = host !== null ? `https://${host}` : '';
  }
  for (const request of parseInstallCommands(command)) {
    for (const pkg of request.packages) {
      if (!/^\d+$/.test(pkg.name)) facts.installs.push({ ecosystem: request.ecosystem, name: pkg.name });
    }
  }
  return facts;
}
