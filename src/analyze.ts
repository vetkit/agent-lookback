import { describeCommand } from './describe.js';
import {
  classifyPath,
  isSensitiveRead,
  isSensitiveWrite,
  type PathKind,
  resolvePath,
  toHomePath,
  trimSlashes,
} from './paths.js';
import {
  displayHost,
  displayName,
  findSecrets,
  maskForDisplay,
  type SecretMatch,
  showHost,
  urlHost,
} from './secrets.js';
import { analyzeCommand, classifyHost, type HostClass } from './shell.js';
import { type AgentId, type CallEvent, type SessionEvent, type Severity } from './types.js';

/**
 * Folds session events into the facts the report shows: which secrets entered an agent's context and from
 * where, which sensitive files were opened, which network commands carried a secret, what was installed.
 * Secret values are reduced to fingerprints in `secrets.ts`; every string kept here for display has been
 * through `maskForDisplay`.
 */

export type SourceType =
  | 'file'
  | 'command-output'
  | 'command'
  | 'written'
  | 'pasted'
  | 'search'
  | 'web'
  | 'mcp-output'
  | 'mcp-input'
  | 'tool-output';

export interface SecretSource {
  type: SourceType;
  /** A home-normalized path, the programs and files of a command, a host or an MCP server name. */
  detail: string;
  count: number;
}

export interface SecretRecord {
  kind: string;
  label: string;
  severity: Severity;
  fingerprint: string;
  occurrences: number;
  firstAt: number | null;
  lastAt: number | null;
  agents: AgentId[];
  projects: string[];
  sessions: number;
  sources: SecretSource[];
  /** Hosts of the network commands that contained this secret. */
  sentTo: { host: string; class: HostClass; count: number }[];
  /** MCP servers that received this secret as tool input. */
  mcpServers: string[];
  /**
   * Every place it was seen is a test, fixture or example file, or a fetched web page. Such values are
   * usually deliberate samples, so the report lists them apart and leaves them out of the headline count.
   */
  likelyTestData: boolean;
}

export interface FileRecord {
  path: string;
  classId: string;
  kind: PathKind;
  description: string;
  reads: number;
  agents: AgentId[];
  lastAt: number | null;
  /** How it was opened: the agent's file tool, a shell command, or both. */
  via: ('tool' | 'command')[];
}

export interface NetworkRecord {
  /** Programs, files and hosts of the command (see `describe.ts`); never its text. */
  command: string;
  hosts: { host: string; class: HostClass }[];
  secrets: string[];
  files: string[];
  agent: AgentId;
  project: string | null;
  at: number | null;
}

export interface RemoteScriptRecord {
  command: string;
  /** Scheme and host of the script, or `''` when the command does not show it. */
  url: string;
  agent: AgentId;
  project: string | null;
  at: number | null;
}

export interface ConfigChangeRecord {
  path: string;
  classId: string;
  kind: PathKind;
  description: string;
  writes: number;
  agents: AgentId[];
  lastAt: number | null;
}

export interface AgentScope {
  agent: AgentId;
  files: number;
  sessions: number;
  toolCalls: number;
  firstAt: number | null;
  lastAt: number | null;
}

export interface SessionFindings {
  scope: AgentScope[];
  secrets: SecretRecord[];
  sensitiveFiles: FileRecord[];
  /** The most recent ones; `counts.networkCommands` is the full number. */
  network: NetworkRecord[];
  hosts: { host: string; class: HostClass; commands: number }[];
  /** The most recent ones; `counts.remoteScripts` is the full number. */
  remoteScripts: RemoteScriptRecord[];
  /**
   * Package install commands, counted per registry. Package names are not kept: they are read out of command
   * arguments, where an option value can sit in the place of a name.
   */
  installs: { total: number; byEcosystem: { ecosystem: string; count: number }[] };
  configChanges: ConfigChangeRecord[];
  counts: { networkCommands: number; remoteScripts: number };
  /** Working directories of the sessions, most recent first. */
  projects: string[];
}

const MAX_SOURCES = 8;
const MAX_LISTED = 200;

interface Origin {
  type: SourceType | 'skip';
  detail: string;
  /** The file or command the content came from looks like test data. */
  testLike: boolean;
}

interface SecretState {
  match: SecretMatch;
  occurrences: number;
  firstAt: number | null;
  lastAt: number | null;
  agents: Set<AgentId>;
  projects: Set<string>;
  sessions: Set<string>;
  sources: Map<string, SecretSource>;
  sentTo: Map<string, { class: HostClass; count: number }>;
  mcpServers: Set<string>;
  onlyTestLike: boolean;
}

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

const TEST_DIRS = new Set([
  'spec',
  'specs',
  'test',
  'tests',
  '__tests__',
  'testdata',
  'fixture',
  'fixtures',
  'mock',
  'mocks',
  '__mocks__',
  'example',
  'examples',
  'sample',
  'samples',
  'e2e',
  'snapshots',
  '__snapshots__',
]);
const TEST_FILE_RE =
  /(?:[._-](?:spec|test|e2e|fixture|mock|example|sample)s?\.[A-Za-z0-9]{1,8}|\.snap)$|^test_/i;

/**
 * Whether a file sits in tests, fixtures or examples. Only the part of the path inside the project (or, failing
 * that, inside the home directory) is looked at, and directory names must match exactly: a home directory
 * called `test` or a project called `demo-app` does not turn real secrets into test data.
 */
export function isTestLike(path: string, project: string | null = null, home = ''): boolean {
  let relative = path;
  for (const root of [project, home]) {
    const base = root ? trimSlashes(root) : '';
    if (base !== '' && relative.startsWith(`${base}/`)) {
      relative = relative.slice(base.length + 1);
      break;
    }
  }
  const segments = relative.split('/').filter(Boolean);
  const file = segments.pop() ?? '';
  return TEST_FILE_RE.test(file) || segments.some((segment) => TEST_DIRS.has(segment.toLowerCase()));
}

/**
 * Keeps a list at the most recent `MAX_LISTED` entries. Sorting on every push would be wasteful, so the list
 * may grow to twice the limit before it is cut back.
 */
function keepRecent<T extends { at: number | null }>(items: T[]): void {
  if (items.length < MAX_LISTED * 2) return;
  items.sort((a, b) => (b.at ?? 0) - (a.at ?? 0));
  items.length = MAX_LISTED;
}

function earlier(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.min(a, b);
}

function later(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
}

type FileState = FileRecord & { agentSet: Set<AgentId>; viaSet: Set<'tool' | 'command'> };
type ScopeState = AgentScope & { sessionSet: Set<string> };

export class Analyzer {
  private readonly secrets = new Map<string, SecretState>();
  private readonly files = new Map<string, FileState>();
  private readonly configChanges = new Map<string, ConfigChangeRecord & { agentSet: Set<AgentId> }>();
  private readonly network: NetworkRecord[] = [];
  private networkCount = 0;
  private readonly hosts = new Map<string, { class: HostClass; commands: number }>();
  private readonly remoteScripts: RemoteScriptRecord[] = [];
  private remoteScriptCount = 0;
  private readonly installs = new Map<string, number>();
  private installTotal = 0;
  private readonly scope = new Map<AgentId, ScopeState>();
  private readonly projects = new Map<string, number>();
  private pending = new Map<string, Origin>();
  /** Ids already processed, across files: a resumed or forked session repeats earlier lines. */
  private readonly seenCalls = new Set<string>();
  private readonly seenResults = new Set<string>();

  constructor(
    private readonly home: string,
    private readonly sinceMs: number | null = null,
  ) {}

  /** Call before reading a file: resets the call/result pairing, which never spans files. */
  startFile(agent: AgentId): void {
    this.pending = new Map();
    this.scopeOf(agent).files++;
  }

  add(agent: AgentId, event: SessionEvent): void {
    const tooOld = this.sinceMs !== null && event.at !== null && event.at < this.sinceMs;
    if (event.type === 'call') {
      if (event.id) {
        if (this.seenCalls.has(event.id)) return;
        this.seenCalls.add(event.id);
      }
      // A call before the cut-off is not counted, and neither is its result, whenever that arrives.
      if (tooOld) {
        this.pending.set(event.id, { type: 'skip', detail: '', testLike: false });
        return;
      }
    } else if (event.type === 'result') {
      if (event.id) {
        if (this.seenResults.has(event.id)) return;
        this.seenResults.add(event.id);
      }
      if (tooOld) return;
    } else if (tooOld) {
      return;
    }

    const scope = this.scopeOf(agent);
    if (event.sessionId) scope.sessionSet.add(event.sessionId);
    scope.firstAt = earlier(scope.firstAt, event.at);
    scope.lastAt = later(scope.lastAt, event.at);
    if (event.project) {
      this.projects.set(event.project, later(this.projects.get(event.project) ?? null, event.at) ?? 0);
    }

    if (event.type === 'call') {
      scope.toolCalls++;
      this.addCall(agent, event);
    } else if (event.type === 'result') {
      const origin = this.pending.get(event.id) ?? { type: 'tool-output', detail: '', testLike: false };
      this.pending.delete(event.id);
      if (origin.type !== 'skip') {
        this.recordSecrets(agent, event, event.text, origin.type, origin.detail, origin.testLike);
      }
    } else {
      this.recordSecrets(agent, event, event.text, 'pasted', '', false);
    }
  }

  /**
   * Tool output that the client saved to its own file because it was too long for the transcript. It was
   * still read by the agent, so it is searched like any other result.
   */
  addSavedOutput(agent: AgentId, sessionId: string, at: number | null, text: string): void {
    if (this.sinceMs !== null && at !== null && at < this.sinceMs) return;
    const event = { type: 'result' as const, id: '', text, at, project: null, sessionId };
    this.recordSecrets(agent, event, text, 'tool-output', 'long output saved by the client', false);
  }

  private scopeOf(agent: AgentId): ScopeState {
    let scope = this.scope.get(agent);
    if (!scope) {
      scope = {
        agent,
        files: 0,
        sessions: 0,
        toolCalls: 0,
        firstAt: null,
        lastAt: null,
        sessionSet: new Set(),
      };
      this.scope.set(agent, scope);
    }
    return scope;
  }

  private show(path: string): string {
    return maskForDisplay(toHomePath(path, this.home));
  }

  private testLike(path: string | null | undefined, project: string | null): boolean {
    return path ? isTestLike(path, project, this.home) : false;
  }

  private addCall(agent: AgentId, call: CallEvent): void {
    switch (call.kind) {
      case 'shell':
        this.addShell(agent, call);
        return;
      case 'read': {
        const path = call.filePath ? resolvePath(call.filePath, call.project, this.home) : null;
        if (path) this.recordFileRead(agent, call, path, 'tool');
        this.pending.set(call.id, {
          type: 'file',
          detail: path ? this.show(path) : '',
          testLike: this.testLike(path, call.project),
        });
        return;
      }
      case 'write': {
        const path = call.filePath ? resolvePath(call.filePath, call.project, this.home) : null;
        if (path) this.recordConfigChange(agent, call, path);
        const testLike = this.testLike(path, call.project);
        this.recordSecrets(agent, call, call.text, 'written', path ? this.show(path) : '', testLike);
        this.pending.set(call.id, { type: 'skip', detail: '', testLike: false });
        return;
      }
      case 'fetch': {
        // The host only, and only when the URL shows it unambiguously: the rest is where tokens live.
        const host = urlHost(call.url ?? '') ?? '';
        const shownHost = host === '' ? '' : showHost(host);
        const found = this.recordSecrets(
          agent,
          call,
          call.text,
          'command',
          `fetch ${shownHost}`.trim(),
          false,
        );
        if (host) for (const state of found) this.addSentTo(state, shownHost, classifyHost(host));
        // A public page is not this person's secret: keys on it are documentation samples.
        this.pending.set(call.id, { type: 'web', detail: shownHost, testLike: true });
        return;
      }
      case 'search': {
        const path = call.filePath ? resolvePath(call.filePath, call.project, this.home) : null;
        this.pending.set(call.id, {
          type: 'search',
          detail: '',
          testLike: this.testLike(path, call.project),
        });
        return;
      }
      case 'mcp': {
        const server = displayName(call.mcpServer ?? '');
        for (const state of this.recordSecrets(agent, call, call.text, 'mcp-input', server, false)) {
          if (server) state.mcpServers.add(server);
        }
        this.pending.set(call.id, { type: 'mcp-output', detail: server, testLike: false });
        return;
      }
      default:
        this.pending.set(call.id, {
          type: 'tool-output',
          detail: displayName(call.tool, 64),
          testLike: false,
        });
    }
  }

  private addShell(agent: AgentId, call: CallEvent): void {
    const command = call.command ?? '';
    const facts = analyzeCommand(command, call.project, this.home);
    // Programs, files and hosts only: the command text itself is never kept for display.
    const shown = describeCommand(facts, this.home);
    // Output of a command counts as test data only when every file it printed is a test file.
    const testLike = facts.reads.length > 0 && facts.reads.every((path) => this.testLike(path, call.project));
    this.recordSecrets(agent, call, command, 'command', shown, testLike);

    // One command opens a file once, however many of its steps name it (`cat .env | nc host`).
    const opened = new Set<string>();
    const open = (path: string): void => {
      if (opened.has(path)) return;
      opened.add(path);
      this.recordFileRead(agent, call, path, 'command');
    };
    for (const path of facts.reads) open(path);

    const remoteHosts = new Map<string, HostClass>();
    const carried = new Map<string, SecretState>();
    const uploaded = new Set<string>();
    for (const net of facts.network) {
      const remote = net.hosts.filter((h) => h.class !== 'local');
      for (const host of remote) {
        const name = showHost(host.host);
        remoteHosts.set(name, host.class);
        const entry = this.hosts.get(name) ?? { class: host.class, commands: 0 };
        entry.commands++;
        this.hosts.set(name, entry);
      }
      if (remote.length === 0) continue;
      // Only what this simple command itself contains is attributed to its hosts.
      for (const match of findSecrets(net.text)) {
        if (match.severity === 'low') continue;
        const state = this.secrets.get(match.fingerprint);
        if (!state) continue;
        carried.set(match.fingerprint, state);
        for (const host of remote) this.addSentTo(state, showHost(host.host), host.class);
      }
      for (const path of net.uploads) {
        const cls = classifyPath(path, this.home);
        if (cls && isSensitiveRead(cls.kind)) {
          open(path);
          uploaded.add(this.show(path));
        }
      }
    }
    if (carried.size > 0 || uploaded.size > 0) {
      this.networkCount++;
      this.network.push({
        command: shown,
        hosts: [...remoteHosts].map(([host, cls]) => ({ host, class: cls })),
        secrets: [...new Set([...carried.values()].map((s) => s.match.label))],
        files: [...uploaded],
        agent,
        project: call.project ? this.show(call.project) : null,
        at: call.at,
      });
      keepRecent(this.network);
    }

    if (facts.remoteScript !== null) {
      this.remoteScriptCount++;
      this.remoteScripts.push({
        command: shown,
        url: facts.remoteScript === '' ? '' : displayHost(facts.remoteScript),
        agent,
        project: call.project ? this.show(call.project) : null,
        at: call.at,
      });
      keepRecent(this.remoteScripts);
    }
    for (const install of facts.installs) {
      this.installTotal++;
      this.installs.set(install.ecosystem, (this.installs.get(install.ecosystem) ?? 0) + 1);
    }
    this.pending.set(call.id, { type: 'command-output', detail: shown, testLike });
  }

  private addSentTo(state: SecretState, host: string, cls: HostClass): void {
    const entry = state.sentTo.get(host) ?? { class: cls, count: 0 };
    entry.count++;
    state.sentTo.set(host, entry);
  }

  private recordFileRead(agent: AgentId, event: SessionEvent, path: string, via: 'tool' | 'command'): void {
    const cls = classifyPath(path, this.home);
    if (!cls || !isSensitiveRead(cls.kind)) return;
    const shown = this.show(path);
    let record = this.files.get(shown);
    if (!record) {
      record = {
        path: shown,
        classId: cls.id,
        kind: cls.kind,
        description: cls.description,
        reads: 0,
        agents: [],
        lastAt: null,
        via: [],
        agentSet: new Set(),
        viaSet: new Set(),
      };
      this.files.set(shown, record);
    }
    record.reads++;
    record.agentSet.add(agent);
    record.viaSet.add(via);
    record.lastAt = later(record.lastAt, event.at);
  }

  private recordConfigChange(agent: AgentId, event: SessionEvent, path: string): void {
    const cls = classifyPath(path, this.home);
    if (!cls || !isSensitiveWrite(cls.kind)) return;
    const shown = this.show(path);
    let record = this.configChanges.get(shown);
    if (!record) {
      record = {
        path: shown,
        classId: cls.id,
        kind: cls.kind,
        description: cls.description,
        writes: 0,
        agents: [],
        lastAt: null,
        agentSet: new Set(),
      };
      this.configChanges.set(shown, record);
    }
    record.writes++;
    record.agentSet.add(agent);
    record.lastAt = later(record.lastAt, event.at);
  }

  private recordSecrets(
    agent: AgentId,
    event: SessionEvent,
    text: string,
    type: SourceType,
    detail: string,
    testLike: boolean,
  ): SecretState[] {
    if (text.length < 16) return [];
    const states: SecretState[] = [];
    for (const match of findSecrets(text)) {
      let state = this.secrets.get(match.fingerprint);
      if (!state) {
        state = {
          match,
          occurrences: 0,
          firstAt: null,
          lastAt: null,
          agents: new Set(),
          projects: new Set(),
          sessions: new Set(),
          sources: new Map(),
          sentTo: new Map(),
          mcpServers: new Set(),
          onlyTestLike: true,
        };
        this.secrets.set(match.fingerprint, state);
      }
      if (!testLike) state.onlyTestLike = false;
      state.occurrences++;
      state.firstAt = earlier(state.firstAt, event.at);
      state.lastAt = later(state.lastAt, event.at);
      state.agents.add(agent);
      if (event.project) state.projects.add(this.show(event.project));
      if (event.sessionId) state.sessions.add(event.sessionId);
      const key = `${type}\u0000${detail}`;
      const source = state.sources.get(key);
      if (source) source.count++;
      else if (state.sources.size < MAX_SOURCES) state.sources.set(key, { type, detail, count: 1 });
      states.push(state);
    }
    return states;
  }

  finish(): SessionFindings {
    const secrets: SecretRecord[] = [...this.secrets.values()]
      .map((s) => ({
        kind: s.match.kind,
        label: maskForDisplay(s.match.label),
        severity: s.match.severity,
        fingerprint: s.match.fingerprint,
        occurrences: s.occurrences,
        firstAt: s.firstAt,
        lastAt: s.lastAt,
        agents: [...s.agents],
        projects: [...s.projects],
        sessions: s.sessions.size,
        sources: [...s.sources.values()].sort((a, b) => b.count - a.count),
        sentTo: [...s.sentTo].map(([host, v]) => ({ host, ...v })).sort((a, b) => b.count - a.count),
        mcpServers: [...s.mcpServers],
        likelyTestData: s.onlyTestLike,
      }))
      .sort(
        (a, b) =>
          SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
          b.sentTo.length - a.sentTo.length ||
          (b.lastAt ?? 0) - (a.lastAt ?? 0),
      );

    return {
      scope: [...this.scope.values()]
        .map(({ sessionSet, ...rest }) => ({ ...rest, sessions: sessionSet.size }))
        .sort((a, b) => a.agent.localeCompare(b.agent)),
      secrets,
      sensitiveFiles: [...this.files.values()]
        .map(({ agentSet, viaSet, ...rest }) => ({ ...rest, agents: [...agentSet], via: [...viaSet] }))
        .sort((a, b) => b.reads - a.reads),
      network: this.network.sort((a, b) => (b.at ?? 0) - (a.at ?? 0)).slice(0, MAX_LISTED),
      hosts: [...this.hosts].map(([host, v]) => ({ host, ...v })).sort((a, b) => b.commands - a.commands),
      remoteScripts: this.remoteScripts.sort((a, b) => (b.at ?? 0) - (a.at ?? 0)).slice(0, MAX_LISTED),
      installs: {
        total: this.installTotal,
        byEcosystem: [...this.installs]
          .map(([ecosystem, count]) => ({ ecosystem: displayName(ecosystem, 20), count }))
          .sort((a, b) => b.count - a.count),
      },
      configChanges: [...this.configChanges.values()]
        .map(({ agentSet, ...rest }) => ({ ...rest, agents: [...agentSet] }))
        .sort((a, b) => b.writes - a.writes),
      counts: { networkCommands: this.networkCount, remoteScripts: this.remoteScriptCount },
      projects: this.projectPaths().map((path) => this.show(path)),
    };
  }

  /** Absolute working directories of the sessions, most recent first (for the inventory; not for display). */
  projectPaths(): string[] {
    return [...this.projects].sort((a, b) => b[1] - a[1]).map(([path]) => path);
  }
}
