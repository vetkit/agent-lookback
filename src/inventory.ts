import { open, readdir } from 'node:fs/promises';
import { join } from 'node:path';

import {
  type AgentRuleFinding,
  agentSecurityFacts,
  agentSettingsKind,
  checkAgentSettings,
  checkInstructionFile,
  checkMcpConfig,
  type ConfigScope,
  HIDDEN_TEXT_DEFAULTS,
  HOME_CONFIG_FILES,
  instructionFileKind,
  mcpConfigKind,
  type McpServerSummary,
  mcpServerSummaries,
} from '#vendor/agent-rules';
import targets from '#rulepack/targets.json' with { type: 'json' };

import { describeCommand, describePermission } from './describe.js';
import { toHomePath } from './paths.js';
import { displayHost, displayName, displayText } from './secrets.js';
import { analyzeCommand } from './shell.js';

/**
 * What is installed and configured for coding agents on this machine: MCP servers, commands the tools run
 * on their own (hooks, status lines, credential helpers), permission settings, instruction files, plugins and
 * editor extensions. Uses the same checks as vetkit's repository scanner. Reads
 * configuration files only; values that could be secrets are never copied into the result.
 */

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface InventoryFinding {
  ruleId: string;
  severity: FindingSeverity;
  title: string;
  path: string;
  line?: number;
}

/** One configured MCP server: names and shapes only. No values, no arguments, no URL beyond the host. */
export interface InventoryServer {
  name: string;
  transport: 'stdio' | 'http';
  /** Launcher executable name (`npx`, `uvx`, `docker`, `node`…). */
  command?: string;
  /** Present when the launcher downloads a package; `pinned` says whether a version is fixed. */
  package?: { source: 'registry' | 'remote'; ecosystem?: 'npm' | 'pypi' | 'docker'; pinned: boolean };
  /** Scheme and host of a remote endpoint. */
  url?: string;
  envKeys: string[];
  headerKeys: string[];
  /** Configuration file that declares the server. */
  source: string;
}

export interface ToolInventory {
  tool: string;
  label: string;
  files: string[];
  mcpServers: InventoryServer[];
  /** Commands the tool runs without asking: hooks, status line, credential helpers. */
  autoCommands: { where: string; command: string; source: string }[];
  approvalBypass: string[];
  riskyPermissions: { entry: string; risk: string }[];
  instructionFiles: number;
  plugins: { name: string; version?: string }[];
  extensions: { id: string; version?: string }[];
  findings: InventoryFinding[];
}

export interface ProjectInventory {
  path: string;
  files: string[];
  mcpServers: InventoryServer[];
  findings: InventoryFinding[];
}

export interface Inventory {
  tools: ToolInventory[];
  projects: ProjectInventory[];
}

const MAX_FILE_BYTES = 4 * 1024 * 1024;
const MAX_GLOB_FILES = 400;
const MAX_PROJECTS = 40;

const PROJECT_FILES = [
  '.mcp.json',
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  '.gemini/settings.json',
  'CLAUDE.md',
  'AGENTS.md',
  'GEMINI.md',
  '.cursorrules',
];

const TOOL_LABELS = new Map<string, string>(
  (targets.targets as { id: string; displayName: string }[]).map((t) => [t.id, t.displayName]),
);

async function readText(path: string): Promise<string | null> {
  let handle;
  try {
    // One handle for the check and the read, so the file that is read is the file that was checked.
    handle = await open(path, 'r');
    const info = await handle.stat();
    if (!info.isFile() || info.size > MAX_FILE_BYTES) return null;
    return await handle.readFile('utf8');
  } catch {
    return null;
  } finally {
    await handle?.close();
  }
}

async function walkFiles(dir: string, out: string[], depth = 0): Promise<void> {
  if (depth > 6 || out.length >= MAX_GLOB_FILES) return;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (out.length >= MAX_GLOB_FILES) return;
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) await walkFiles(path, out, depth + 1);
    else if (entry.isFile()) out.push(path);
  }
}

/** Files a catalogue entry names: the file itself, or everything under the directory before `**`. */
async function expand(pattern: string, home: string): Promise<string[]> {
  const absolute = pattern.startsWith('~/') ? join(home, pattern.slice(2)) : pattern;
  const star = absolute.indexOf('/**');
  if (star === -1) return [absolute];
  const files: string[] = [];
  await walkFiles(absolute.slice(0, star), files);
  return files;
}

function toFinding(finding: AgentRuleFinding, fallbackPath: string): InventoryFinding {
  return {
    ruleId: finding.ruleId,
    severity: finding.severity,
    title: displayText(finding.title, 160),
    path: finding.location?.path ?? fallbackPath,
    ...(finding.location?.startLine !== undefined ? { line: finding.location.startLine } : {}),
  };
}

/** A server summary with every field passed through the display mask (URLs lose key-like path segments). */
function safeServer(server: McpServerSummary, source: string): InventoryServer {
  const pkg = server.package;
  return {
    name: displayName(server.name),
    transport: server.transport,
    ...(server.command !== undefined ? { command: displayName(server.command, 40) } : {}),
    // The package spec itself is not kept: it is read out of the launch arguments, where a value can sit
    // in the place of a name.
    ...(pkg
      ? {
          package: {
            source: pkg.source,
            ...(pkg.ecosystem ? { ecosystem: pkg.ecosystem } : {}),
            pinned: pkg.pinned,
          },
        }
      : {}),
    ...(server.url !== undefined ? { url: displayHost(server.url) } : {}),
    envKeys: server.envKeys.map((key) => displayName(key, 60)),
    headerKeys: server.headerKeys.map((key) => displayName(key, 60)),
    source,
  };
}

/**
 * A fixed sentence for a setting that switches approval prompts off. The description that comes from the
 * rules names the profile or file it was found in; names are not repeated here, only known setting values.
 */
function bypassText(text: string): string {
  const where = /^\s*profile\b/i.test(text) ? ' (in a profile)' : '';
  if (text.includes('"bypassPermissions"')) return `defaultMode "bypassPermissions"${where}`;
  if (text.includes('"never"') && text.includes('"danger-full-access"')) {
    return `approval_policy "never" with sandbox_mode "danger-full-access"${where}`;
  }
  if (text.includes('"never"')) return `approval_policy "never"${where}`;
  if (text.includes('"danger-full-access"')) return `sandbox_mode "danger-full-access"${where}`;
  return `approval prompts are switched off${where}`;
}

interface Sink {
  files: string[];
  mcpServers: InventoryServer[];
  findings: InventoryFinding[];
  autoCommands?: ToolInventory['autoCommands'];
  approvalBypass?: string[];
  riskyPermissions?: ToolInventory['riskyPermissions'];
  instructionFiles?: number;
}

/** Runs every rule that applies to one configuration file and adds the results to `sink`. */
function inspect(shownPath: string, text: string, scope: ConfigScope, sink: Sink, home: string): void {
  let recognized = false;

  const settings = agentSettingsKind(shownPath, scope);
  if (settings) {
    recognized = true;
    for (const f of checkAgentSettings(settings, shownPath, text, { scope }))
      sink.findings.push(toFinding(f, shownPath));
    const facts = agentSecurityFacts(settings, text);
    if (facts) {
      sink.approvalBypass?.push(...facts.approvalBypass.map(bypassText));
      for (const rule of facts.allow) {
        if (rule.risk)
          sink.riskyPermissions?.push({ entry: describePermission(rule.entry), risk: rule.risk });
      }
      for (const c of facts.commands) {
        sink.autoCommands?.push({
          where: displayName(c.where, 60),
          // The program and the files it is given, never the command line: hooks carry tokens and passwords.
          command: describeCommand(analyzeCommand(c.command, null, home), home, { scripts: true }),
          source: shownPath,
        });
      }
    }
  }

  const mcp = mcpConfigKind(shownPath, scope);
  if (mcp) {
    recognized = true;
    for (const f of checkMcpConfig(mcp, shownPath, text, { scope }))
      sink.findings.push(toFinding(f, shownPath));
    for (const server of mcpServerSummaries(mcp, text) ?? [])
      sink.mcpServers.push(safeServer(server, shownPath));
  }

  const instruction = instructionFileKind(shownPath, scope);
  if (instruction) {
    recognized = true;
    if (sink.instructionFiles !== undefined) sink.instructionFiles++;
    if (instruction.unicode || instruction.comments) {
      for (const f of checkInstructionFile(shownPath, text, instruction, {
        ...HIDDEN_TEXT_DEFAULTS,
        scope,
      })) {
        sink.findings.push(toFinding(f, shownPath));
      }
    }
  }

  if (recognized && !sink.files.includes(shownPath)) sink.files.push(shownPath);
}

async function readJson(path: string): Promise<unknown> {
  const text = await readText(path);
  if (text === null) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

async function claudePlugins(home: string): Promise<{ name: string; version?: string }[]> {
  const data = await readJson(join(home, '.claude/plugins/installed_plugins.json'));
  const plugins = (data as { plugins?: Record<string, { version?: unknown }[]> } | null)?.plugins;
  if (!plugins || typeof plugins !== 'object') return [];
  return Object.entries(plugins).map(([name, installs]) => {
    const version = Array.isArray(installs) ? installs[0]?.version : undefined;
    return {
      name: displayName(name),
      ...(typeof version === 'string' ? { version: displayName(version, 40) } : {}),
    };
  });
}

async function editorExtensions(dir: string): Promise<{ id: string; version?: string }[]> {
  const data = await readJson(join(dir, 'extensions.json'));
  if (!Array.isArray(data)) return [];
  const out: { id: string; version?: string }[] = [];
  for (const item of data as { identifier?: { id?: unknown }; version?: unknown }[]) {
    const id = item.identifier?.id;
    if (typeof id !== 'string') continue;
    out.push({
      id: displayName(id),
      ...(typeof item.version === 'string' ? { version: displayName(item.version, 40) } : {}),
    });
  }
  return out;
}

function emptyTool(tool: string): ToolInventory {
  return {
    tool,
    label: TOOL_LABELS.get(tool) ?? tool,
    files: [],
    mcpServers: [],
    autoCommands: [],
    approvalBypass: [],
    riskyPermissions: [],
    instructionFiles: 0,
    plugins: [],
    extensions: [],
    findings: [],
  };
}

function hasContent(tool: ToolInventory): boolean {
  return tool.files.length > 0 || tool.plugins.length > 0 || tool.extensions.length > 0;
}

/** Reads the home-level agent configuration and the agent files of `projects` (absolute directories). */
export async function takeInventory(home: string, projects: readonly string[]): Promise<Inventory> {
  const tools = new Map<string, ToolInventory>();
  const toolOf = (id: string): ToolInventory => {
    let tool = tools.get(id);
    if (!tool) {
      tool = emptyTool(id);
      tools.set(id, tool);
    }
    return tool;
  };

  const seen = new Set<string>();
  for (const entry of HOME_CONFIG_FILES) {
    for (const path of await expand(entry.path, home)) {
      if (seen.has(path)) continue;
      seen.add(path);
      const text = await readText(path);
      if (text === null) continue;
      inspect(toHomePath(path, home), text, 'user', toolOf(entry.tool), home);
    }
  }

  toolOf('claude-code').plugins = await claudePlugins(home);
  toolOf('cursor').extensions = await editorExtensions(join(home, '.cursor/extensions'));
  toolOf('vscode').extensions = await editorExtensions(join(home, '.vscode/extensions'));
  toolOf('windsurf').extensions = await editorExtensions(join(home, '.windsurf/extensions'));

  const projectResults: ProjectInventory[] = [];
  for (const project of projects.slice(0, MAX_PROJECTS)) {
    const sink: Sink = { files: [], mcpServers: [], findings: [] };
    for (const relative of PROJECT_FILES) {
      const text = await readText(join(project, relative));
      if (text !== null) inspect(relative, text, 'project', sink, home);
    }
    if (sink.files.length > 0) {
      projectResults.push({
        path: toHomePath(project, home),
        files: sink.files,
        mcpServers: sink.mcpServers,
        findings: sink.findings,
      });
    }
  }

  return { tools: [...tools.values()].filter(hasContent), projects: projectResults };
}
