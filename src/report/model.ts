import { type SessionFindings } from '../analyze.js';
import { type Inventory } from '../inventory.js';

export interface Totals {
  /** Distinct secrets of medium or high severity that entered an agent's context. */
  secrets: number;
  highSecrets: number;
  /** Test keys, expired tokens and identifiers: listed, not counted in `secrets`. */
  lowSecrets: number;
  /** Values seen only in test, fixture or example files: listed apart, not counted in `secrets`. */
  testDataSecrets: number;
  sensitiveFiles: number;
  /** Network commands that contained a secret or named a sensitive file. */
  networkCommands: number;
  remoteScripts: number;
  packageInstalls: number;
  configChanges: number;
  mcpServers: number;
  autoCommands: number;
  plugins: number;
  extensions: number;
  /** Configuration findings rated high or critical. */
  findingsHigh: number;
  findingsOther: number;
}

export interface Report {
  tool: string;
  version: string;
  generatedAt: string;
  scanned: {
    files: number;
    bytes: number;
    /** Session files that could not be read (no permission, removed while reading). */
    unreadable: number;
    /** `null` when every log on disk was read. */
    sinceDays: number | null;
    durationMs: number;
  };
  /** `null` when session logs were not read (`--no-sessions`). */
  sessions: SessionFindings | null;
  /** `null` when the inventory was skipped (`--no-inventory`). */
  inventory: Inventory | null;
  totals: Totals;
}

export function computeTotals(sessions: SessionFindings | null, inventory: Inventory | null): Totals {
  const secrets = sessions?.secrets ?? [];
  const tools = inventory?.tools ?? [];
  const projects = inventory?.projects ?? [];
  const findings = [...tools.flatMap((t) => t.findings), ...projects.flatMap((p) => p.findings)];
  const high = findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length;
  return {
    secrets: secrets.filter((s) => s.severity !== 'low' && !s.likelyTestData).length,
    highSecrets: secrets.filter((s) => s.severity === 'high' && !s.likelyTestData).length,
    lowSecrets: secrets.filter((s) => s.severity === 'low').length,
    testDataSecrets: secrets.filter((s) => s.severity !== 'low' && s.likelyTestData).length,
    sensitiveFiles: sessions?.sensitiveFiles.length ?? 0,
    networkCommands: sessions?.counts.networkCommands ?? 0,
    remoteScripts: sessions?.counts.remoteScripts ?? 0,
    packageInstalls: sessions?.installs.total ?? 0,
    configChanges: sessions?.configChanges.length ?? 0,
    mcpServers:
      tools.reduce((n, t) => n + t.mcpServers.length, 0) +
      projects.reduce((n, p) => n + p.mcpServers.length, 0),
    autoCommands: tools.reduce((n, t) => n + t.autoCommands.length, 0),
    plugins: tools.reduce((n, t) => n + t.plugins.length, 0),
    extensions: tools.reduce((n, t) => n + t.extensions.length, 0),
    findingsHigh: high,
    findingsOther: findings.length - high,
  };
}
