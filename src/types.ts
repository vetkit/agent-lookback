/** Agents whose session logs are read. The inventory covers more tools (see `inventory.ts`). */
export type AgentId = 'claude-code' | 'codex';

export const AGENT_LABELS: Record<AgentId, string> = { 'claude-code': 'Claude Code', codex: 'Codex' };

export type ToolKind = 'shell' | 'read' | 'write' | 'fetch' | 'search' | 'mcp' | 'other';

interface EventBase {
  /** Epoch milliseconds, when the log line carries a timestamp. */
  at: number | null;
  /** Working directory of the session at that point (absolute), when known. */
  project: string | null;
  sessionId: string;
}

/** A tool call the agent made. `text` is everything the agent wrote into the call (searched for secrets). */
export interface CallEvent extends EventBase {
  type: 'call';
  id: string;
  tool: string;
  kind: ToolKind;
  command?: string;
  filePath?: string;
  url?: string;
  mcpServer?: string;
  text: string;
}

/** What came back from a tool call and entered the conversation. */
export interface ResultEvent extends EventBase {
  type: 'result';
  id: string;
  text: string;
}

/** Text the person typed or pasted. */
export interface UserEvent extends EventBase {
  type: 'user';
  text: string;
}

export type SessionEvent = CallEvent | ResultEvent | UserEvent;

/** Turns one log line into events. Parsers keep per-file state (working directory, session id). */
export interface SessionParser {
  feed(line: string): SessionEvent[];
}

export type Severity = 'high' | 'medium' | 'low';
