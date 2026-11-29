// Inlined by tsdown `define` at build time; undefined in tests and development.
declare const __AGENT_LOOKBACK_VERSION__: string | undefined;

export const VERSION: string =
  typeof __AGENT_LOOKBACK_VERSION__ === 'string' ? __AGENT_LOOKBACK_VERSION__ : '0.0.0-dev';

/** The command name printed in help and hints. One place, so a rename is one edit. */
export const TOOL_NAME = 'agent-lookback';
