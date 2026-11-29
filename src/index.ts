/**
 * Programmatic entry: `run()` produces the same report the command prints. Everything is read from local
 * files; this package opens no network connection.
 */
export { Analyzer, type SessionFindings } from './analyze.js';
export { type Inventory, takeInventory } from './inventory.js';
export { type LookbackOptions, run } from './run.js';
export { computeTotals, type Report, type Totals } from './report/model.js';
export { findSecrets, maskForDisplay, type SecretMatch } from './secrets.js';
export { TOOL_NAME, VERSION } from './version.js';
