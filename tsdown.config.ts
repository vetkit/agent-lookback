import { readFileSync } from 'node:fs';

import { defineConfig } from 'tsdown';

const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as {
  version: string;
};

// The published package is self-contained and has no runtime dependencies: the generated vendor module
// and its data files are bundled.
export default defineConfig({
  entry: ['src/index.ts', 'src/bin.ts'],
  format: 'esm',
  platform: 'node',
  target: 'node20',
  outDir: 'dist',
  clean: true,
  sourcemap: false,
  outputOptions: { comments: { legal: true, annotation: true, jsdoc: false } },
  fixedExtension: false,
  dts: { sourcemap: false },
  define: { __AGENT_LOOKBACK_VERSION__: JSON.stringify(pkg.version) },
  deps: {
    alwaysBundle: [/^#(?:vendor|rulepack)\//],
    onlyBundle: [],
    dts: { alwaysBundle: [/^#(?:vendor|rulepack)\//] },
  },
});
