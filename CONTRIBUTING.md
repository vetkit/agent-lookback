# Contributing

Thanks for helping improve `agent-lookback`. Please report security issues privately as described in
[SECURITY.md](SECURITY.md), not in public issues. That includes any way a secret value reaches the output.

## How this repository works

`agent-lookback` is developed inside vetkit's monorepo and exported here with every release. This repository
holds the complete source of the published package, its tests and its release pipeline:

- `src/`: the command. `sessions/` reads the Claude Code and Codex logs, `secrets.ts` finds and masks
  credentials, `shell.ts` reads command lines, `describe.ts` decides what of a command may be shown,
  `analyze.ts` turns events into findings, `inventory.ts` reads agent configuration, `report/` prints.
- `vendor/`: generated, read-only code and data from vetkit's internal rule package: the checks for agent
  settings, MCP configuration and instruction files, the shell command parsers, and the lists of sensitive
  paths and known hosts. It contains only what `src/` imports, the same code that ships in the npm package. Do
  not edit it by hand; changes are made in the monorepo and exported.
- `src/**/*.spec.ts`: the tests. `cli.spec.ts` runs the command end to end against a throwaway home directory
  and checks every output format for planted credentials. `offline.spec.ts` fails if a source file starts to
  use a network, process or dynamic code API.

Pull requests are welcome. A maintainer ports accepted changes to the monorepo, and they come back here with the
next export, credited to you in the changelog.

## Two rules for changes

1. **Nothing from a command line is shown unless it is checked against something fixed.** Program names come
   from a list, file paths must match a sensitive path class, hosts must look like host names. If you add
   something to the report, say in the pull request which fixed thing it is checked against.
2. **Test values are assembled at run time** (see `src/test-values.ts`). Do not write key-shaped literals into
   the repository, not even fake ones: secret scanners cannot tell.

## Development

Requires Node.js 22.12 or newer for the toolchain (the published command runs on Node.js 20.3+).

```sh
npm ci
npm run typecheck
npm run lint
npm test
npm run build
npm run smoke
```

The smoke test runs the built command against an empty directory. To try it on your own machine:

```sh
node dist/bin.js
```

## Releases

Releases are cut by pushing a `vX.Y.Z` tag that matches `package.json`. The
[release workflow](.github/workflows/release.yml) runs the checks and stages the version on npm with
[trusted publishing](https://docs.npmjs.com/trusted-publishers): no npm token is stored, and every version carries
a provenance statement that links it to the commit and workflow run that built it. The workflow can only stage a
release; a maintainer approves it on npmjs.com with two-factor authentication before it is published. Verify a
version with:

```sh
npm view agent-lookback dist.attestations
npm audit signatures
```
