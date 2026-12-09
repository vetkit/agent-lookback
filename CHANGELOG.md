# Changelog

All notable changes to `agent-lookback` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.1] - 2026-12-09

### Changed

- Published by the repository's release workflow with npm provenance, so the package on npm can be traced to
  the commit it was built from (`npm audit signatures`). The command itself is unchanged.

## [0.1.0] - 2026-11-29

First release.

### Added

- Reads Claude Code and Codex session logs and reports the secrets that entered an agent's context (as a
  type and a random id), the sensitive files agents opened, and the network commands that carried
  a secret or a sensitive file.
- Lists what is set up for coding agents on the machine: MCP servers, commands that run on their own,
  plugins, editor extensions and permission settings, with the risky ones marked.
- A short coloured report by default, `--details` for everything, `--json` for the data and `--share` for a
  card with counts only.
- No network access, no account, no runtime dependencies.

[Unreleased]: https://github.com/vetkit/agent-lookback/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/vetkit/agent-lookback/releases/tag/v0.1.1
[0.1.0]: https://github.com/vetkit/agent-lookback/releases/tag/v0.1.0
