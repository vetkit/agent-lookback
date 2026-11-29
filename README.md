# agent-lookback

See which secrets your AI coding agents have read, where they went, and what is installed for them.

```sh
npx agent-lookback
```

No account, no configuration, no network access. It reads the session logs that Claude Code and Codex already
keep on your machine and the configuration of the coding agents installed there, and prints a short report in
a few seconds.

[![npm](https://img.shields.io/npm/v/agent-lookback.svg)](https://www.npmjs.com/package/agent-lookback)
[![CI](https://github.com/vetkit/agent-lookback/actions/workflows/ci.yml/badge.svg)](https://github.com/vetkit/agent-lookback/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js 20.3+](https://img.shields.io/badge/node-20.3%2B-brightgreen.svg)](package.json)

![The report: four numbers, the secrets an agent saw, what was sent over the network, the sensitive files that were opened, and what to do](https://raw.githubusercontent.com/vetkit/agent-lookback/main/assets/report.svg)

## Why

When an agent runs `cat .env`, the contents become part of the conversation. They are sent to the model
provider and stay in plain text in a log file in your home directory. Most people never look at those logs.
This tool looks for you and answers four questions:

1. **Which secrets has an agent seen?** API keys, tokens, private keys and secret environment values that
   appeared in tool output, in commands, in files the agent wrote, or in text you pasted.
2. **Which sensitive files were opened?** `.env` files, SSH keys, cloud credentials, shell history, browser
   data and the like.
3. **Did a secret travel?** Network commands (`curl`, `scp`, `ssh`, `nc`) that contained a secret or were
   handed a sensitive file, and the hosts they named. Paste, tunnel and webhook services are marked.
4. **What is set up for your agents?** Every MCP server, hook and other command that runs on its own, plugin,
   editor extension and permission setting across about 20 coding agents, with the risky ones marked:
   packages downloaded without a fixed version, credentials written into configuration files, approval prompts
   switched off, hidden text in instruction files.

## Use

```sh
npx agent-lookback              # the short report
npx agent-lookback --details    # every finding with where it came from, the setup of every tool
npx agent-lookback --share      # a card with counts only, safe to post
npx agent-lookback --json       # everything, for scripts
```

Or install it: `npm install -g agent-lookback`. It needs Node.js 20.3 or newer and has no dependencies.

The default report is the whole picture in about forty lines: the numbers, the few findings that matter
most, and what to do. In a terminal it is in colour (red: act, yellow: look, green: clear).

<details>
<summary>The report as text</summary>

```
agent-lookback 0.1.0

Read 1 Claude Code and 1 Codex sessions on 20 Nov (5 KB).
Everything stayed on this machine.

  4  secrets were seen by an agent   4 high severity
  2  sensitive files were opened
  2  commands sent a secret or a sensitive file out
  9  MCP servers, auto-run commands and plugins set up   4 to review

Secrets an agent saw
  high    Stripe live key    2×  20 Nov  sent to api.stripe.com
  high    OpenAI API key     1×  20 Nov  printed by cat ~/code/shop/.env
  high    Anthropic API key  1×  20 Nov  in a long tool output
  high    Private key        1×  20 Nov  printed by cat ~/.ssh/id_ed25519

Sent over the network
  to uploads.example.org  20 Nov
    carried ~/code/shop/.env
  to api.stripe.com  20 Nov
    carried Stripe live key

Sensitive files opened
  3×  ~/code/shop/.env   project secret file
  1×  ~/.ssh/id_ed25519  SSH private key

Also
  1 remote script piped straight into a shell, 1 package install.

Worth a look in your setup
  ! Claude Code: approval prompts are off
  ! Claude Code: the MCP server files downloads a package with no fixed
    version at every start
  ! Claude Code: 1 allow rule lets the shell or the network run without asking
  ! Cursor: the MCP server search downloads a package with no fixed version at
    every start

What to do
  1. Rotate the 4 high-severity secrets. They are in plain text in the session
     logs and were sent to the model provider.
  2. Turn approval prompts back on, except in throwaway environments.
  3. Keep credentials out of reach: a secret manager or the keychain instead
     of .env files and dotfiles.

Run agent-lookback --details for every finding, --share for a card you can
post, --json for the data.
```

</details>

`--share` prints only counts:

```
╭─ What my coding agents touched ────────╮
│                                        │
│  2  agent sessions read                │
│  4  secrets seen by an agent (4 high)  │
│  2  sensitive files opened             │
│  2  commands sent a secret out         │
│  6  MCP servers installed              │
│  2  commands that run on their own     │
│                                        │
╰─────────────────── npx agent-lookback ─╯
```

### Options

```
--days <n>        only look at the last n days (default: everything still on disk)
--agent <list>    session logs to read: claude-code, codex (default: both)
--no-sessions     skip the session logs, only list what is set up
--no-inventory    skip the setup list, only read the session logs
--details         every finding with its sources, the setup of every tool, the limits
--share           print a short summary with no paths, names or hosts
--json            print the full report as JSON
--fail-on <lvl>   exit with code 1 when something is found. high: a high-severity
                  secret or setup finding. any: anything the report lists
--home <dir>      inspect another home directory
--no-color        plain text
-v, --version     print the version
-h, --help        print the help
```

Colour follows `NO_COLOR` and `FORCE_COLOR`. On a terminal without UTF-8 the report is drawn in plain ASCII.
While the logs are read, one progress line is redrawn in place on standard error; it never mixes into the
output. Exit codes: 0 on success, 1 when `--fail-on` matched, 2 for a wrong argument.

## What it reads

| What                     | Where                                                                                                                                                                               |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude Code session logs | `~/.claude/projects/**/*.jsonl` and the long tool outputs saved next to them (or `CLAUDE_CONFIG_DIR`)                                                                               |
| Codex session logs       | `~/.codex/sessions/**`, `~/.codex/archived_sessions/**` (or `CODEX_HOME`)                                                                                                           |
| Agent configuration      | Settings, MCP configuration and instruction files of Claude Code, Claude Desktop, Codex, Cursor, Windsurf, VS Code, Gemini CLI, Copilot CLI, OpenCode, Amp, Cline, Crush and others |
| Project agent files      | `.mcp.json`, `.claude/settings.json`, `CLAUDE.md`, `AGENTS.md` and similar, in the projects your sessions ran in                                                                    |

Project files are read from the directories your sessions ran in, wherever they are. It never reads the
sensitive files themselves. A file such as `~/.ssh/id_ed25519` appears in the report because a session log
shows an agent opening it.

## What it does with secrets

Nothing leaves your machine. The package has no runtime dependencies and uses no network, child process or
dynamic code API; a test in this repository fails if that changes, for the command's own source and for the
rule code bundled with it.

Secret values are never printed and never written anywhere. Each one is replaced by a type (`GitHub token`)
and a random ten-character id, so you can tell two secrets of a report apart. The id is not derived from the
value: nobody holding a report can test guesses against it, and the same secret gets a different id in the
next run.

**Command lines are never shown.** A command can carry a credential in more shapes than any list of patterns
covers, and reading a command line is guesswork: an argument can look like a path, a value can sit where a
program name is expected. So the report shows three things from a command, each checked against something
fixed: the program of each step when it is on a list of well-known programs (anything else is `‹command›`),
files of a sensitive class that the step prints or sends, and hosts that look like host names. Example:
`cat ~/code/shop/.env; curl → api.stripe.com`. Arguments, flags, quoted strings, here-documents, other paths
and unknown program names are left out, whatever they contain. Hook commands and permission rules in the setup
list are reduced the same way, and URLs are reduced to scheme and host.

What remains from your files is name-like: paths of sensitive files and configuration files, hosts, the names
of servers, plugins and tools. Names are shown only when they look like names; all of it passes a mask that
replaces detected secrets with `‹kind›` and blanks credential-shaped values and long random strings. Invisible
and control characters are removed and line breaks become spaces, so nothing in a log can act on your terminal
or forge a line of the report. The tests plant credentials in logs, hook commands and MCP URLs, including
forms no detector counts, and check every output format for the values and for fragments of them.

## Questions

**How do I see what Claude Code or Codex read on my machine?**
Run `npx agent-lookback`. It reads the transcripts the agents keep (`~/.claude/projects`, `~/.codex/sessions`)
and lists the secrets that appeared in them and the sensitive files that were opened. `--details` shows where
each one came from.

**Does an agent send my `.env` file to the model?**
If the agent reads the file or prints it with a command, its contents are part of the conversation, and the
conversation is what is sent to the model provider. The agent does not need to do anything unusual for that.
This tool tells you which secrets ended up there, so you know what to rotate.

**Does agent-lookback upload anything?**
No. It opens no network connection and has no telemetry. The source is short enough to read, and a test fails
the build if a network or process API is ever used.

**Why is the number of secrets higher than I expected?**
A realistic sample looks exactly like a live key. Values seen only in test, fixture or example files, on
fetched web pages, test-mode keys and expired tokens are not counted (`--details` says how many were left out,
`--json` lists them). Everything else is counted, so check where each one came from before rotating.

**Does it work with Cursor, Gemini CLI, Copilot or Windsurf?**
Their MCP servers, extensions and settings are in the setup list. Their session history is not read yet: the
history part covers Claude Code and Codex.

**Can it stop an agent from reading a file?**
No. It looks back at what happened. To stop things, use the agent's own permission rules or a sandbox; the
report tells you what those rules need to cover.

**How do I get rid of what is in the logs?**
Rotate the secrets first: a secret that was sent to a model provider is not unsent by deleting a file. Then
delete transcripts you no longer need from `~/.claude/projects` and `~/.codex/sessions`. Claude Code removes
its own after 30 days by default (`cleanupPeriodDays` in its settings).

## Limits

- **Session logs are read for Claude Code and Codex only.** Other agents are covered by the setup list, not by
  the history. Codex logs from before 2025 use an older format and are not read.
- **Only what is still on disk.** Claude Code removes transcripts after 30 days by default
  (`cleanupPeriodDays`).
- **Only what the logs record.** A child process, an MCP server or an extension acting on its own leaves no
  trace in a transcript. Seeing that needs a monitor at the operating system level.
- **A realistic sample looks like a live key.** See the question above.
- **Shell commands are read as text.** `cat .env`, `sudo -u app cat .env`, `cd api && cat .env` and
  `bash -c "cat .env"` count as opening the file; a script that opens it internally does not. A secret is tied
  to a host only when both are in the same simple command, and a file counts as sent when it is handed to
  `curl`, `scp` or `rsync`, or piped into `nc`. Other clients (`aws`, `gh`, `docker push`) are not followed.
  A host is named only when the command leaves no doubt which word it is; otherwise the command is counted
  and the host is not named.
- **Names are shown as written.** Paths (sensitive files, configuration files, project directories), hosts,
  and the names of servers, plugins, extensions, tools and variables come from your machine and are shown
  when they look like names. A credential used as one of those (a directory called after a token) is beyond
  what the tool can know, unless it has a known format or looks like a long random string. Package names are
  not shown at all, only counts per registry.
- **Size caps.** One tool result is searched up to 32 MB; the steps of a command are read from its first 64 KB.
- Built and tested on macOS. The session logs and home-directory configuration use the same paths on Linux,
  but Linux and Windows are untested.

## Contributing and security

Bug reports and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). If the tool prints a secret
value, opens a connection or reads something it should not, report it privately as described in
[SECURITY.md](SECURITY.md).

## License

MIT. Built by [vetkit](https://vetkit.dev).
