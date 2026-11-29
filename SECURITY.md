# Security

## Reporting a problem

Email contact@vetkit.dev. Please do not open a public issue for a vulnerability. You will get an answer
within three working days.

A report is especially welcome when the tool:

- prints, stores or transmits a secret value in any output format;
- opens a network connection, starts a process or evaluates code;
- reads a file outside the session logs and agent configuration listed in the README.

## What the tool does and does not do

- It reads files under the home directory you point it at, and agent files in the project directories the
  sessions ran in. It writes only to standard output (progress and warnings go to standard error).
- It has no runtime dependencies. The published package is one bundle built from this source.
- It uses no network, child process or dynamic code API. `src/offline.spec.ts` fails the build if the
  command's source or the bundled rule code starts to.
- Secret values are reduced inside `src/secrets.ts` to a type and ten characters of a keyed hash (HMAC-SHA-256).
  The key is random, lives only in the running process and is never output, so a fingerprint cannot be used
  to test guesses.
- Command lines are never output. `src/describe.ts` shows three things from a command, each checked against
  something fixed: program names that are on a built-in list of well-known programs, file paths that match a
  sensitive path class, and hosts. Everything else in a command is dropped. This covers commands in session
  logs, hook and status-line commands, and permission rules (reduced to the tool and a known program). The
  first program of a configured hook may be shown as a script path.
- URLs are reduced to scheme and host, and to nothing when it is unclear where the host is (credentials with
  an unencoded `/`, `?`, `#` or `@`, or an `@` in the path). A host is shown only when it is a dotted name, an
  IPv4 address or `localhost`. For programs that take the host as an argument (`ssh`, `nc`, `scp`), the host is
  named only when every option before it is one the tool knows; otherwise the command is counted without a
  host name. MCP package specs, installed package names and the messages of configuration findings are not
  output; descriptions of switched-off approval prompts are fixed sentences.
- Names from the inputs (servers, plugins, extensions, packages, tools, variable names, hosts) are output only
  when they consist of letters, digits and a few separators and the mask leaves them unchanged.
- Every string of the finished report passes `maskForDisplay` in `src/run.ts`, whatever produced it. It removes
  invisible and control characters and turns line breaks into spaces first, then replaces detected secrets and
  blanks credential-shaped values and long random strings.
- `src/cli.spec.ts` plants credentials in session logs, saved tool output, hook commands and MCP URLs,
  including forms no detector counts, and checks the terminal, `--details`, `--json` and `--share` output for the
  values and for fragments of them. `src/analyze.spec.ts` does the same for command lines in which a value
  sits where a file or a program is expected.

Known limit: names are shown as written. That means paths (sensitive files, configuration files, project
directories and the directories above them), hosts, and the names and versions of servers, plugins,
extensions, tools, hook events and variables. A credential used as one of those, in a format the detectors do
not know and without the look of a long random string, would be shown. Please report any other way a value
reaches the output.

## Scope of the findings

The report describes what session logs and configuration files show. It is not proof that a credential was
misused, and an empty report is not proof that nothing happened: see "Limits" in the README.
