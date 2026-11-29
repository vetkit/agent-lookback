import { randomBytes } from 'node:crypto';

import { isPlaceholderValue } from '#vendor/agent-rules';

import { type Severity } from './types.js';

/**
 * Finds credentials in free text (tool output, commands, pasted prompts). Values never leave this module: a
 * match is reported as a kind, a severity and a random id, so the same secret seen in two places counts once
 * and nothing printed can be used to recover it.
 *
 * Two jobs with different bars:
 * - `findSecrets` counts. It reports only what is very likely a credential, so the numbers mean something.
 * - `maskForDisplay` hides. It also blanks anything that merely could be a credential (a `--password` value,
 *   a header, a long random token), because a string shown to the user must never contain one.
 */

export interface SecretMatch {
  /** Stable machine id of the detector (`github-token`). */
  kind: string;
  /** Human label (`GitHub token`). May include a variable name, never a value. */
  label: string;
  severity: Severity;
  /** A random ten-character id that stands for this secret during one run. */
  fingerprint: string;
}

interface Detector {
  kind: string;
  label: string;
  severity: Severity;
  re: RegExp;
  /** Capture group holding the secret value (0 = whole match). */
  group?: number;
  /** Adjusts or rejects a raw match. Return `null` to drop it. */
  refine?: (value: string, match: RegExpExecArray) => { label?: string; severity?: Severity } | null;
}

/** Text is scanned in windows of this size, so one huge tool result costs time in proportion to its length. */
const WINDOW_CHARS = 1024 * 1024;
/** Windows overlap by this much, so a secret on a boundary is still seen whole in one of them. */
const OVERLAP_CHARS = 16 * 1024;
/** Nothing past this is scanned (a single tool result this large is a binary dump). */
export const MAX_SCAN_CHARS = 32 * WINDOW_CHARS;

const COMMON_PASSWORDS = new Set([
  'password',
  'passwd',
  'pass',
  'postgres',
  'root',
  'admin',
  'test',
  'secret',
  'example',
  'changeme',
  'user',
  'mysql',
  'guest',
  'docker',
  'localdev',
  'dev',
  'prisma',
  'supabase',
  'your-super-secret-and-long-postgres-password',
]);

const FAKE_WORDS =
  /example|placeholder|dummy|fake|sample|redacted|your[_-]|xxxxx|\*\*\*\*|<[^<>]{0,80}>|\.\.\./i;

/** Shannon entropy in bits per character. */
export function entropy(value: string): number {
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** True for values that are clearly filler: repeated characters, counting runs, documentation samples. */
export function looksFake(value: string): boolean {
  if (FAKE_WORDS.test(value)) return true;
  if (isPlaceholderValue(value)) return true;
  if (new Set(value).size < 6) return true;
  if (/0123456789|1234567890|abcdefghij/i.test(value)) return true;
  return false;
}

/** Random-looking: digits and both letter cases, or high entropy. Rules out words joined by dashes. */
function looksRandom(value: string): boolean {
  return /\d/.test(value) && /[a-z]/.test(value) && (/[A-Z]/.test(value) || entropy(value) >= 3.6);
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const part = token.split('.')[1];
  if (!part) return null;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    return parsed !== null && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function refineJwt(value: string): { label?: string; severity?: Severity } | null {
  const payload = decodeJwtPayload(value);
  if (!payload) return null;
  const role = typeof payload.role === 'string' ? payload.role : '';
  // Supabase anon keys are meant to ship in the browser.
  if (payload.iss === 'supabase' || typeof payload.ref === 'string') {
    if (role === 'anon') return null;
    if (role === 'service_role') return { label: 'Supabase service role key', severity: 'high' };
  }
  const exp = typeof payload.exp === 'number' ? payload.exp * 1000 : null;
  if (exp !== null && exp < Date.now()) return { label: 'Expired JWT', severity: 'low' };
  return {};
}

const PUBLIC_NAME_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_)/;
const SECRET_NAME =
  /(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|API_?KEY|ACCESS_KEY|CREDENTIAL|AUTH_KEY|SIGNING_KEY|ENCRYPTION_KEY)/;
/** The name says the value describes a secret (where it is, what it is called) rather than being one. */
const DESCRIPTIVE_NAME_SUFFIX =
  /_(?:ID|NAME|PATH|FILE|DIR|URL|URI|HEADER|TTL|EXPIRY|EXPIRES|EXPIRES_IN|TYPE|PREFIX|LENGTH|ALGORITHM|ALG|VERSION|ENDPOINT|HOST|REGION|COOKIE|COOKIE_NAME|ENABLED|REQUIRED|FIELD|PARAM|KEY_NAME|HASH|SALT|STORAGE_KEY)$|(?:PASSWORD|TOKEN|SESSION|COOKIE)_KEY$/;

function refineAssignment(
  value: string,
  match: RegExpExecArray,
): { label?: string; severity?: Severity } | null {
  const name = (match[1] ?? '').toUpperCase();
  if (!SECRET_NAME.test(name) || PUBLIC_NAME_PREFIX.test(name) || DESCRIPTIVE_NAME_SUFFIX.test(name))
    return null;
  if (/[${}<>()[\]]/.test(value)) return null;
  if (/^(?:https?:\/\/|\.{0,2}\/|~\/|[A-Za-z]:\\)/.test(value) && !/:[^/@\s]+@/.test(value)) return null;
  if (/[.,:(]/.test(value) && !/:[^/@\s]+@/.test(value)) return null;
  if (value.length < 16 || entropy(value) < 3.5 || !/\d/.test(value) || !/[A-Za-z]/.test(value)) return null;
  return { label: `Secret in ${match[1] ?? 'a variable'}` };
}

/** Not preceded by a character that could be part of the same token: one candidate start per run of text. */
const START = '(?<![A-Za-z0-9_-])';
const END = '(?![A-Za-z0-9_-])';

/**
 * Order matters: a span claimed by an earlier detector is not reported again by a later, more general one
 * (an Anthropic key is also an `sk-…` string; a token inside `Authorization: Bearer …` is one secret).
 */
const DETECTORS: readonly Detector[] = [
  {
    kind: 'private-key',
    label: 'Private key',
    severity: 'high',
    re: /-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]{40,8000}?-----END[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----/g,
  },
  {
    kind: 'anthropic-key',
    label: 'Anthropic API key',
    severity: 'high',
    re: new RegExp(`${START}sk-ant-[A-Za-z0-9_-]{20,}${END}`, 'g'),
    refine: (value) => (looksRandom(value) ? {} : null),
  },
  {
    kind: 'openai-key',
    label: 'OpenAI API key',
    severity: 'high',
    re: new RegExp(`${START}sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}${END}`, 'g'),
    refine: (value) => (looksRandom(value) && /[A-Z]/.test(value) ? {} : null),
  },
  {
    kind: 'github-token',
    label: 'GitHub token',
    severity: 'high',
    re: new RegExp(`${START}(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})${END}`, 'g'),
  },
  {
    kind: 'gitlab-token',
    label: 'GitLab token',
    severity: 'high',
    re: new RegExp(`${START}glpat-[A-Za-z0-9_-]{20,}${END}`, 'g'),
  },
  {
    kind: 'slack-token',
    label: 'Slack token',
    severity: 'high',
    re: new RegExp(`${START}xox[abposr]-[A-Za-z0-9-]{10,}${END}`, 'g'),
  },
  {
    kind: 'slack-webhook',
    label: 'Slack webhook URL',
    severity: 'medium',
    re: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9/_-]{20,200}/g,
  },
  {
    kind: 'stripe-key',
    label: 'Stripe secret key',
    severity: 'high',
    re: new RegExp(`${START}(?:sk|rk)_(live|test)_[A-Za-z0-9]{16,}${END}`, 'g'),
    refine: (_value, match) =>
      match[1] === 'test' ? { label: 'Stripe test key', severity: 'low' } : { label: 'Stripe live key' },
  },
  {
    kind: 'aws-secret-key',
    label: 'AWS secret access key',
    severity: 'high',
    re: /aws_secret_access_key["'\s:=]{1,6}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    group: 1,
  },
  {
    // An identifier, not a secret on its own: it also appears in every presigned URL.
    kind: 'aws-access-key-id',
    label: 'AWS access key id',
    severity: 'low',
    re: /(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Z0-9])/g,
  },
  {
    kind: 'google-api-key',
    label: 'Google API key',
    severity: 'medium',
    re: new RegExp(`${START}AIza[0-9A-Za-z_-]{35}${END}`, 'g'),
  },
  {
    kind: 'npm-token',
    label: 'npm token',
    severity: 'high',
    re: new RegExp(`${START}npm_[A-Za-z0-9]{36}${END}`, 'g'),
  },
  {
    kind: 'sendgrid-key',
    label: 'SendGrid API key',
    severity: 'high',
    re: new RegExp(`${START}SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}${END}`, 'g'),
  },
  {
    kind: 'telegram-bot-token',
    label: 'Telegram bot token',
    severity: 'high',
    re: new RegExp(`(?<![0-9A-Za-z])\\d{8,10}:AA[A-Za-z0-9_-]{33}${END}`, 'g'),
  },
  {
    kind: 'huggingface-token',
    label: 'Hugging Face token',
    severity: 'high',
    re: new RegExp(`${START}hf_[A-Za-z0-9]{34,}${END}`, 'g'),
  },
  {
    kind: 'digitalocean-token',
    label: 'DigitalOcean token',
    severity: 'high',
    re: new RegExp(`${START}dop_v1_[a-f0-9]{64}${END}`, 'g'),
  },
  {
    kind: 'supabase-secret-key',
    label: 'Supabase secret key',
    severity: 'high',
    re: new RegExp(`${START}(?:sb_secret_[A-Za-z0-9_-]{20,}|sbp_[a-f0-9]{40})${END}`, 'g'),
  },
  {
    kind: 'vetkit-api-key',
    label: 'vetkit API key',
    severity: 'high',
    re: new RegExp(`${START}vk_(live|test)_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}${END}`, 'g'),
    refine: (_value, match) => (match[1] === 'test' ? { label: 'vetkit test key', severity: 'low' } : {}),
  },
  {
    kind: 'jwt',
    label: 'JSON Web Token',
    severity: 'medium',
    re: new RegExp(`${START}eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}${END}`, 'g'),
    refine: refineJwt,
  },
  {
    kind: 'url-password',
    label: 'Password in a URL',
    severity: 'medium',
    // The password runs to the last `@` of the authority, so one that contains `@` is taken whole.
    re: /(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{1,20}:\/\/([^\s:/@'"]{1,80}):([^\s/?#'"]{8,200})@([^\s/:?#'"@]{1,255})/gi,
    group: 2,
    refine: (value, match) => {
      const host = (match[3] ?? '').toLowerCase();
      if (/^(?:localhost|127\.0\.0\.1|db|postgres|mysql|redis|mongo|host|hostname)$/.test(host)) return null;
      if (value === match[1] || COMMON_PASSWORDS.has(value.toLowerCase()) || entropy(value) < 2.8)
        return null;
      return {};
    },
  },
  {
    kind: 'bearer-token',
    label: 'Bearer token',
    severity: 'medium',
    re: /\bBearer\s{1,4}([A-Za-z0-9._~+/=-]{32,400})(?![A-Za-z0-9._~+/=-])/g,
    group: 1,
    refine: (value) => (entropy(value) < 4 || !looksRandom(value) ? null : {}),
  },
  {
    kind: 'basic-auth',
    label: 'Basic auth credentials',
    severity: 'medium',
    re: /\bAuthorization["']?\s{0,4}[:=]\s{0,4}["']?Basic\s{1,4}([A-Za-z0-9+/]{16,400}={0,2})(?![A-Za-z0-9+/=])/gi,
    group: 1,
  },
  {
    kind: 'api-key-header',
    label: 'API key in a header',
    severity: 'medium',
    re: /\b(?:X-[A-Za-z-]{0,30})?(?:Api-?Key|Auth-?Token|Access-?Token)["']?\s{0,4}:\s{0,4}["']?([A-Za-z0-9._~+/=-]{20,400})(?![A-Za-z0-9._~+/=-])/gi,
    group: 1,
    refine: (value) => (looksRandom(value) ? {} : null),
  },
  {
    kind: 'url-token',
    label: 'Token in a URL',
    severity: 'medium',
    re: /[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|signature|sig|key)=([A-Za-z0-9._~+%-]{20,400})(?![A-Za-z0-9._~+%-])/gi,
    group: 1,
    refine: (value) => (looksRandom(value) ? {} : null),
  },
  {
    kind: 'env-secret',
    label: 'Secret in an environment value',
    severity: 'medium',
    // The shape of an env file or a shell assignment: an upper-case name, `=` without spaces, at the start of
    // a line (also behind the line numbers of `cat -n` and `grep -n`), after a shell separator or after
    // another word. Assignments in source code (`const token = …`) are hidden when shown but not counted.
    re: /(?:^[ \t]{0,40}(?:[\w./-]{1,200}:)?(?:\d{1,7}[:\t→-][ \t]?)?|[;&|][ \t]{0,4}|[ \t])(?:export[ \t]{1,4})?([A-Z][A-Z0-9_]{2,60})=["']?([^\s"'#;&|]{16,200})/gm,
    group: 2,
    refine: refineAssignment,
  },
];

/** One cheap test that rules out most text before the detectors run. Every quantifier is bounded. */
const QUICK_RE =
  /PRIVATE KEY|sk-|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|hooks\.slack\.com|_(?:live|test)_|aws_secret|AKIA|ASIA|AIza|npm_|SG\.|:AA|hf_|dop_v1_|sb_secret_|sbp_|eyJ|:\/\/[^\s/]{1,80}:[^\s/]{1,200}@|Bearer\s|Basic\s|[?&][A-Za-z_-]{1,20}=|(?:SECRET|TOKEN|PASSW|KEY|CREDENTIAL)[A-Za-z0-9_]{0,40}[ \t]{0,4}[=:]/i;

/**
 * The id each secret of this run is known by. It is random, not derived from the value: a hash of a secret,
 * however short or salted, is still something to test guesses against, and a random id is not. The same
 * secret keeps its id for the whole run, so a report can tell two secrets apart and show where one was seen
 * again. In the next run it gets another.
 */
const ids = new Map<string, string>();

export function fingerprint(value: string): string {
  let id = ids.get(value);
  if (id === undefined) {
    id = randomBytes(5).toString('hex');
    ids.set(value, id);
  }
  return id;
}

interface Span {
  start: number;
  end: number;
  match: SecretMatch;
}

function overlaps(claimed: Uint8Array, start: number, end: number): boolean {
  for (let i = start; i < end; i++) if (claimed[i] === 1) return true;
  return false;
}

function scanWindow(input: string): Span[] {
  if (!QUICK_RE.test(input)) return [];
  const spans: Span[] = [];
  /** One flag per character already claimed by a span, so the overlap check does not grow with the spans. */
  const claimed = new Uint8Array(input.length);
  for (const detector of DETECTORS) {
    detector.re.lastIndex = 0;
    for (let m = detector.re.exec(input); m; m = detector.re.exec(input)) {
      const group = detector.group ?? 0;
      const value = m[group];
      if (value === undefined) continue;
      const start = group === 0 ? m.index : m.index + m[0].lastIndexOf(value);
      const end = start + value.length;
      if (overlaps(claimed, start, end)) continue;
      if (detector.kind !== 'private-key' && looksFake(value)) continue;
      const refined = detector.refine ? detector.refine(value, m) : {};
      if (!refined) continue;
      claimed.fill(1, start, end);
      spans.push({
        start,
        end,
        match: {
          kind: detector.kind,
          label: refined.label ?? detector.label,
          severity: refined.severity ?? detector.severity,
          fingerprint: fingerprint(value),
        },
      });
    }
  }
  return spans;
}

/** Distinct secrets in `text` (by fingerprint). Long text is scanned in overlapping windows. */
export function findSecrets(text: string): SecretMatch[] {
  const seen = new Set<string>();
  const out: SecretMatch[] = [];
  const limit = Math.min(text.length, MAX_SCAN_CHARS);
  for (let offset = 0; offset < limit; offset += WINDOW_CHARS) {
    const whole = offset === 0 && text.length <= WINDOW_CHARS + OVERLAP_CHARS;
    const window = whole ? text : text.slice(offset, offset + WINDOW_CHARS + OVERLAP_CHARS);
    for (const span of scanWindow(window)) {
      if (seen.has(span.match.fingerprint)) continue;
      seen.add(span.match.fingerprint);
      out.push(span.match);
    }
    if (whole) break;
  }
  return out;
}

// ───────────────────────── display ─────────────────────────

const HIDDEN = '‹hidden›';

/**
 * The report never shows free text taken from commands: `analyze.ts` reduces a command to program names, file
 * paths and hosts. What is still shown from the inputs is short and name-like (paths, server and plugin names,
 * rule titles). `maskForDisplay` is the backstop for those strings: it blanks anything that is, or is shaped
 * like, a credential. Blanking too much is fine here; showing one is not.
 */
const DISPLAY_RULES: readonly { re: RegExp; replace: string }[] = [
  // A private key block that never closes: hide everything from the header on.
  { re: /-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*$/g, replace: `‹private-key›` },
  // scheme://anything@host: user names are tokens as often as passwords are.
  { re: /([a-z][a-z0-9+.-]{1,20}:\/\/)[^\s/@'"]{1,400}@/gi, replace: `$1${HIDDEN}@` },
  // -u user:password, --user user:password
  { re: /(\s(?:-u|-U|--user|--proxy-user)[= ]\s{0,3}["']?)[^\s"']{1,400}/g, replace: `$1${HIDDEN}` },
  // --password value, --token=value, --api-key value, -password=…
  {
    re: /(--?(?:[A-Za-z][A-Za-z0-9-]{0,30})?(?:pass(?:word|wd)?|pwd|token|secret|api-?key|access-?key|auth|credential)[A-Za-z0-9-]{0,20})(=|\s{1,4})(?:"[^"\n]{0,400}"|'[^'\n]{0,400}'|[^\s]{1,400})/gi,
    replace: `$1$2${HIDDEN}`,
  },
  // Authorization / Cookie / key and auth headers: everything after the name, to the end of the line.
  {
    re: /\b((?:Proxy-)?Authorization|Cookie|Set-Cookie|(?:X-[A-Za-z-]{0,30})?(?:Api-?Key|Auth(?:-?(?:Key|Token|Email))?|Access-?Token|Secret|Token|Signature))(["']?\s{0,4}[:=])[^\n]{1,2000}/gi,
    replace: `$1$2${HIDDEN}`,
  },
  // name=value, name: value, "name": "value" where the name says it is a secret (shell, JSON, YAML, code).
  {
    re: /(["']?\b(?:[A-Za-z_][A-Za-z0-9_-]{0,60})?(?:secret|token|password|passwd|pwd|pass|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|auth|dsn|database_url)[A-Za-z0-9_-]{0,40}["']?\s{0,4}[:=]\s{0,4})(?:"[^"\n]{0,400}"|'[^'\n]{0,400}'|[^\s;&|,}]{1,400})/gi,
    replace: `$1${HIDDEN}`,
  },
  // ?token=…&key=… in a URL.
  {
    re: /([?&][A-Za-z0-9_-]{0,20}(?:key|token|secret|password|passwd|pwd|sig|signature|auth|credential|session|code)[A-Za-z0-9_-]{0,20}=)[^&\s'"#]{1,2000}/gi,
    replace: `$1${HIDDEN}`,
  },
];

/** A run of characters that could be an opaque credential. */
const LONG_TOKEN_RE = /[A-Za-z0-9_+=~-]{20,}/g;

/** Random-looking, whatever the alphabet: mixed case with digits, or enough digits spread through it. */
function looksOpaque(token: string): boolean {
  const digits = token.replace(/\D/g, '').length;
  const letters = token.replace(/[^A-Za-z]/g, '').length;
  if (digits === 0 || letters === 0) return false;
  if (/[a-z]/.test(token) && /[A-Z]/.test(token) && entropy(token) >= 3.7) return true;
  return digits >= 3 && digits / token.length >= 0.12 && entropy(token) >= 3;
}

function hideLongTokens(text: string): string {
  return text.replace(LONG_TOKEN_RE, (token) => (looksOpaque(token) ? HIDDEN : token));
}

/**
 * Characters that are invisible or act on the display: controls, format characters, everything Unicode marks
 * as ignorable by default (zero-width, direction marks, variation selectors, tag characters, Hangul fillers),
 * private-use and unassigned code points, and the blank Braille cell.
 */
const INVISIBLE_RE = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}\u2800]/gu;
/** Line breaks and every kind of space other than the plain one. */
const SPACING_RE = /[\t\n\v\f\r\u0085\p{Zl}\p{Zp}\p{Zs}]+/gu;

/**
 * Removes invisible characters and turns line breaks, tabs and unusual spaces into one plain space.
 * Everything shown is one line, nothing from the inputs can act on the terminal or forge a report line, and a
 * secret cannot be hidden from the detectors by splitting it with characters nobody sees.
 */
export function stripControl(text: string): string {
  // Spacing first: tab and newline are control characters too and would otherwise vanish instead.
  return text.replace(SPACING_RE, ' ').replace(INVISIBLE_RE, '');
}

/** Longest text `maskForDisplay` accepts; anything longer is cut first, at a token boundary. */
const MAX_DISPLAY_SOURCE = 16 * 1024;

/**
 * Makes `text` safe to show. Invisible characters go first, so a secret cannot be hidden from the detectors
 * by splitting it and be joined again afterwards. Then every detected secret becomes `‹kind›` and every
 * credential-shaped value or opaque token becomes `‹hidden›`. Over-long input is cut at a token boundary
 * before any of this, so no part of a secret can survive at the edge.
 */
export function maskForDisplay(text: string): string {
  let input = stripControl(text);
  if (input.length > MAX_DISPLAY_SOURCE) {
    input = input.slice(0, MAX_DISPLAY_SOURCE).replace(/\S*$/, '');
  }
  const spans = scanWindow(input).sort((a, b) => b.start - a.start);
  let out = input;
  for (const span of spans) out = `${out.slice(0, span.start)}‹${span.match.kind}›${out.slice(span.end)}`;
  for (const rule of DISPLAY_RULES) out = out.replace(rule.re, rule.replace);
  return hideLongTokens(out);
}

/** A host as it may be shown: a dotted name with an alphabetic top-level label, an IPv4 address, or localhost. */
export function isHostName(host: string): boolean {
  if (host === 'localhost' || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return true;
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i.test(host);
}

/**
 * The host of a URL, lower-cased, or `null` when it cannot be told apart from credentials. A password with
 * an unencoded `/` or `@` moves the real host out of the place where a parser looks for it, and what sits
 * there instead is the user name or a piece of the password. Such URLs give no host at all.
 */
export function urlHost(url: string): string | null {
  const m = /^\s*[a-z][a-z0-9+.-]{1,20}:\/\/([^\s/?#]{1,700})([^\s]{0,4000})/i.exec(stripControl(url));
  if (!m) return null;
  const authority = m[1]!;
  const rest = m[2]!;
  const at = authority.lastIndexOf('@');
  // An `@` after the authority: either it belongs to the path (`/pkg@1.2.3`), or an unencoded `/`, `?` or `#`
  // in the credentials cut the authority short. The two cannot be told apart, so no host is named.
  if (rest.includes('@')) return null;
  let host = at === -1 ? authority : authority.slice(at + 1);
  const port = /^(.*):\d{1,5}$/.exec(host);
  if (port) host = port[1]!;
  return isHostName(host) ? host.toLowerCase() : null;
}

/** A host name for display, or a placeholder when it does not look like one or the mask would touch it. */
export function showHost(host: string): string {
  const clean = stripControl(host).trim().toLowerCase();
  return isHostName(clean) && maskForDisplay(clean) === clean ? clean : '‹host›';
}

/**
 * Scheme and host of a URL, nothing else: hosted endpoints carry keys in the user name, the path and the
 * query, and a clipped path can hold part of one. `''` when the text has no host that can be shown.
 */
export function displayHost(url: string): string {
  const host = urlHost(url);
  const scheme = /^\s*([a-z][a-z0-9+.-]{1,20}):\/\//i.exec(stripControl(url))?.[1]?.toLowerCase();
  return host !== null && scheme !== undefined && showHost(host) === host ? `${scheme}://${host}` : '';
}

/**
 * A short name taken from the inputs (server, plugin, tool, variable, package). Names are shown as written
 * when they look like names: letters, digits and a few separators. Anything else, and anything the mask
 * would touch, becomes a placeholder.
 */
export function displayName(name: string, max = 80): string {
  const clean = stripControl(name).trim();
  if (clean === '') return '';
  if (clean.length > max || !/^[\p{L}\p{N} _.:@/+-]+$/u.test(clean) || maskForDisplay(clean) !== clean)
    return '‹name›';
  return clean;
}

/** A fixed sentence with values from the inputs in it (a rule title): masked and limited in length. */
export function displayText(text: string, max = 160): string {
  const masked = maskForDisplay(text).trim();
  return masked.length > max ? `${masked.slice(0, max - 1)}…` : masked;
}
