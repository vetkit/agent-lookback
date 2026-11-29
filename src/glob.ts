/**
 * The glob dialect of the rule pack (`path-classes.json`, `HOME_CONFIG_FILES`): `**` spans zero or
 * more path segments, `*` and `?` stay inside one segment, `{a,b}` lists alternatives (not nested).
 */

/** `a{b,c}d` → `abd`, `acd`. Several groups multiply; nesting is not supported (the rule pack has none). */
export function expandBraces(pattern: string): string[] {
  const open = pattern.indexOf('{');
  if (open === -1) return [pattern];
  const close = pattern.indexOf('}', open);
  if (close === -1) return [pattern];
  const head = pattern.slice(0, open);
  const tails = expandBraces(pattern.slice(close + 1));
  const out: string[] = [];
  for (const option of pattern.slice(open + 1, close).split(',')) {
    for (const tail of tails) out.push(head + option + tail);
  }
  return out;
}

const REGEX_SPECIAL = /[.+^${}()|[\]\\]/g;

/** Regular expression source for one brace-free glob. */
export function globSource(glob: string): string {
  let out = '';
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i]!;
    if (ch === '*' && glob[i + 1] === '*') {
      if (glob[i + 2] === '/') {
        out += '(?:[^/]+/)*';
        i += 3;
      } else {
        out += '.*';
        i += 2;
      }
    } else if (ch === '*') {
      out += '[^/]*';
      i++;
    } else if (ch === '?') {
      out += '[^/]';
      i++;
    } else {
      out += ch.replace(REGEX_SPECIAL, '\\$&');
      i++;
    }
  }
  return out;
}

/** One regular expression matching any brace alternative of `pattern`, anchored at both ends. */
export function globToRegExp(pattern: string): RegExp {
  const sources = expandBraces(pattern).map(globSource);
  return new RegExp(`^(?:${sources.join('|')})$`);
}
