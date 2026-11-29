/**
 * Realistic-looking credentials for the specs, assembled at run time so no scanner (ours included) finds a
 * key-shaped literal in this repository. None of them is or ever was a real credential.
 */
const body = (seed: string, length: number): string => {
  let out = '';
  for (let i = 0; out.length < length; i++) out += seed[(i * 7 + out.length * 3) % seed.length];
  return out.slice(0, length);
};

const MIXED = 'aZ3kQ9mW2xR7tB5nV8cL4pJ6hG1dF0sY';

export const FAKE = {
  github: `ghp_${body(MIXED, 36)}`,
  anthropic: `sk-ant-${body(MIXED, 40)}`,
  openai: `sk-proj-${body(MIXED, 48)}`,
  stripeLive: `sk_live_${body(MIXED, 24)}`,
  stripeTest: `sk_test_${body(MIXED, 24)}`,
  awsKeyId: `AKIA${body('QWERTZUIOP234567', 16)}`,
  envValue: body(MIXED, 32),
  huggingface: `hf_${body(MIXED, 36)}`,
  /** A short password no detector counts; the display mask must still hide it. */
  password: ['pw', 'Kz9', 'tR4', 'mQ7', 'xB2'].join(''),
  /** A key of no known format, as hosted MCP endpoints put into the URL path. */
  pathKey: body(MIXED.split('').reverse().join(''), 40),
  privateKey: [
    ['-----BEGIN', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' '),
    body(MIXED, 70),
    body(MIXED, 70),
    ['-----END', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' '),
  ].join('\n'),
  jwt(payload: Record<string, unknown>): string {
    const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
    return `${part({ alg: 'HS256', typ: 'JWT' })}.${part(payload)}.${body(MIXED, 43)}`;
  },
} as const;
