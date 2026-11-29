import { describe, expect, it } from 'vitest';

import {
  displayHost,
  displayName,
  entropy,
  findSecrets,
  isHostName,
  looksFake,
  maskForDisplay,
  showHost,
  stripControl,
  urlHost,
} from './secrets.js';
import { FAKE } from './test-values.js';

const kinds = (text: string): string[] => findSecrets(text).map((s) => s.kind);

describe('findSecrets', () => {
  it('finds provider keys and reports a fingerprint, never the value', () => {
    const found = findSecrets(`GH=${FAKE.github}\nexport ANTHROPIC=${FAKE.anthropic}`);
    expect(found.map((s) => s.kind).sort()).toEqual(['anthropic-key', 'github-token']);
    for (const secret of found) {
      expect(secret.fingerprint).toMatch(/^[0-9a-f]{10}$/);
      expect(JSON.stringify(secret)).not.toContain(FAKE.github);
      expect(JSON.stringify(secret)).not.toContain(FAKE.anthropic);
    }
  });

  it('counts one secret once however often it appears', () => {
    expect(findSecrets(`${FAKE.github} and again ${FAKE.github}`)).toHaveLength(1);
  });

  it('does not report an Anthropic key a second time as an OpenAI key', () => {
    expect(kinds(FAKE.anthropic)).toEqual(['anthropic-key']);
    expect(kinds(FAKE.openai)).toEqual(['openai-key']);
  });

  it('rates test keys and key ids low', () => {
    expect(findSecrets(FAKE.stripeTest)[0]).toMatchObject({ kind: 'stripe-key', severity: 'low' });
    expect(findSecrets(FAKE.stripeLive)[0]).toMatchObject({ kind: 'stripe-key', severity: 'high' });
    expect(findSecrets(FAKE.awsKeyId)[0]).toMatchObject({ kind: 'aws-access-key-id', severity: 'low' });
  });

  it('finds private key blocks', () => {
    expect(kinds(`before\n${FAKE.privateKey}\nafter`)).toEqual(['private-key']);
  });

  it('skips Supabase anon keys, flags service role keys, downgrades expired tokens', () => {
    const future = Math.floor(Date.now() / 1000) + 3600;
    expect(findSecrets(FAKE.jwt({ iss: 'supabase', role: 'anon', exp: future }))).toEqual([]);
    expect(findSecrets(FAKE.jwt({ iss: 'supabase', role: 'service_role', exp: future }))[0]).toMatchObject({
      label: 'Supabase service role key',
      severity: 'high',
    });
    expect(findSecrets(FAKE.jwt({ sub: 'u1', exp: 1_000_000 }))[0]).toMatchObject({ severity: 'low' });
  });

  it('reads secret-named environment values and names the variable', () => {
    const found = findSecrets(`PORT=3000\nSESSION_SECRET=${FAKE.envValue}\n`);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ kind: 'env-secret', label: 'Secret in SESSION_SECRET' });
  });

  it('ignores public variables, references, paths and placeholders', () => {
    expect(findSecrets(`NEXT_PUBLIC_API_KEY=${FAKE.envValue}`)).toEqual([]);
    expect(findSecrets('API_KEY=${OTHER_API_KEY_VALUE_HERE}')).toEqual([]);
    expect(findSecrets('PRIVATE_KEY_PATH=/etc/ssl/private/server-key.pem')).toEqual([]);
    expect(findSecrets('API_KEY=your-api-key-goes-here-please')).toEqual([]);
    expect(findSecrets('API_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxx')).toEqual([]);
  });

  it('reports a password in a URL but not local development defaults', () => {
    expect(kinds(`postgres://app:${FAKE.envValue}@db.example-host.io:5432/app`)).toEqual(['url-password']);
    expect(findSecrets('postgres://postgres:postgres@localhost:5432/app')).toEqual([]);
    expect(findSecrets(`postgres://app:${FAKE.envValue}@localhost:5432/app`)).toEqual([]);
  });

  it('needs a real token after Bearer', () => {
    expect(kinds(`Authorization: Bearer ${FAKE.envValue}${FAKE.envValue}`)).toEqual(['bearer-token']);
    expect(findSecrets('token vetkit-prod-public-repo-checker for the checker')).toEqual([]);
    expect(findSecrets('Authorization: Bearer <your token>')).toEqual([]);
  });

  it('reads environment values behind line numbers and after other assignments', () => {
    expect(kinds(`     1\tPORT=3000\n     2\tDATABASE_PASSWORD=${FAKE.envValue}\n`)).toEqual(['env-secret']);
    expect(kinds(`.env:12:SESSION_SECRET=${FAKE.envValue}`)).toEqual(['env-secret']);
    expect(kinds(`cd app && FOO=1 OPENAI_TOKEN=${FAKE.envValue} node run.js`)).toEqual(['env-secret']);
  });

  it('counts env-style assignments only, not assignments in source code', () => {
    expect(kinds(`MAILER_API_KEY=${FAKE.envValue}`)).toEqual(['env-secret']);
    expect(kinds(`export MAILER_API_KEY="${FAKE.envValue}"`)).toEqual(['env-secret']);
    expect(findSecrets(`const token = ${FAKE.envValue};`)).toEqual([]);
    expect(findSecrets(`  password_hash = "${FAKE.envValue}"`)).toEqual([]);
    expect(findSecrets(`const PASSWORD_KEY = 'app:password:${FAKE.envValue}'`)).toEqual([]);
    expect(findSecrets('API_KEY=process.env.OTHER_VALUE_1234567')).toEqual([]);
  });

  it('does not take names that describe a secret for the secret', () => {
    expect(findSecrets(`SESSION_TOKEN_KEY=${FAKE.envValue}`)).toEqual([]);
    expect(findSecrets(`ADMIN_PASSWORD_HASH=${FAKE.envValue}`)).toEqual([]);
    expect(findSecrets('ENCRYPTION_KEY_ID=projects/p1/locations/eu/keyRings/r/cryptoKeys/k1')).toEqual([]);
    expect(findSecrets('CSRF_TOKEN_COOKIE_NAME=__Host-next-auth.csrf-token')).toEqual([]);
  });

  it('does not take dashed names for keys', () => {
    expect(findSecrets('class sk-dropdown-menu-item-wrapper-large-xl')).toEqual([]);
    expect(findSecrets('my-sk-ant-component-library-wrapper-name')).toEqual([]);
  });

  it('finds basic auth, key headers, tokens in URLs and Slack webhooks', () => {
    const b64 = Buffer.from(`admin:${FAKE.envValue}`).toString('base64');
    expect(kinds(`curl -H "Authorization: Basic ${b64}" https://x.example.org`)).toEqual(['basic-auth']);
    expect(kinds(`curl -H "X-Api-Key: ${FAKE.envValue}" https://x.example.org`)).toEqual(['api-key-header']);
    expect(kinds(`curl "https://x.example.org/v1?access_token=${FAKE.envValue}"`)).toEqual(['url-token']);
    expect(
      kinds(`https://hooks.slack.com/services/T0AAAA1AA/B0BBBB2BB/${FAKE.envValue.slice(0, 24)}`),
    ).toEqual(['slack-webhook']);
  });

  it('finds a secret beyond the first megabyte and on a window boundary', () => {
    expect(kinds(`${'x'.repeat(3 * 1024 * 1024)} ${FAKE.github}`)).toEqual(['github-token']);
    expect(kinds(`${'x '.repeat(512 * 1024 - 10)}${FAKE.github} tail`)).toEqual(['github-token']);
  });

  it('returns nothing for ordinary text', () => {
    expect(findSecrets('const x = 1; // nothing to see here, just code and prose')).toEqual([]);
  });
});

describe('maskForDisplay', () => {
  it('replaces every detected secret with its kind', () => {
    const masked = maskForDisplay(`gh api --jq . ${FAKE.github}`);
    expect(masked).toContain('‹github-token›');
    expect(masked).not.toContain(FAKE.github);
  });

  it('hides credential-shaped values the detectors do not count', () => {
    const pw = FAKE.password;
    const hex = 'c0ffee1234567890abcdef1234567890abcde';
    const cases: [string, string][] = [
      [['curl', '-u', `admin:${pw}`, 'https://api.example.org'].join(' '), pw],
      [`deploy --password=${pw} --env prod`, pw],
      [`deploy --token ${pw}`, pw],
      [`PGPASSWORD=${pw} psql -h db.example.org`, pw],
      [`cd x && export api_key=${pw}`, pw],
      [`FOO=1 OPENAI_TOKEN=${pw} node run.js`, pw],
      [`curl -H "X-Api-Key: ${pw}" https://api.example.org`, pw],
      [`curl -H 'X-Auth-Key: ${hex}' https://api.example.org`, hex],
      [`curl -H 'X-Auth: ${pw}' https://api.example.org`, pw],
      [`curl -H 'Authorization: Basic ${pw}' https://api.example.org`, pw],
      [`curl -H Authorization:${pw} -d x https://api.example.org`, pw],
      [`curl -H 'Cookie: sid=${pw}; other=1' https://api.example.org`, pw],
      [`python3 -c 'h={"Authorization": "Bearer ${pw}"}'`, pw],
      [`fetch(u,{headers:{Authorization:'Bearer ${pw}'}})`, pw],
      [`{"token": "${pw}"}`, pw],
      [`{"password":"${pw}","api_key": "${pw}", "client_secret": "${pw}"}`, pw],
      [`password: ${pw}`, pw],
      [`curl "https://api.example.org/v1?api_key=${pw}&page=2"`, pw],
      [`psql postgres://app:${pw}@localhost:5432/app`, pw],
      [`git clone https://${hex}@github.com/o/r.git`, hex],
      [`pip install git+https://${pw}@git.example.org/o/r`, pw],
      [`notify ${hex}`, hex],
      [`notify 3f2a9c1e-7b4d-4e8a-9f10-2c5d6e7f8a9b`, '7b4d-4e8a-9f10'],
    ];
    for (const [text, secret] of cases) expect(maskForDisplay(text), text).not.toContain(secret);
  });

  it('hides everything in a header value, also next to a detected secret', () => {
    const masked = maskForDisplay(
      `curl -H 'Cookie: sid=${FAKE.password}; gh=${FAKE.github}' https://x.example.org`,
    );
    expect(masked).not.toContain(FAKE.password);
    expect(masked).not.toContain(FAKE.github);
  });

  it('hides a URL password that itself contains @', () => {
    const masked = maskForDisplay('psql postgres://app:pa@ss@word1@db.example.org/app');
    expect(masked).not.toContain('pa@ss');
    expect(masked).not.toContain('word1');
  });

  it('keeps ordinary words, names and paths', () => {
    for (const plain of [
      'src/components/navigation-menu-item.tsx',
      '~/code/my-project-v2-backend-service/.env',
      'Credential hard-coded in an MCP server configuration',
      '@modelcontextprotocol/server-filesystem@2026.1.14',
      'approval_policy "never" with sandbox_mode "danger-full-access"',
    ]) {
      expect(maskForDisplay(plain)).toBe(plain);
    }
  });

  it('hides an unterminated private key block', () => {
    const masked = maskForDisplay(`echo "-----BEGIN RSA PRIVATE KEY-----\nMIIEow${FAKE.envValue}`);
    expect(masked).toBe('echo "‹private-key›');
  });

  it('drops a token cut in half by the length limit', () => {
    const masked = maskForDisplay(`${'a '.repeat(8190)}${FAKE.github}`);
    expect(masked).not.toContain(FAKE.github.slice(0, 12));
  });

  it('removes control characters and joins lines', () => {
    expect(maskForDisplay('ok \u001b[2J\u001b]0;title\u0007 done')).toBe('ok [2J]0;title done');
    expect(maskForDisplay('/x/.ssh/id_rsa\n  FORGED LINE\tHERE')).toBe('/x/.ssh/id_rsa FORGED LINE HERE');
  });
});

describe('displayHost', () => {
  it('keeps scheme and host only', () => {
    expect(displayHost(`https://actions.example.org/mcp/${FAKE.envValue}/sse?x=1`)).toBe(
      'https://actions.example.org',
    );
    expect(displayHost(`https://user:${FAKE.password}@mcp.example.org:8443/v1/${FAKE.password}`)).toBe(
      'https://mcp.example.org',
    );
    expect(displayHost('https://cdn.example.net/npm/pkg/index.js')).toBe('https://cdn.example.net');
    expect(displayHost('not a url')).toBe('');
  });

  it('shows no host when credentials make it ambiguous', () => {
    const user = FAKE.password.toLowerCase();
    for (const url of [
      `https://${user}:pa/ss+y@mcp.example.org/sse`,
      `https://${user}:pass@word@api.example.org/`,
      `https://u:pre@${user}/x@mcp.example.org`,
      `https://${user}:2024/abc@api.example.org`,
      `https://${user}/sse`,
      // No colon and no password: the user name alone, cut short by `/`, `?` or `#`.
      `https://${user}.b.c/x@api.example.org`,
      `https://${user}.b.c?x@api.example.org`,
      `https://${user}.b.cc#x@api.example.org`,
      'https://cdn.example.net/npm/pkg@1.2.3/index.js',
    ]) {
      expect(displayHost(url), url).not.toContain(user);
      if (!url.includes('pass@word')) expect(displayHost(url), url).toBe('');
    }
    expect(urlHost(`https://${user}:pa/ss@api.example.org/`)).toBeNull();
  });

  it('accepts dotted names, addresses and localhost as hosts', () => {
    expect(showHost('API.Example.org')).toBe('api.example.org');
    expect(showHost('10.1.2.3')).toBe('10.1.2.3');
    expect(showHost('localhost')).toBe('localhost');
    expect(showHost('bastion')).toBe('‹host›');
    expect(showHost(FAKE.password)).toBe('‹host›');
    expect(isHostName('a.b')).toBe(false);
  });
});

describe('displayName', () => {
  it('shows what looks like a name and replaces what does not', () => {
    expect(displayName('files')).toBe('files');
    expect(displayName('@scope/server-name')).toBe('@scope/server-name');
    expect(displayName('api.example.org', 253)).toBe('api.example.org');
    expect(displayName(`srv-${FAKE.github}`)).toBe('‹name›');
    expect(displayName('x'.repeat(200), 20)).toBe('‹name›');
    expect(displayName('api.example.org;jsessionid=abc')).toBe('‹name›');
    expect(displayName('name with "quotes"')).toBe('‹name›');
  });
});

describe('stripControl', () => {
  it('removes every kind of invisible character', () => {
    const invisible = [
      '\u200b',
      '\u007f',
      '\u001b',
      '\u00ad',
      '\u3164',
      '\u2800',
      '\u034f',
      '\u180e',
      '\u061c',
      '\u202e',
      '\ufeff',
      '\u{e0020}',
      '\ufe0f',
      '\u115f',
      '\u009b',
    ];
    for (const ch of invisible) {
      expect(stripControl(`a${ch}b`), ch.codePointAt(0)!.toString(16)).toBe('ab');
      const split = `${FAKE.github.slice(0, 18)}${ch}${FAKE.github.slice(18)}`;
      expect(maskForDisplay(`x ${split}`), ch.codePointAt(0)!.toString(16)).toBe('x ‹github-token›');
    }
  });

  it('turns line breaks and unusual spaces into one plain space', () => {
    expect(stripControl('a\nb')).toBe('a b');
    expect(stripControl('a\r \n \tb')).toBe('a b');
    expect(stripControl('a\u00a0\u3000b')).toBe('a b');
    expect(stripControl('a\u2028b')).toBe('a b');
  });
});

describe('cost', () => {
  it('stays fast when a text is full of short secrets', () => {
    const token = (i: number): string => `xoxb-${String(1000000000 + i)}-${String(2000000000 + i)}aZ `;
    let text = '';
    for (let i = 0; text.length < 1024 * 1024; i++) text += token(i);
    const started = Date.now();
    findSecrets(text);
    expect(Date.now() - started).toBeLessThan(1500);
  });

  it('stays fast on text built to make the patterns backtrack', () => {
    const inputs = [
      'KEY',
      'eyJ-',
      'sk-',
      'a=',
      'Bearer ',
      '://a:b',
      'TOKEN_',
      '-----BEGIN PRIVATE KEY-----',
    ].map((unit) => unit.repeat(Math.ceil((1024 * 1024) / unit.length)));
    const started = Date.now();
    for (const input of inputs) findSecrets(input);
    expect(Date.now() - started).toBeLessThan(4000);
  });
});

describe('helpers', () => {
  it('measures entropy', () => {
    expect(entropy('aaaaaaaa')).toBe(0);
    expect(entropy('abcdefgh')).toBe(3);
  });

  it('recognises filler values', () => {
    expect(looksFake('AKIAIOSFODNN7EXAMPLE')).toBe(true);
    expect(looksFake('0000000000000000')).toBe(true);
    expect(looksFake(FAKE.envValue)).toBe(false);
  });
});
