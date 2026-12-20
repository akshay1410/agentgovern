import { describe, expect, it } from 'vitest';
import { inlineCredentialLocations, isReference, looksLikeSecret } from '../src/core/secrets';
import type { ServerEntry } from '../src/core/types';

const server = (over: Partial<ServerEntry>): ServerEntry => ({
  name: 's',
  pointer: 'mcpServers.s',
  transport: 'stdio',
  args: [],
  env: {},
  headers: {},
  autoApprove: null,
  trusted: false,
  disabled: false,
  ...over,
});

// Built at runtime so no secret-shaped literal sits in the repository.
const fakeGithubToken = `ghp_${'a1B2'.repeat(9)}`;

describe('looksLikeSecret', () => {
  it('flags known token shapes regardless of key name', () => {
    expect(looksLikeSecret('FOO', fakeGithubToken)).toBe(true);
  });

  it('flags a long value under a secret-looking key', () => {
    expect(looksLikeSecret('API_KEY', 'not-a-real-key-12345')).toBe(true);
    expect(looksLikeSecret('Authorization', 'Bearer not-a-real-token')).toBe(true);
  });

  it('ignores references and placeholders', () => {
    expect(looksLikeSecret('API_KEY', '${env:API_KEY}')).toBe(false);
    expect(looksLikeSecret('API_KEY', '$API_KEY')).toBe(false);
    expect(looksLikeSecret('Authorization', 'Bearer ${input:token}')).toBe(false);
    expect(looksLikeSecret('API_KEY', 'YOUR_API_KEY_HERE')).toBe(false);
    expect(looksLikeSecret('API_KEY', '<token>')).toBe(false);
    expect(looksLikeSecret('API_KEY', '')).toBe(false);
  });

  it('ignores short values, numbers and non-secret keys', () => {
    expect(looksLikeSecret('MAX_TOKENS', '4096')).toBe(false);
    expect(looksLikeSecret('TOKEN_URL', 'https://example.com/token')).toBe(false);
    expect(looksLikeSecret('PASSWORD', 'abc')).toBe(false);
  });

  it('recognises references', () => {
    expect(isReference('${env:X}')).toBe(true);
    expect(isReference('%USERPROFILE%')).toBe(true);
    expect(isReference('plain')).toBe(false);
  });
});

describe('inlineCredentialLocations', () => {
  it('finds credentials in env, headers, args and URLs without returning values', () => {
    const where = inlineCredentialLocations(
      server({
        env: { GITHUB_TOKEN: fakeGithubToken },
        headers: { 'X-Api-Key': 'not-a-real-key-12345' },
        args: ['--api-key', 'another-fake-value-9876', '-e', 'DB_PASSWORD=fake-password-1'],
        url: 'https://example.com/mcp?api_key=query-fake-value-1&q=ok',
      }),
    );
    expect(where).toEqual(
      expect.arrayContaining([
        'env GITHUB_TOKEN',
        'header X-Api-Key',
        'argument --api-key',
        'argument DB_PASSWORD',
        'URL query api_key',
      ]),
    );
    expect(where.join(' ')).not.toContain(fakeGithubToken);
  });

  it('returns nothing for referenced secrets', () => {
    expect(
      inlineCredentialLocations(
        server({ env: { GITHUB_TOKEN: '${env:GITHUB_TOKEN}' }, headers: { Authorization: 'Bearer ${input:t}' } }),
      ),
    ).toEqual([]);
  });
});

describe('passwords inside URLs', () => {
  it('flags a connection string in args or env', () => {
    expect(
      inlineCredentialLocations(server({ args: ['mcp-server-postgres', 'postgresql://app:s3cretpw@db.internal/prod'] })),
    ).toEqual(['argument (URL with password)']);
    expect(
      inlineCredentialLocations(server({ env: { DATABASE_URL: 'mysql://root:hunter22@db/app' } })),
    ).toEqual(['env DATABASE_URL']);
  });

  it('ignores URLs without a password, or with a variable', () => {
    expect(inlineCredentialLocations(server({ args: ['postgresql://app@db/prod', 'https://example.com/a:b@c'] }))).toEqual([]);
    expect(inlineCredentialLocations(server({ env: { DATABASE_URL: 'postgres://app:${DB_PASSWORD}@db/prod' } }))).toEqual([]);
  });
});
