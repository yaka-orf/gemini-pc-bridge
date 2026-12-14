import { expect, test } from 'vitest';
import { authenticateClient, parseClientCredentials } from '../../src/oauth/clients.js';
import { makeConfig, TEST_CLIENT_ID, TEST_SECRET, tempDir } from '../helpers.js';

const cfg = makeConfig(tempDir());

test('正しい ID とシークレットなら通る。誤りなら invalid_client', () => {
  expect(() => authenticateClient(cfg, { clientId: TEST_CLIENT_ID, clientSecret: TEST_SECRET })).not.toThrow();
  expect(() => authenticateClient(cfg, { clientId: TEST_CLIENT_ID, clientSecret: 'x' })).toThrow(
    expect.objectContaining({ code: 'invalid_client', status: 401 }),
  );
  expect(() => authenticateClient(cfg, { clientId: 'other', clientSecret: TEST_SECRET })).toThrow(
    expect.objectContaining({ code: 'invalid_client' }),
  );
  expect(() => authenticateClient(cfg, {})).toThrow(expect.objectContaining({ code: 'invalid_client' }));
});

test('parseClientCredentials は Basic ヘッダーを優先して読む', () => {
  const basic = 'Basic ' + Buffer.from(`${encodeURIComponent('id:1')}:${encodeURIComponent('se:cr')}`).toString('base64');
  expect(parseClientCredentials({ authorization: basic }, { client_id: 'b', client_secret: 'c' })).toEqual({
    clientId: 'id:1',
    clientSecret: 'se:cr',
  });
});

test('parseClientCredentials はヘッダーがなければ body を読む', () => {
  expect(parseClientCredentials({}, { client_id: 'b', client_secret: 'c' })).toEqual({ clientId: 'b', clientSecret: 'c' });
  expect(parseClientCredentials({}, {})).toEqual({ clientId: undefined, clientSecret: undefined });
});
