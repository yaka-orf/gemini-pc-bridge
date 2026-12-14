import { expect, test } from 'vitest';
import { isAllowedRedirectUri } from '../../src/oauth/redirect.js';

test.each([
  'https://oauth-redirect.googleusercontent.com/r/app-123',
  'https://oauth-redirect-sandbox.googleusercontent.com/a/x',
  'https://oauth-redirect-test.googleusercontent.com/r/y',
])('許可: %s', (u) => expect(isAllowedRedirectUri(u)).toBe(true));

test.each([
  'http://oauth-redirect.googleusercontent.com/r/x',
  'https://oauth-redirect.googleusercontent.com.evil.com/r/x',
  'https://evil.com/?u=https://oauth-redirect.googleusercontent.com/r/x',
  'https://oauth-redirect.googleusercontent.com/x/y',
  'https://oauth-redirect.googleusercontent.com/r/',
  'https://user@oauth-redirect.googleusercontent.com/r/x',
  'https://oauth-redirect.googleusercontent.com:444/r/x',
  'https://oauth-redirect.googleusercontent.com/r/x#frag',
  'not a url',
])('拒否: %s', (u) => expect(isAllowedRedirectUri(u)).toBe(false));
