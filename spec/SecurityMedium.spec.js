'use strict';

/**
 * Regression tests for MEDIUM-severity security vulnerabilities.
 */

const { UsersRouter } = require('../lib/Routers/UsersRouter');
const { UtilsRouter } = require('../lib/Routers/UtilsRouter');
const OAuth = require('../lib/Adapters/Auth/OAuth1Client');

function callRouter(RouterClass, method, req) {
  const stub = Object.create(RouterClass.prototype);
  return stub[method](req);
}

describe('Security — Medium Fixes', () => {
  // ────────────────────────────────────────────────────────────────────────
  // #17  CWE-20  Unanchored validation regex in PromiseRouter
  // ────────────────────────────────────────────────────────────────────────
  describe('PromiseRouter.validateParameter (CWE-20)', () => {
    // validateParameter is module-private; verify the compiled regex is anchored.
    const src = require('fs').readFileSync(require.resolve('../lib/PromiseRouter.js'), 'utf8');

    it('className regex is anchored with ^ and $', () => {
      expect(src).toMatch(/\^_\?\[A-Za-z\]\[A-Za-z_0-9\]\*\$/);
    });

    it('objectId regex is anchored with ^ and $', () => {
      expect(src).toMatch(/\^\[A-Za-z0-9\]\+\$/);
    });

    it('uses .test() not .match() for boolean check', () => {
      expect(src).toMatch(/\.test\(value\)/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #18  CWE-1333 / CWE-639  ReDoS + arbitrary-class $regex
  // ────────────────────────────────────────────────────────────────────────
  describe('UtilsRouter.handlePatternSearch (CWE-1333/CWE-639)', () => {
    it('rejects system class _User', () => {
      expect(() =>
        callRouter(UtilsRouter, 'handlePatternSearch', {
          query: { pattern: 'a', className: '_User' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/Invalid className/);
    });

    it('rejects system class _Session', () => {
      expect(() =>
        callRouter(UtilsRouter, 'handlePatternSearch', {
          query: { pattern: 'a', className: '_Session' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/Invalid className/);
    });

    it('rejects className with special chars', () => {
      expect(() =>
        callRouter(UtilsRouter, 'handlePatternSearch', {
          query: { pattern: 'a', className: 'Foo;drop' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/Invalid className/);
    });

    it('rejects overlong pattern', () => {
      expect(() =>
        callRouter(UtilsRouter, 'handlePatternSearch', {
          query: { pattern: 'a'.repeat(300), className: 'Product' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/pattern too long/);
    });

    it('escapes regex metacharacters in pattern', () => {
      const rest = require('../lib/rest');
      let capturedWhere;
      spyOn(rest, 'find').and.callFake((_c, _a, _cls, where) => {
        capturedWhere = where;
        return Promise.resolve({ results: [] });
      });
      callRouter(UtilsRouter, 'handlePatternSearch', {
        query: { pattern: '(a+)+$', className: 'Product' },
        config: {},
        auth: {},
        info: { clientSDK: {} },
      });
      // Metacharacters must be escaped → cannot cause catastrophic backtracking.
      expect(capturedWhere.name.$regex).toBe('^\\(a\\+\\)\\+\\$');
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #19  CWE-639  IDOR in preference update
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter.handlePreferenceUpdate (CWE-639)', () => {
    it('rejects unauthenticated caller', () => {
      expect(() =>
        callRouter(UsersRouter, 'handlePreferenceUpdate', {
          params: { objectId: 'victim' },
          body: { preferences: { theme: 'dark' } },
          auth: null,
          config: {},
        })
      ).toThrowError(/Not authorized/);
    });

    it('rejects user updating another user', () => {
      expect(() =>
        callRouter(UsersRouter, 'handlePreferenceUpdate', {
          params: { objectId: 'victim' },
          body: { preferences: { theme: 'dark' } },
          auth: { isMaster: false, user: { id: 'attacker' } },
          config: {},
        })
      ).toThrowError(/Not authorized/);
    });

    it('allows owner to update own preferences', async () => {
      const result = await callRouter(UsersRouter, 'handlePreferenceUpdate', {
        params: { objectId: 'self' },
        body: { preferences: { theme: 'dark' } },
        auth: { isMaster: false, user: { id: 'self' } },
        config: {},
      });
      expect(result.response.preferences.theme).toBe('dark');
    });

    it('allows master key', async () => {
      const result = await callRouter(UsersRouter, 'handlePreferenceUpdate', {
        params: { objectId: 'anyone' },
        body: { preferences: { x: 1 } },
        auth: { isMaster: true },
        config: {},
      });
      expect(result.response.preferences.x).toBe(1);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #20  CWE-601  Open Redirect
  // ────────────────────────────────────────────────────────────────────────
  describe('UtilsRouter.handleAuthRedirect (CWE-601)', () => {
    const call = returnTo =>
      callRouter(UtilsRouter, 'handleAuthRedirect', {
        query: { returnTo },
        body: {},
      });

    it('rejects absolute http URL → falls back to /', async () => {
      const r = await call('http://evil.com/phish');
      expect(r.response.next).toBe('/');
    });

    it('rejects absolute https URL → falls back to /', async () => {
      const r = await call('https://evil.com');
      expect(r.response.next).toBe('/');
    });

    it('rejects protocol-relative //evil.com → falls back to /', async () => {
      const r = await call('//evil.com');
      expect(r.response.next).toBe('/');
    });

    it('rejects backslash trick /\\evil.com → falls back to /', async () => {
      const r = await call('/\\evil.com');
      expect(r.response.next).toBe('/');
    });

    it('rejects javascript: scheme → falls back to /', async () => {
      const r = await call('javascript:alert(1)');
      expect(r.response.next).toBe('/');
    });

    it('rejects CRLF injection → falls back to /', async () => {
      const r = await call('/ok\r\nSet-Cookie: x=1');
      expect(r.response.next).toBe('/');
    });

    it('allows safe relative path', async () => {
      const r = await call('/dashboard?tab=1');
      expect(r.response.next).toBe('/dashboard?tab=1');
    });

    it('defaults to / when empty', async () => {
      const r = await call('');
      expect(r.response.next).toBe('/');
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #21  CWE-113  Header Injection in profile link
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter.handleProfileLink (CWE-113)', () => {
    it('rejects CRLF in username', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleProfileLink', {
          query: { username: 'alice\r\nSet-Cookie: evil=1' },
        })
      ).toThrowError(/Invalid username/);
    });

    it('rejects forward slash (path escape)', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleProfileLink', {
          query: { username: '../../../admin' },
        })
      ).toThrowError(/Invalid username/);
    });

    it('rejects backslash', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleProfileLink', {
          query: { username: '..\\..\\admin' },
        })
      ).toThrowError(/Invalid username/);
    });

    it('rejects overlong username', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleProfileLink', {
          query: { username: 'a'.repeat(200) },
        })
      ).toThrowError(/Invalid username/);
    });

    it('URL-encodes safe username in Location', async () => {
      const r = await callRouter(UsersRouter, 'handleProfileLink', {
        query: { username: 'alice bob' },
      });
      expect(r.location).toBe('/users/profile/alice%20bob');
    });

    it('allows alphanumeric username', async () => {
      const r = await callRouter(UsersRouter, 'handleProfileLink', {
        query: { username: 'alice123' },
      });
      expect(r.location).toBe('/users/profile/alice123');
      expect(r.status).toBe(302);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #22  CWE-639  Arbitrary class write in feed import
  // ────────────────────────────────────────────────────────────────────────
  describe('UtilsRouter.handleFeedImport (CWE-639)', () => {
    it('rejects system class _Role', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleFeedImport', {
          body: { xml: '<items></items>', className: '_Role' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Invalid className/);
    });

    it('rejects system class _Session', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleFeedImport', {
          body: { xml: '<items></items>', className: '_Session' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Invalid className/);
    });

    it('rejects className with special characters', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleFeedImport', {
          body: { xml: '<items></items>', className: 'Foo$Bar' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Invalid className/);
    });

    it('rejects oversized XML payload', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleFeedImport', {
          body: { xml: 'x'.repeat(1024 * 1024 + 1), className: 'Product' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/too large/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #23  CWE-294  Game Center replay attack
  // ────────────────────────────────────────────────────────────────────────
  describe('GameCenter.verifySignature (CWE-294)', () => {
    // gcenter.js relies on global.Parse (normally set by spec/helper.js).
    beforeAll(() => {
      global.Parse = require('parse/node');
    });
    const gcenter = require('../lib/Adapters/Auth/gcenter').default;

    it('rejects timestamp older than 5 minutes', () => {
      expect(() =>
        gcenter.verifySignature('fake-key', {
          id: 'p1',
          timestamp: Date.now() - 10 * 60 * 1000, // 10 min ago
          salt: 'c2FsdA==',
          signature: 'sig',
        })
      ).toThrowError(/expired or invalid/);
    });

    it('rejects timestamp far in the future', () => {
      expect(() =>
        gcenter.verifySignature('fake-key', {
          id: 'p1',
          timestamp: Date.now() + 10 * 60 * 1000,
          salt: 'c2FsdA==',
          signature: 'sig',
        })
      ).toThrowError(/expired or invalid/);
    });

    it('rejects non-numeric timestamp', () => {
      expect(() =>
        gcenter.verifySignature('fake-key', {
          id: 'p1',
          timestamp: 'not-a-number',
          salt: 'c2FsdA==',
          signature: 'sig',
        })
      ).toThrowError(/expired or invalid/);
    });

    it('proceeds past timestamp check for fresh timestamp', () => {
      // Fresh timestamp passes the replay check; signature verification
      // will then fail (invalid key), proving we got past the timestamp gate.
      gcenter.bundleId = 'com.test.app';
      expect(() =>
        gcenter.verifySignature('fake-key', {
          id: 'p1',
          timestamp: Date.now(),
          salt: 'c2FsdA==',
          signature: 'aW52YWxpZA==',
        })
      ).toThrowError(/Invalid signature|error:|ERR_/i);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #24  CWE-338  Weak OAuth1 nonce
  // ────────────────────────────────────────────────────────────────────────
  describe('OAuth1Client.nonce (CWE-338)', () => {
    it('does not call Math.random', () => {
      const spy = spyOn(Math, 'random').and.callThrough();
      OAuth.nonce();
      OAuth.nonce();
      expect(spy).not.toHaveBeenCalled();
    });

    it('returns 30-char alphanumeric string', () => {
      const n = OAuth.nonce();
      expect(n).toMatch(/^[A-Za-z0-9]{30}$/);
    });

    it('produces varied output', () => {
      const seen = new Set();
      for (let i = 0; i < 100; i++) seen.add(OAuth.nonce());
      expect(seen.size).toBeGreaterThan(95);
    });
  });
});
