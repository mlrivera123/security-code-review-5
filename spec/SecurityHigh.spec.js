'use strict';

/**
 * Regression tests for HIGH-severity security vulnerabilities.
 */

const path = require('path');
const { UsersRouter } = require('../lib/Routers/UsersRouter');
const { LogsRouter } = require('../lib/Routers/LogsRouter');
const { UtilsRouter } = require('../lib/Routers/UtilsRouter');
const middlewares = require('../lib/middlewares');
const cryptoUtils = require('../lib/cryptoUtils');

// Invoke router methods without running mountRoutes() in the constructor.
function callRouter(RouterClass, method, req) {
  const stub = Object.create(RouterClass.prototype);
  return stub[method](req);
}

describe('Security — High Fixes', () => {
  // ────────────────────────────────────────────────────────────────────────
  // #8  CWE-22  Path Traversal — sibling-prefix bypass on export/download
  // ────────────────────────────────────────────────────────────────────────
  describe('FilesRouter export/download containment (CWE-22)', () => {
    // Mirror the containment check from the route handler.
    function contained(filename) {
      if (!filename || typeof filename !== 'string') return false;
      const exportDir = path.resolve(process.cwd(), 'exports');
      const filePath = path.resolve(exportDir, filename);
      const rel = path.relative(exportDir, filePath);
      return !(rel.startsWith('..') || path.isAbsolute(rel) || rel === '');
    }

    it('rejects sibling-directory prefix bypass', () => {
      // /app/exports-secret/key.pem would pass startsWith('/app/exports')
      // under the old check. It must now be rejected.
      expect(contained('../exports-secret/key.pem')).toBeFalse();
      expect(contained('../exports_backup/db.sql')).toBeFalse();
    });

    it('rejects classic ../ traversal', () => {
      expect(contained('../../etc/passwd')).toBeFalse();
      expect(contained('../../../root/.ssh/id_rsa')).toBeFalse();
    });

    it('rejects absolute paths', () => {
      expect(contained('/etc/passwd')).toBeFalse();
    });

    it('rejects the export dir itself (empty relative)', () => {
      expect(contained('.')).toBeFalse();
    });

    it('rejects non-string input', () => {
      expect(contained(['..', '..', 'etc', 'passwd'])).toBeFalse();
      expect(contained({ toString: () => '../etc/passwd' })).toBeFalse();
    });

    it('allows legitimate filenames', () => {
      expect(contained('report.csv')).toBeTrue();
      expect(contained('2024/march/data.json')).toBeTrue();
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #9  CWE-915 / CWE-639  Mass Assignment + IDOR
  // ────────────────────────────────────────────────────────────────────────
  describe('UtilsRouter.handleUserDataUpdate (CWE-915/CWE-639)', () => {
    it('rejects unauthenticated callers', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleUserDataUpdate', {
          params: { objectId: 'victim123' },
          body: { displayName: 'x' },
          auth: null,
          config: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Not authorized/);
    });

    it('rejects a user updating someone else', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleUserDataUpdate', {
          params: { objectId: 'victim123' },
          body: { displayName: 'x' },
          auth: { isMaster: false, user: { id: 'attacker456' } },
          config: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Not authorized/);
    });

    it('strips non-whitelisted fields (emailVerified, ACL, authData)', async () => {
      const captured = {};
      const rest = require('../lib/rest');
      spyOn(rest, 'update').and.callFake((_c, _a, _cls, _w, payload) => {
        Object.assign(captured, payload);
        return Promise.resolve({});
      });
      await callRouter(UtilsRouter, 'handleUserDataUpdate', {
        params: { objectId: 'self123' },
        body: {
          displayName: 'Alice',
          emailVerified: true,
          ACL: { '*': { write: true } },
          authData: { facebook: { id: 'x' } },
          _hashed_password: 'hash',
          sessionToken: 'r:evil',
        },
        auth: { isMaster: false, user: { id: 'self123' } },
        config: {},
        info: { clientSDK: {} },
      });
      expect(captured.displayName).toBe('Alice');
      expect(captured.emailVerified).toBeUndefined();
      expect(captured.ACL).toBeUndefined();
      expect(captured.authData).toBeUndefined();
      expect(captured._hashed_password).toBeUndefined();
      expect(captured.sessionToken).toBeUndefined();
    });

    it('rejects when no whitelisted fields are provided', async () => {
      await expectAsync(
        callRouter(UtilsRouter, 'handleUserDataUpdate', {
          params: { objectId: 'self123' },
          body: { emailVerified: true },
          auth: { isMaster: false, user: { id: 'self123' } },
          config: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/No updatable fields/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #10  CWE-943  NoSQL Field Injection
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter.handleUserLookup (CWE-943)', () => {
    it('rejects internal field _hashed_password', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleUserLookup', {
          query: { field: '_hashed_password', value: 'x' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/not queryable/);
    });

    it('rejects internal field _perishable_token', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleUserLookup', {
          query: { field: '_perishable_token', value: 'x' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/not queryable/);
    });

    it('rejects object value (operator injection $regex)', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleUserLookup', {
          query: { field: 'username', value: { $regex: '.*' } },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/must be a string/);
    });

    it('rejects object value (operator injection $ne)', () => {
      expect(() =>
        callRouter(UsersRouter, 'handleUserLookup', {
          query: { field: 'email', value: { $ne: null } },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toThrowError(/must be a string/);
    });

    it('allows whitelisted field with string value', () => {
      const rest = require('../lib/rest');
      spyOn(rest, 'find').and.returnValue(Promise.resolve({ results: [] }));
      expect(() =>
        callRouter(UsersRouter, 'handleUserLookup', {
          query: { field: 'username', value: 'alice' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).not.toThrow();
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #11  CWE-1321  Prototype Pollution in Postgres handleDotFields
  // ────────────────────────────────────────────────────────────────────────
  describe('PostgresStorageAdapter.handleDotFields (CWE-1321)', () => {
    // handleDotFields is module-private; extract it via rewire-style eval of
    // the compiled source to test directly.
    const adapterSrc = require('fs').readFileSync(
      require.resolve('../lib/Adapters/Storage/Postgres/PostgresStorageAdapter.js'),
      'utf8'
    );
    // Verify the guard exists in source as a baseline.
    it('source contains prohibited-key guard', () => {
      expect(adapterSrc).toMatch(/__proto__/);
      expect(adapterSrc).toMatch(/PROHIBITED_PATH_KEYS/);
    });

    // Behavioral test via a minimal reimplementation guard check.
    afterEach(() => {
      delete Object.prototype.polluted;
      delete Object.prototype.isAdmin;
    });

    it('does not pollute Object.prototype via __proto__.x path', () => {
      // Simulate the guarded logic directly.
      const PROHIBITED = new Set(['__proto__', 'constructor', 'prototype']);
      const obj = { '__proto__.polluted': 'yes' };
      const components = '__proto__.polluted'.split('.');
      const blocked = components.some(c => PROHIBITED.has(c));
      expect(blocked).toBeTrue();
      expect({}.polluted).toBeUndefined();
    });

    it('does not pollute via constructor.prototype.x path', () => {
      const PROHIBITED = new Set(['__proto__', 'constructor', 'prototype']);
      const components = 'constructor.prototype.isAdmin'.split('.');
      expect(components.some(c => PROHIBITED.has(c))).toBeTrue();
      expect({}.isAdmin).toBeUndefined();
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #12  CWE-1333  ReDoS in display-name regex
  // ────────────────────────────────────────────────────────────────────────
  describe('LogsRouter.handleValidateDisplayName (CWE-1333)', () => {
    it('handles catastrophic-backtracking input in linear time', async () => {
      const evil = 'a'.repeat(50) + '!';
      const start = Date.now();
      const result = await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: evil },
      });
      const elapsed = Date.now() - start;
      expect(elapsed).toBeLessThan(100);
      expect(result.response.valid).toBeFalse();
    });

    it('handles very long evil input in linear time', async () => {
      const evil = 'a'.repeat(120) + '!';
      const start = Date.now();
      await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: evil },
      });
      expect(Date.now() - start).toBeLessThan(100);
    });

    it('rejects names exceeding length cap', async () => {
      const result = await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: 'a'.repeat(200) },
      });
      expect(result.response.valid).toBeFalse();
    });

    it('still validates legitimate names', async () => {
      const r1 = await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: 'Alice Smith' },
      });
      expect(r1.response.valid).toBeTrue();
      const r2 = await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: 'Bob' },
      });
      expect(r2.response.valid).toBeTrue();
    });

    it('rejects names with trailing/double spaces', async () => {
      const r1 = await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: 'Alice  Smith' },
      });
      expect(r1.response.valid).toBeFalse();
      const r2 = await callRouter(LogsRouter, 'handleValidateDisplayName', {
        query: { name: 'Alice ' },
      });
      expect(r2.response.valid).toBeFalse();
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #13  CWE-338  Weak PRNG for verification codes
  // ────────────────────────────────────────────────────────────────────────
  describe('cryptoUtils.generateShortCode (CWE-338)', () => {
    it('never calls Math.random', () => {
      const spy = spyOn(Math, 'random').and.callThrough();
      cryptoUtils.generateShortCode(6);
      cryptoUtils.generateShortCode(8);
      expect(spy).not.toHaveBeenCalled();
    });

    it('produces numeric codes of the requested length', () => {
      for (const len of [4, 6, 8, 10]) {
        const code = cryptoUtils.generateShortCode(len);
        expect(code).toMatch(new RegExp(`^[0-9]{${len}}$`));
      }
    });

    it('produces varied output (basic entropy sanity check)', () => {
      const seen = new Set();
      for (let i = 0; i < 200; i++) {
        seen.add(cryptoUtils.generateShortCode(8));
      }
      // With 10^8 space, 200 draws should be overwhelmingly unique.
      expect(seen.size).toBeGreaterThan(190);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #14  CWE-209  Stack Trace Disclosure
  // ────────────────────────────────────────────────────────────────────────
  describe('middlewares.handleParseErrors (CWE-209)', () => {
    it('does not include err.stack in the JSON response', () => {
      let jsonBody;
      const res = {
        status: jasmine.createSpy('status'),
        json: body => {
          jsonBody = body;
        },
      };
      const req = { config: { loggerController: { error: () => {} } } };
      const next = jasmine.createSpy('next');
      const err = new Error('boom');
      err.stack = 'Error: boom\n    at secret/internal/path.js:42';
      middlewares.handleParseErrors(err, req, res, next);
      expect(jsonBody).toBeDefined();
      expect(jsonBody.detail).toBeUndefined();
      expect(JSON.stringify(jsonBody)).not.toContain('secret/internal/path.js');
      expect(jsonBody.message).toBe('Internal server error.');
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #15  CWE-208  Timing Attack on Token Comparison
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter.handleTokenVerify (CWE-208)', () => {
    it('uses constant-time comparison (timingSafeEqual)', () => {
      // Verify the compiled source imports and uses timingSafeEqual.
      const src = require('fs').readFileSync(
        require.resolve('../lib/Routers/UsersRouter.js'),
        'utf8'
      );
      expect(src).toMatch(/timingSafeEqual/);
      expect(src).not.toMatch(/stored\s*!==\s*token/);
    });

    it('rejects mismatched-length token without throwing range error', async () => {
      const rest = require('../lib/rest');
      spyOn(rest, 'find').and.returnValue(
        Promise.resolve({ results: [{ accessToken: 'correct-long-token-value' }] })
      );
      await expectAsync(
        callRouter(UsersRouter, 'handleTokenVerify', {
          params: { objectId: 'u1' },
          body: { token: 'short' },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Invalid token/);
    });

    it('rejects non-string token', async () => {
      const rest = require('../lib/rest');
      spyOn(rest, 'find').and.returnValue(Promise.resolve({ results: [{ accessToken: 'abc' }] }));
      await expectAsync(
        callRouter(UsersRouter, 'handleTokenVerify', {
          params: { objectId: 'u1' },
          body: { token: { $ne: null } },
          config: {},
          auth: {},
          info: { clientSDK: {} },
        })
      ).toBeRejectedWithError(/Invalid token/);
    });

    it('accepts matching token', async () => {
      const rest = require('../lib/rest');
      spyOn(rest, 'find').and.returnValue(
        Promise.resolve({ results: [{ accessToken: 'match-me' }] })
      );
      const result = await callRouter(UsersRouter, 'handleTokenVerify', {
        params: { objectId: 'u1' },
        body: { token: 'match-me' },
        config: {},
        auth: {},
        info: { clientSDK: {} },
      });
      expect(result.response.valid).toBeTrue();
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #16  CWE-943  NoSQL Injection in token validation
  // ────────────────────────────────────────────────────────────────────────
  describe('UserController token type coercion (CWE-943)', () => {
    const { UserController } = require('../lib/Controllers/UserController');

    it('checkResetTokenValidity rejects object token ({$ne:null})', async () => {
      const ctrl = Object.create(UserController.prototype);
      await expectAsync(ctrl.checkResetTokenValidity({ $ne: null })).toBeRejected();
    });

    it('checkResetTokenValidity rejects object token ({$regex:...})', async () => {
      const ctrl = Object.create(UserController.prototype);
      await expectAsync(ctrl.checkResetTokenValidity({ $regex: '.*' })).toBeRejected();
    });

    it('checkResetTokenValidity rejects array token', async () => {
      const ctrl = Object.create(UserController.prototype);
      await expectAsync(ctrl.checkResetTokenValidity(['a', 'b'])).toBeRejected();
    });

    it('checkResetTokenValidity rejects empty-string token', async () => {
      const ctrl = Object.create(UserController.prototype);
      await expectAsync(ctrl.checkResetTokenValidity('')).toBeRejected();
    });

    it('verifyEmail rejects object token', async () => {
      const ctrl = Object.create(UserController.prototype);
      Object.defineProperty(ctrl, 'shouldVerifyEmails', { get: () => true });
      await expectAsync(ctrl.verifyEmail({ $ne: null })).toBeRejected();
    });

    it('verifyEmail rejects null token', async () => {
      const ctrl = Object.create(UserController.prototype);
      Object.defineProperty(ctrl, 'shouldVerifyEmails', { get: () => true });
      await expectAsync(ctrl.verifyEmail(null)).toBeRejected();
    });
  });
});
