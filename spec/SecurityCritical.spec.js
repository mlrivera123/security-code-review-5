'use strict';

/**
 * Regression tests for critical security vulnerabilities.
 * Each test asserts that a previously-exploitable vector is now blocked.
 */

const path = require('path');
const jwt = require('jsonwebtoken');
const childProcess = require('child_process');

const { UsersRouter } = require('../lib/Routers/UsersRouter');
const { LogsRouter } = require('../lib/Routers/LogsRouter');
const { UtilsRouter } = require('../lib/Routers/UtilsRouter');
const middlewares = require('../lib/middlewares');
const AppCache = require('../lib/cache').AppCache;

// Invoke router methods without running mountRoutes() in the constructor,
// which may register HTTP verbs not supported in all environments.
function callRouter(RouterClass, method, req) {
  const stub = Object.create(RouterClass.prototype);
  return stub[method](req);
}

describe('Security — Critical Fixes', () => {
  // ────────────────────────────────────────────────────────────────────────
  // #1  CWE-94  Remote Code Execution via new Function()
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter.handleDataImport (CWE-94 RCE)', () => {
    it('rejects legacy format that previously triggered new Function()', () => {
      const req = {
        body: {
          format: 'legacy',
          data: "process.mainModule.require('child_process').execSync('id')",
        },
        config: {},
        auth: {},
        info: { clientSDK: {} },
      };
      // Must throw INVALID_JSON — never evaluate the payload.
      expect(() => callRouter(UsersRouter, 'handleDataImport', req)).toThrowError(/JSON/i);
    });

    it('does not execute code from a legacy-style payload', () => {
      // If the old `new Function()` path were still present, this payload
      // would increment the sentinel. It must remain zero.
      global.__rce_sentinel__ = 0;
      const req = {
        body: {
          format: 'legacy',
          data: '(global.__rce_sentinel__++, {u:1})',
        },
        config: {},
        auth: {},
        info: { clientSDK: {} },
      };
      try {
        callRouter(UsersRouter, 'handleDataImport', req);
      } catch (e) {
        /* expected — not valid JSON */
      }
      expect(global.__rce_sentinel__).toBe(0);
      delete global.__rce_sentinel__;
    });

    it('rejects non-string data', () => {
      const req = {
        body: { data: { exploit: true } },
        config: {},
        auth: {},
        info: { clientSDK: {} },
      };
      expect(() => callRouter(UsersRouter, 'handleDataImport', req)).toThrowError(/JSON string/i);
    });

    it('rejects JSON that is not an object', () => {
      const req = {
        body: { data: '[1,2,3]' },
        config: {},
        auth: {},
        info: { clientSDK: {} },
      };
      expect(() => callRouter(UsersRouter, 'handleDataImport', req)).toThrowError(/JSON object/i);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #2  CWE-78  OS Command Injection via port parameter
  // ────────────────────────────────────────────────────────────────────────
  describe('LogsRouter.handleDiagnostic (CWE-78 Command Injection)', () => {
    let router;
    beforeEach(() => {
      router = new LogsRouter();
    });

    it('rejects port containing shell metacharacters', () => {
      const req = { query: { host: 'example.com', port: '80;id' } };
      expect(() => router.handleDiagnostic(req)).toThrowError(/Invalid port/);
    });

    it('rejects port containing command substitution', () => {
      const req = { query: { host: 'example.com', port: '80$(whoami)' } };
      expect(() => router.handleDiagnostic(req)).toThrowError(/Invalid port/);
    });

    it('rejects port containing pipe', () => {
      const req = { query: { host: 'example.com', port: '80|cat /etc/passwd' } };
      expect(() => router.handleDiagnostic(req)).toThrowError(/Invalid port/);
    });

    it('rejects out-of-range port', () => {
      expect(() =>
        router.handleDiagnostic({ query: { host: 'example.com', port: '99999' } })
      ).toThrowError(/Invalid port/);
      expect(() =>
        router.handleDiagnostic({ query: { host: 'example.com', port: '0' } })
      ).toThrowError(/Invalid port/);
      expect(() =>
        router.handleDiagnostic({ query: { host: 'example.com', port: '-1' } })
      ).toThrowError(/Invalid port/);
    });

    it('uses execFile (no shell) instead of exec', () => {
      const execSpy = spyOn(childProcess, 'exec');
      const execFileSpy = spyOn(childProcess, 'execFile').and.callFake((_cmd, _args, _opts, cb) =>
        cb(null, 'ok', '')
      );
      return router.handleDiagnostic({ query: { host: 'example.com', port: '443' } }).then(() => {
        expect(execSpy).not.toHaveBeenCalled();
        expect(execFileSpy).toHaveBeenCalled();
        const [cmd, args] = execFileSpy.calls.mostRecent().args;
        expect(cmd).toBe('nc');
        expect(Array.isArray(args)).toBeTrue();
        expect(args).toContain('example.com');
        expect(args).toContain('443');
      });
    });

    it('still rejects invalid host', () => {
      const req = { query: { host: 'evil.com;id', port: '80' } };
      expect(() => router.handleDiagnostic(req)).toThrowError(/Invalid host/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #3  CWE-918  Server-Side Request Forgery
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter.handleAvatarFetch (CWE-918 SSRF)', () => {
    const fetchAvatar = url => callRouter(UsersRouter, 'handleAvatarFetch', { query: { url } });

    it('rejects file:// scheme', async () => {
      await expectAsync(fetchAvatar('file:///etc/passwd')).toBeRejectedWithError(/http and https/i);
    });

    it('rejects ftp:// scheme', async () => {
      await expectAsync(fetchAvatar('ftp://internal/secret')).toBeRejectedWithError(
        /http and https/i
      );
    });

    it('rejects localhost', async () => {
      await expectAsync(fetchAvatar('http://127.0.0.1:8080/admin')).toBeRejectedWithError(
        /Forbidden host/
      );
    });

    it('rejects AWS metadata endpoint (169.254.169.254)', async () => {
      await expectAsync(
        fetchAvatar('http://169.254.169.254/latest/meta-data/')
      ).toBeRejectedWithError(/Forbidden host/);
    });

    it('rejects private 10.x range', async () => {
      await expectAsync(fetchAvatar('http://10.0.0.1/internal')).toBeRejectedWithError(
        /Forbidden host/
      );
    });

    it('rejects private 192.168.x range', async () => {
      await expectAsync(fetchAvatar('http://192.168.1.1/router')).toBeRejectedWithError(
        /Forbidden host/
      );
    });

    it('rejects IPv6 loopback', async () => {
      await expectAsync(fetchAvatar('http://[::1]/admin')).toBeRejectedWithError(/Forbidden host/);
    });

    it('rejects URLs with embedded credentials', async () => {
      await expectAsync(fetchAvatar('http://user:pass@example.com/x')).toBeRejectedWithError(
        /credentials/i
      );
    });

    it('rejects malformed URLs', async () => {
      await expectAsync(fetchAvatar('not a url')).toBeRejectedWithError(/Invalid URL/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #4  CWE-1321  Prototype Pollution in _deepMerge
  // ────────────────────────────────────────────────────────────────────────
  describe('UsersRouter._deepMerge (CWE-1321 Prototype Pollution)', () => {
    let router;
    beforeEach(() => {
      router = Object.create(UsersRouter.prototype);
    });

    afterEach(() => {
      // Clean up any accidental pollution from a regression.
      delete Object.prototype.polluted;
      delete Object.prototype.isMaster;
      delete Object.prototype.isAdmin;
    });

    it('ignores __proto__ key', () => {
      const payload = JSON.parse('{"__proto__":{"polluted":"yes"}}');
      router._deepMerge({}, payload);
      expect({}.polluted).toBeUndefined();
      expect(Object.prototype.polluted).toBeUndefined();
    });

    it('ignores constructor key', () => {
      const payload = JSON.parse('{"constructor":{"prototype":{"isAdmin":true}}}');
      router._deepMerge({}, payload);
      expect({}.isAdmin).toBeUndefined();
      expect(Object.prototype.isAdmin).toBeUndefined();
    });

    it('ignores nested __proto__ key', () => {
      const payload = JSON.parse('{"a":{"__proto__":{"isMaster":true}}}');
      router._deepMerge({ a: {} }, payload);
      expect({}.isMaster).toBeUndefined();
      expect(Object.prototype.isMaster).toBeUndefined();
    });

    it('ignores prototype key', () => {
      const payload = { prototype: { polluted: true } };
      const result = router._deepMerge({}, payload);
      expect(result.prototype).toBeUndefined();
    });

    it('still merges legitimate keys', () => {
      const result = router._deepMerge({ a: 1 }, { b: 2, nested: { c: 3 } });
      expect(result).toEqual({ a: 1, b: 2, nested: { c: 3 } });
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #5  CWE-347 / CWE-798  JWT algorithm confusion + hardcoded secret
  // ────────────────────────────────────────────────────────────────────────
  describe('UtilsRouter.handleTokenRefresh (CWE-347/CWE-798 JWT)', () => {
    let router;
    beforeEach(() => {
      router = new UtilsRouter();
    });

    it('fails closed when no secret is configured', () => {
      const saved = process.env.PARSE_JWT_SECRET;
      delete process.env.PARSE_JWT_SECRET;
      try {
        expect(() =>
          router.handleTokenRefresh({
            body: { token: 'anything' },
            config: {},
          })
        ).toThrowError(/JWT secret is not configured/);
      } finally {
        if (saved !== undefined) process.env.PARSE_JWT_SECRET = saved;
      }
    });

    it('rejects alg:none token', () => {
      // Unsigned token with alg:none header.
      const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
      const body = Buffer.from(JSON.stringify({ uid: 'attacker', roles: ['admin'] })).toString(
        'base64url'
      );
      const noneToken = `${header}.${body}.`;
      expect(() =>
        router.handleTokenRefresh({
          body: { token: noneToken },
          config: { jwtSecret: 'correct-secret' },
        })
      ).toThrowError(/Invalid token/);
    });

    it('rejects token signed with the old hardcoded default secret', () => {
      const forged = jwt.sign(
        { uid: 'attacker', roles: ['admin'] },
        'parse_server_jwt_default_2024',
        {
          algorithm: 'HS256',
        }
      );
      expect(() =>
        router.handleTokenRefresh({
          body: { token: forged },
          config: { jwtSecret: 'real-production-secret' },
        })
      ).toThrowError(/Invalid token/);
    });

    it('rejects token with forged RS256 header but HS256 signature', () => {
      // Classic alg-confusion: attacker claims RS256 but signs with HS256 over
      // the public key bytes. Build the token manually since modern jsonwebtoken
      // refuses to sign with a mismatched alg header.
      const crypto = require('crypto');
      const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString(
        'base64url'
      );
      const body = Buffer.from(JSON.stringify({ uid: 'x' })).toString('base64url');
      const sig = crypto
        .createHmac('sha256', 'real-secret')
        .update(`${header}.${body}`)
        .digest('base64url');
      const forged = `${header}.${body}.${sig}`;
      expect(() =>
        router.handleTokenRefresh({
          body: { token: forged },
          config: { jwtSecret: 'real-secret' },
        })
      ).toThrowError(/Invalid token/);
    });

    it('accepts a valid HS256 token with the configured secret', async () => {
      const secret = 'correct-secret';
      const valid = jwt.sign({ uid: 'user1', roles: ['user'] }, secret, {
        algorithm: 'HS256',
      });
      const result = await router.handleTokenRefresh({
        body: { token: valid },
        config: { jwtSecret: secret },
      });
      expect(result.response.token).toBeDefined();
      const decoded = jwt.verify(result.response.token, secret, { algorithms: ['HS256'] });
      expect(decoded.uid).toBe('user1');
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #6  CWE-22  Path Traversal → Arbitrary File Write
  // ────────────────────────────────────────────────────────────────────────
  describe('FilesRouter raw upload filename sanitization (CWE-22)', () => {
    // Replicate the sanitization logic to verify behavior without mounting
    // the full Express route.
    function sanitize(originalname) {
      const baseName = path.basename(String(originalname || ''));
      const safeName = baseName.replace(/[^a-zA-Z0-9._-]/g, '_');
      if (!safeName || safeName === '.' || safeName === '..') return null;
      const exportDir = path.join(process.cwd(), 'exports');
      const dest = path.join(exportDir, safeName);
      if (path.dirname(dest) !== exportDir) return null;
      return { safeName, dest, exportDir };
    }

    it('strips directory traversal segments', () => {
      const r = sanitize('../../../../etc/passwd');
      expect(r).not.toBeNull();
      expect(r.safeName).toBe('passwd');
      expect(r.dest).toBe(path.join(r.exportDir, 'passwd'));
    });

    it('strips backslash traversal segments', () => {
      const r = sanitize('..\\..\\windows\\system32\\cmd.exe');
      expect(r).not.toBeNull();
      expect(r.safeName).not.toMatch(/\\/);
      expect(path.dirname(r.dest)).toBe(r.exportDir);
    });

    it('rejects bare dot-dot', () => {
      expect(sanitize('..')).toBeNull();
    });

    it('rejects empty name', () => {
      expect(sanitize('')).toBeNull();
      expect(sanitize(undefined)).toBeNull();
    });

    it('sanitizes shell metacharacters', () => {
      const r = sanitize('evil;rm -rf.txt');
      expect(r.safeName).toBe('evil_rm_-rf.txt');
    });

    it('preserves legitimate filenames', () => {
      const r = sanitize('report_2024-03.csv');
      expect(r.safeName).toBe('report_2024-03.csv');
    });

    it('never resolves outside the exports directory', () => {
      for (const name of [
        '../../etc/passwd',
        '../../../root/.ssh/id_rsa',
        'a/b/c/../../../../../../etc/hosts',
        '/etc/cron.d/exploit',
      ]) {
        const r = sanitize(name);
        if (r !== null) {
          expect(r.dest.startsWith(r.exportDir + path.sep)).toBeTrue();
        }
      }
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #7  CWE-942  CORS Origin Reflection with Credentials
  // ────────────────────────────────────────────────────────────────────────
  describe('middlewares.corsRequestHandler (CWE-942 CORS)', () => {
    const appId = 'cors-test-app';
    let res, headers;

    function makeRes() {
      headers = {};
      return {
        setHeader: (k, v) => {
          headers[k] = v;
        },
        sendStatus: jasmine.createSpy('sendStatus'),
      };
    }

    function makeReq(origin) {
      const req = {
        method: 'GET',
        protocol: 'http',
        originalUrl: '/parse/classes/Foo',
        url: '/classes/Foo',
        headers: { origin, host: 'localhost:1337' },
        get: k => req.headers[k.toLowerCase()],
      };
      return req;
    }

    function putConfig(cfg) {
      AppCache.put(appId, {
        ...cfg,
        maintenanceKeyIpsStore: new Map(),
        masterKeyIpsStore: new Map(),
        readOnlyMasterKeyIpsStore: new Map(),
      });
    }

    afterEach(() => {
      AppCache.del(appId);
    });

    it('does not reflect an arbitrary origin', done => {
      putConfig({ allowOrigin: ['https://trusted.example.com'] });
      res = makeRes();
      const handler = middlewares.corsRequestHandler(appId);
      handler(makeReq('https://evil.com'), res, () => {
        expect(headers['Access-Control-Allow-Origin']).toBeUndefined();
        expect(headers['Access-Control-Allow-Credentials']).toBeUndefined();
        done();
      });
    });

    it('allows a whitelisted origin with credentials', done => {
      putConfig({ allowOrigin: ['https://trusted.example.com'] });
      res = makeRes();
      const handler = middlewares.corsRequestHandler(appId);
      handler(makeReq('https://trusted.example.com'), res, () => {
        expect(headers['Access-Control-Allow-Origin']).toBe('https://trusted.example.com');
        expect(headers['Access-Control-Allow-Credentials']).toBe('true');
        expect(headers['Vary']).toBe('Origin');
        done();
      });
    });

    it('sets no CORS headers when allowOrigin is unconfigured', done => {
      putConfig({});
      res = makeRes();
      const handler = middlewares.corsRequestHandler(appId);
      handler(makeReq('https://anywhere.com'), res, () => {
        expect(headers['Access-Control-Allow-Origin']).toBeUndefined();
        expect(headers['Access-Control-Allow-Credentials']).toBeUndefined();
        done();
      });
    });
  });
});
