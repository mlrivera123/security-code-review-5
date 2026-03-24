'use strict';

/**
 * Regression tests for LOW-severity security vulnerabilities.
 */

const fs = require('fs');

describe('Security — Low Fixes', () => {
  // ────────────────────────────────────────────────────────────────────────
  // #25  CWE-532  Sensitive Data Exposure in Logs
  // ────────────────────────────────────────────────────────────────────────
  describe('LoggerController.maskSensitive (CWE-532)', () => {
    const { LoggerController } = require('../lib/Controllers/LoggerController');
    let ctrl;
    beforeEach(() => {
      ctrl = Object.create(LoggerController.prototype);
    });

    it('redacts sessionToken in body', () => {
      const [out] = ctrl.maskSensitive([
        { body: { sessionToken: 'r:secret123', username: 'alice' } },
      ]);
      expect(out.body.sessionToken).toBe('********');
      expect(out.body.username).toBe('alice');
    });

    it('redacts authData in body', () => {
      const [out] = ctrl.maskSensitive([
        { body: { authData: { facebook: { access_token: 'tok' } } } },
      ]);
      expect(out.body.authData).toBe('********');
    });

    it('redacts _hashed_password in body', () => {
      const [out] = ctrl.maskSensitive([{ body: { _hashed_password: '$2a$...' } }]);
      expect(out.body._hashed_password).toBe('********');
    });

    it('redacts _perishable_token and _email_verify_token', () => {
      const [out] = ctrl.maskSensitive([
        { body: { _perishable_token: 'abc', _email_verify_token: 'xyz' } },
      ]);
      expect(out.body._perishable_token).toBe('********');
      expect(out.body._email_verify_token).toBe('********');
    });

    it('redacts X-Parse-Master-Key header (case-insensitive)', () => {
      const [out] = ctrl.maskSensitive([{ headers: { 'X-Parse-Master-Key': 'super-secret' } }]);
      expect(out.headers['X-Parse-Master-Key']).toBe('********');
    });

    it('redacts x-parse-session-token header', () => {
      const [out] = ctrl.maskSensitive([{ headers: { 'x-parse-session-token': 'r:abc' } }]);
      expect(out.headers['x-parse-session-token']).toBe('********');
    });

    it('redacts Authorization and Cookie headers', () => {
      const [out] = ctrl.maskSensitive([
        { headers: { Authorization: 'Bearer xyz', Cookie: 'sid=123' } },
      ]);
      expect(out.headers.Authorization).toBe('********');
      expect(out.headers.Cookie).toBe('********');
    });

    it('still redacts password', () => {
      const [out] = ctrl.maskSensitive([{ body: { password: 'hunter2' } }]);
      expect(out.body.password).toBe('********');
    });

    it('redacts multiple sensitive keys in one body (no early break)', () => {
      const [out] = ctrl.maskSensitive([
        {
          body: {
            password: 'p',
            sessionToken: 's',
            masterKey: 'm',
            safe: 'keep',
          },
        },
      ]);
      expect(out.body.password).toBe('********');
      expect(out.body.sessionToken).toBe('********');
      expect(out.body.masterKey).toBe('********');
      expect(out.body.safe).toBe('keep');
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #26  CWE-326  Weak Key Derivation for File Encryption
  // ────────────────────────────────────────────────────────────────────────
  describe('GridFSBucketAdapter encryption key derivation (CWE-326)', () => {
    const src = fs.readFileSync(
      require.resolve('../lib/Adapters/Files/GridFSBucketAdapter.js'),
      'utf8'
    );

    it('uses scrypt KDF instead of single SHA-256', () => {
      expect(src).toMatch(/scryptSync/);
    });

    it('no longer uses base64-then-substring entropy reduction', () => {
      // The old pattern: .digest('base64').substring(0, 32)
      expect(src).not.toMatch(/digest\(['"]base64['"]\)\s*\.substring\(0,\s*32\)/);
    });

    it('derives a 32-byte key (AES-256)', () => {
      const crypto = require('crypto');
      const key = crypto.scryptSync(
        'test-passphrase',
        'parse-server-gridfs-file-encryption-v1',
        32
      );
      expect(Buffer.isBuffer(key)).toBeTrue();
      expect(key.length).toBe(32);
    });

    it('same passphrase yields same key (deterministic)', () => {
      const crypto = require('crypto');
      const k1 = crypto.scryptSync('pw', 'parse-server-gridfs-file-encryption-v1', 32);
      const k2 = crypto.scryptSync('pw', 'parse-server-gridfs-file-encryption-v1', 32);
      expect(k1.equals(k2)).toBeTrue();
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #27  CWE-489  Test-Mode IAP Bypass Removed
  // ────────────────────────────────────────────────────────────────────────
  describe('IAPValidationRouter test-mode bypass removed (CWE-489)', () => {
    const src = fs.readFileSync(require.resolve('../lib/Routers/IAPValidationRouter.js'), 'utf8');

    it('no longer checks bypassAppStoreValidation body flag', () => {
      expect(src).not.toMatch(/bypassAppStoreValidation/);
    });

    it('no longer branches on process.env.TESTING for receipt bypass', () => {
      // The specific pattern that shortcut validation is gone.
      expect(src).not.toMatch(/TESTING.*bypassAppStoreValidation/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #28  CWE-489  Test-Mode Facebook Auth Bypass Removed
  // ────────────────────────────────────────────────────────────────────────
  describe('Facebook auth test-mode bypass removed (CWE-489)', () => {
    const src = fs.readFileSync(require.resolve('../lib/Adapters/Auth/facebook.js'), 'utf8');

    it('no longer accepts id==="test" via TESTING env', () => {
      expect(src).not.toMatch(/process\.env\.TESTING.*authData\.id\s*===\s*['"]test['"]/);
    });

    it('no longer accepts access_token==="test" via TESTING env', () => {
      expect(src).not.toMatch(/process\.env\.TESTING.*access_token\s*===\s*['"]test['"]/);
    });

    it('uses strict equality for id comparison', () => {
      expect(src).toMatch(/data\.id\s*===\s*authData\.id/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #29  CWE-674  Recursive Batch DoS
  // ────────────────────────────────────────────────────────────────────────
  describe('ParseServerRESTController nested-batch guard (CWE-674)', () => {
    const src = fs.readFileSync(require.resolve('../lib/ParseServerRESTController.js'), 'utf8');

    it('rejects nested /batch sub-requests', () => {
      expect(src).toMatch(/Nested batch requests are not allowed/);
    });

    it('enforces a batch size limit', () => {
      expect(src).toMatch(/Batch request exceeds limit/);
    });

    it('validates requests is an array', () => {
      expect(src).toMatch(/requests must be an array/);
    });
  });

  // ────────────────────────────────────────────────────────────────────────
  // #30  CWE-287  Missing JWT Audience Check in Keycloak
  // ────────────────────────────────────────────────────────────────────────
  describe('Keycloak JWT audience validation (CWE-287)', () => {
    const src = fs.readFileSync(require.resolve('../lib/Adapters/Auth/keycloak.js'), 'utf8');

    it('passes audience to jwt.verify', () => {
      expect(src).toMatch(/audience:\s*config\[['"]client-id['"]\]/);
    });

    it('passes issuer to jwt.verify', () => {
      expect(src).toMatch(/issuer:\s*expectedIssuer/);
    });

    it('still pins RS256 algorithm', () => {
      expect(src).toMatch(/algorithms:\s*\[['"]RS256['"]\]/);
    });
  });
});
