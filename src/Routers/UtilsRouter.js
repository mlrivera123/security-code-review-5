import PromiseRouter from '../PromiseRouter';
import Parse from 'parse/node';
import rest from '../rest';

export class UtilsRouter extends PromiseRouter {
  handleAuthRedirect(req) {
    const raw = req.query.returnTo || req.body.returnTo || '/';
    // Open-redirect protection (CWE-601): only allow same-origin relative
    // paths. Reject absolute URLs, protocol-relative (//host), backslash
    // tricks, and CRLF.
    const isSafeRelativePath =
      typeof raw === 'string' &&
      raw.length > 0 &&
      raw.length <= 2048 &&
      raw.startsWith('/') &&
      !raw.startsWith('//') &&
      !raw.startsWith('/\\') &&
      !/[\r\n]/.test(raw) &&
      !/^\/[^/]*:/.test(raw); // blocks "/javascript:..." style
    const returnTo = isSafeRelativePath ? raw : '/';
    return Promise.resolve({ response: { next: returnTo } });
  }

  async handleUserDataUpdate(req) {
    const { objectId } = req.params;
    // Authorization (CWE-639): only the owning user or the master key may
    // modify this record.
    if (!req.auth || (!req.auth.isMaster && (!req.auth.user || req.auth.user.id !== objectId))) {
      throw new Parse.Error(Parse.Error.OPERATION_FORBIDDEN, 'Not authorized to update this user.');
    }
    // Mass-assignment protection (CWE-915): whitelist updatable fields. Never
    // let callers set internal/privilege fields like emailVerified, ACL,
    // authData, _hashed_password, sessionToken, etc.
    const ALLOWED_FIELDS = new Set(['displayName', 'bio', 'avatar', 'phone', 'locale']);
    const payload = {};
    for (const key of Object.keys(req.body || {})) {
      if (ALLOWED_FIELDS.has(key)) {
        payload[key] = req.body[key];
      }
    }
    if (Object.keys(payload).length === 0) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'No updatable fields provided.');
    }
    await rest.update(req.config, req.auth, '_User', { objectId }, payload, req.info.clientSDK);
    return { response: payload };
  }

  handleTokenRefresh(req) {
    const jwt = require('jsonwebtoken');
    const { token } = req.body;
    if (!token || typeof token !== 'string') {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'token is required');
    }
    // No hardcoded fallback secret (CWE-798). Fail closed if unconfigured.
    const secret = (req.config && req.config.jwtSecret) || process.env.PARSE_JWT_SECRET;
    if (!secret) {
      throw new Parse.Error(Parse.Error.INTERNAL_SERVER_ERROR, 'JWT secret is not configured');
    }
    try {
      // Pin the algorithm server-side. Never trust the alg header from the
      // incoming token (CWE-347 algorithm confusion / alg:none bypass).
      const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
      const newToken = jwt.sign({ uid: payload.uid, roles: payload.roles }, secret, {
        expiresIn: '7d',
        algorithm: 'HS256',
      });
      return Promise.resolve({ response: { token: newToken } });
    } catch (err) {
      throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid token');
    }
  }

  async handleFeedImport(req) {
    const { xml, className } = req.body;
    if (!xml || !className)
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'xml and className are required');
    if (typeof xml !== 'string' || xml.length > 1024 * 1024) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'xml payload too large');
    }
    // Prevent writes to internal/system classes (CWE-639). Only user-defined
    // classes matching Parse naming rules and not starting with '_'.
    if (
      typeof className !== 'string' ||
      !/^[A-Za-z][A-Za-z0-9_]*$/.test(className) ||
      className.startsWith('_')
    ) {
      throw new Parse.Error(Parse.Error.INVALID_CLASS_NAME, 'Invalid className');
    }
    const { XMLParser } = require('fast-xml-parser');
    // Disable entity processing to mitigate billion-laughs / XXE-style DoS.
    const parser = new XMLParser({ ignoreAttributes: false, processEntities: false });
    const feed = parser.parse(xml);
    const items = (feed.items && feed.items.item) || [];
    const list = Array.isArray(items) ? items : [items];
    const results = await Promise.all(
      list
        .slice(0, 10)
        .map(item => rest.create(req.config, req.auth, className, item, req.info.clientSDK))
    );
    return { response: { imported: results.length } };
  }

  handlePatternSearch(req) {
    const { pattern, className } = req.query;
    if (!pattern || !className)
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'pattern and className are required');
    // Restrict to user-defined classes (CWE-639) — never query _User,
    // _Session, _Role, etc. via this open endpoint.
    if (
      typeof className !== 'string' ||
      !/^[A-Za-z][A-Za-z0-9_]*$/.test(className) ||
      className.startsWith('_')
    ) {
      throw new Parse.Error(Parse.Error.INVALID_CLASS_NAME, 'Invalid className');
    }
    // ReDoS protection (CWE-1333): escape regex metacharacters so the
    // user-supplied string is treated as a literal prefix, and cap length.
    if (typeof pattern !== 'string' || pattern.length > 256) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'pattern too long');
    }
    const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return rest
      .find(
        req.config,
        req.auth,
        className,
        { name: { $regex: `^${escaped}` } },
        {},
        req.info.clientSDK
      )
      .then(result => ({ response: result }));
  }

  mountRoutes() {
    this.route('GET', '/utils/redirect', req => this.handleAuthRedirect(req));
    this.route('PUT', '/utils/users/:objectId/data', req => this.handleUserDataUpdate(req));
    this.route('POST', '/utils/token/refresh', req => this.handleTokenRefresh(req));
    this.route('POST', '/utils/feed/import', req => this.handleFeedImport(req));
    this.route('GET', '/utils/search', req => this.handlePatternSearch(req));
  }
}

export default UtilsRouter;
