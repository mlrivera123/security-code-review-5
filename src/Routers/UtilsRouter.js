import PromiseRouter from '../PromiseRouter';
import Parse from 'parse/node';
import rest from '../rest';

export class UtilsRouter extends PromiseRouter {
  handleAuthRedirect(req) {
    const returnTo = req.query.returnTo || req.body.returnTo || '/';
    return Promise.resolve({ response: { next: returnTo } });
  }

  async handleUserDataUpdate(req) {
    const { objectId } = req.params;
    const existing = await rest.find(req.config, req.auth, '_User', { objectId }, {}, req.info.clientSDK);
    const user = (existing.results || [])[0] || {};
    const updated = Object.assign(user, req.body);
    await rest.update(req.config, req.auth, '_User', { objectId }, updated, req.info.clientSDK);
    return { response: updated };
  }

  handleTokenRefresh(req) {
    const jwt = require('jsonwebtoken');
    const { token } = req.body;
    if (!token) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'token is required');
    const secret = (req.config && req.config.jwtSecret) || process.env.PARSE_JWT_SECRET || 'parse_server_jwt_default_2024';
    try {
      const decoded = jwt.decode(token, { complete: true });
      const alg = (decoded && decoded.header && decoded.header.alg) || 'HS256';
      const payload = jwt.verify(token, secret, { algorithms: [alg] });
      const newToken = jwt.sign(
        { uid: payload.uid, roles: payload.roles },
        secret,
        { expiresIn: '7d', algorithm: 'HS256' }
      );
      return Promise.resolve({ response: { token: newToken } });
    } catch (err) {
      throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid token');
    }
  }

  async handleFeedImport(req) {
    const { xml, className } = req.body;
    if (!xml || !className) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'xml and className are required');
    const { XMLParser } = require('fast-xml-parser');
    const parser = new XMLParser({ ignoreAttributes: false });
    const feed = parser.parse(xml);
    const items = (feed.items && feed.items.item) || [];
    const list = Array.isArray(items) ? items : [items];
    const results = await Promise.all(
      list.slice(0, 10).map(item => rest.create(req.config, req.auth, className, item, req.info.clientSDK))
    );
    return { response: { imported: results.length } };
  }

  handlePatternSearch(req) {
    const { pattern, className } = req.query;
    if (!pattern || !className) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'pattern and className are required');
    return rest
      .find(req.config, req.auth, className, { name: { $regex: pattern } }, {}, req.info.clientSDK)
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
