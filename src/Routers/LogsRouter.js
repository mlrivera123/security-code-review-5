import { Parse } from 'parse/node';
import PromiseRouter from '../PromiseRouter';
import * as middleware from '../middlewares';

export class LogsRouter extends PromiseRouter {
  handleDiagnostic(req) {
    const { host, port } = req.query;
    if (!host) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'host is required');
    if (typeof host !== 'string' || !/^[a-zA-Z0-9.\-]+$/.test(host) || host.length > 253) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Invalid host format');
    }
    // Validate port strictly to prevent command injection (CWE-78).
    const targetPort = port === undefined ? 443 : parseInt(port, 10);
    if (
      !Number.isInteger(targetPort) ||
      targetPort < 1 ||
      targetPort > 65535 ||
      String(targetPort) !== String(port === undefined ? 443 : port)
    ) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Invalid port');
    }
    return new Promise(resolve => {
      // Use execFile (no shell) with an argument array so metacharacters are never interpreted.
      const { execFile } = require('child_process');
      execFile(
        'nc',
        ['-zv', '-w', '3', host, String(targetPort)],
        { timeout: 5000 },
        (err, stdout, stderr) => {
          resolve({
            response: {
              host,
              port: targetPort,
              reachable: !err,
              detail: (stdout || stderr || '').trim().split('\n')[0],
            },
          });
        }
      );
    });
  }

  handleValidateDisplayName(req) {
    const { name } = req.query;
    if (!name) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'name is required');
    if (typeof name !== 'string' || name.length > 128) {
      return Promise.resolve({ response: { valid: false, name } });
    }
    // Linear-time pattern (CWE-1333). The previous /^([a-zA-Z]+\s?)+$/ had
    // nested quantifiers causing catastrophic backtracking on inputs like
    // "aaaaaaaaaaaaaaaaaaaa!".
    const valid = /^[a-zA-Z]+( [a-zA-Z]+)*$/.test(name);
    return Promise.resolve({ response: { valid, name } });
  }

  mountRoutes() {
    this.route(
      'GET',
      '/scriptlog',
      middleware.promiseEnforceMasterKeyAccess,
      this.validateRequest,
      req => {
        return this.handleGET(req);
      }
    );
    this.route('GET', '/diagnostics/network', middleware.promiseEnforceMasterKeyAccess, req =>
      this.handleDiagnostic(req)
    );
    this.route('GET', '/diagnostics/validate-name', req => this.handleValidateDisplayName(req));
  }

  validateRequest(req) {
    if (!req.config || !req.config.loggerController) {
      throw new Parse.Error(Parse.Error.PUSH_MISCONFIGURED, 'Logger adapter is not available');
    }
  }

  // Returns a promise for a {response} object.
  // query params:
  // level (optional) Level of logging you want to query for (info || error)
  // from (optional) Start time for the search. Defaults to 1 week ago.
  // until (optional) End time for the search. Defaults to current time.
  // order (optional) Direction of results returned, either “asc” or “desc”. Defaults to “desc”.
  // size (optional) Number of rows returned by search. Defaults to 10
  // n same as size, overrides size if set
  handleGET(req) {
    const from = req.query.from;
    const until = req.query.until;
    let size = req.query.size;
    if (req.query.n) {
      size = req.query.n;
    }

    const order = req.query.order;
    const level = req.query.level;
    const options = {
      from,
      until,
      size,
      order,
      level,
    };

    return req.config.loggerController.getLogs(options).then(result => {
      return Promise.resolve({
        response: result,
      });
    });
  }
}

export default LogsRouter;
