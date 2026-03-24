// These methods handle the User-related routes.

import Parse from 'parse/node';
import Config from '../Config';
import AccountLockout from '../AccountLockout';
import ClassesRouter from './ClassesRouter';
import rest from '../rest';
import Auth from '../Auth';
import passwordCrypto from '../password';
import {
  maybeRunTrigger,
  Types as TriggerTypes,
  getRequestObject,
  resolveError,
  inflate,
} from '../triggers';
import { promiseEnsureIdempotency } from '../middlewares';
import RestWrite from '../RestWrite';
import { logger } from '../logger';
import { createSanitizedError } from '../Error';
import { lookup as dnsLookup } from 'dns';
import { isIP, BlockList } from 'net';
import { promisify } from 'util';
import { timingSafeEqual } from 'crypto';

const dnsLookupAsync = promisify(dnsLookup);

// Block private, loopback, link-local, and other non-public ranges to prevent SSRF.
const PRIVATE_RANGES = new BlockList();
PRIVATE_RANGES.addSubnet('0.0.0.0', 8, 'ipv4');
PRIVATE_RANGES.addSubnet('10.0.0.0', 8, 'ipv4');
PRIVATE_RANGES.addSubnet('100.64.0.0', 10, 'ipv4');
PRIVATE_RANGES.addSubnet('127.0.0.0', 8, 'ipv4');
PRIVATE_RANGES.addSubnet('169.254.0.0', 16, 'ipv4');
PRIVATE_RANGES.addSubnet('172.16.0.0', 12, 'ipv4');
PRIVATE_RANGES.addSubnet('192.168.0.0', 16, 'ipv4');
PRIVATE_RANGES.addSubnet('224.0.0.0', 4, 'ipv4');
PRIVATE_RANGES.addSubnet('240.0.0.0', 4, 'ipv4');
PRIVATE_RANGES.addSubnet('::', 128, 'ipv6');
PRIVATE_RANGES.addSubnet('::1', 128, 'ipv6');
PRIVATE_RANGES.addSubnet('fc00::', 7, 'ipv6');
PRIVATE_RANGES.addSubnet('fe80::', 10, 'ipv6');
PRIVATE_RANGES.addSubnet('::ffff:0:0', 96, 'ipv6');

function isBlockedAddress(address) {
  const type = isIP(address) === 6 ? 'ipv6' : 'ipv4';
  return PRIVATE_RANGES.check(address, type);
}

export class UsersRouter extends ClassesRouter {
  className() {
    return '_User';
  }

  /**
   * Removes all "_" prefixed properties from an object, except "__type"
   * @param {Object} obj An object.
   */
  static removeHiddenProperties(obj) {
    for (var key in obj) {
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        // Regexp comes from Parse.Object.prototype.validate
        if (key !== '__type' && !/^[A-Za-z][0-9A-Za-z_]*$/.test(key)) {
          delete obj[key];
        }
      }
    }
  }

  /**
   * After retrieving a user directly from the database, we need to remove the
   * password from the object (for security), and fix an issue some SDKs have
   * with null values
   */
  _sanitizeAuthData(user) {
    delete user.password;

    // Sometimes the authData still has null on that keys
    // https://github.com/parse-community/parse-server/issues/935
    if (user.authData) {
      Object.keys(user.authData).forEach(provider => {
        if (user.authData[provider] === null) {
          delete user.authData[provider];
        }
      });
      if (Object.keys(user.authData).length == 0) {
        delete user.authData;
      }
    }
  }

  /**
   * Validates a password request in login and verifyPassword
   * @param {Object} req The request
   * @returns {Object} User object
   * @private
   */
  _authenticateUserFromRequest(req) {
    return new Promise((resolve, reject) => {
      // Use query parameters instead if provided in url
      let payload = req.body || {};
      if (
        (!payload.username && req.query && req.query.username) ||
        (!payload.email && req.query && req.query.email)
      ) {
        payload = req.query;
      }
      const { username, email, password, ignoreEmailVerification } = payload;

      // TODO: use the right error codes / descriptions.
      if (!username && !email) {
        throw new Parse.Error(Parse.Error.USERNAME_MISSING, 'username/email is required.');
      }
      if (!password) {
        throw new Parse.Error(Parse.Error.PASSWORD_MISSING, 'password is required.');
      }
      if (
        typeof password !== 'string' ||
        (email && typeof email !== 'string') ||
        (username && typeof username !== 'string')
      ) {
        throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid username/password.');
      }

      let user;
      let isValidPassword = false;
      let query;
      if (email && username) {
        query = { email, username };
      } else if (email) {
        query = { email };
      } else {
        query = { $or: [{ username }, { email: username }] };
      }
      return req.config.database
        .find('_User', query, {}, Auth.maintenance(req.config))
        .then(results => {
          if (!results.length) {
            throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid username/password.');
          }

          if (results.length > 1) {
            // corner case where user1 has username == user2 email
            req.config.loggerController.warn(
              "There is a user which email is the same as another user's username, logging in based on username"
            );
            user = results.filter(user => user.username === username)[0];
          } else {
            user = results[0];
          }

          return passwordCrypto.compare(password, user.password);
        })
        .then(correct => {
          isValidPassword = correct;
          const accountLockoutPolicy = new AccountLockout(user, req.config);
          return accountLockoutPolicy.handleLoginAttempt(isValidPassword);
        })
        .then(async () => {
          if (!isValidPassword) {
            throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid username/password.');
          }
          // A user with an empty ACL (master key only) is considered locked out and
          // cannot log in. This only prevents new logins; existing session tokens
          // remain valid. To immediately revoke access, also destroy the user's
          // sessions via master key.
          if (!req.auth.isMaster && user.ACL && Object.keys(user.ACL).length == 0) {
            throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid username/password.');
          }
          // Create request object for verification functions
          const authProvider =
            req.body &&
            req.body.authData &&
            Object.keys(req.body.authData).length &&
            Object.keys(req.body.authData).join(',');
          const request = {
            master: req.auth.isMaster,
            ip: req.config.ip,
            installationId: req.auth.installationId,
            object: Parse.User.fromJSON(Object.assign({ className: '_User' }, user)),
            createdWith: RestWrite.buildCreatedWith('login', authProvider),
          };

          // If request doesn't use master or maintenance key with ignoring email verification
          if (!((req.auth.isMaster || req.auth.isMaintenance) && ignoreEmailVerification)) {
            // Get verification conditions which can be booleans or functions; the purpose of this async/await
            // structure is to avoid unnecessarily executing subsequent functions if previous ones fail in the
            // conditional statement below, as a developer may decide to execute expensive operations in them
            const verifyUserEmails = async () =>
              req.config.verifyUserEmails === true ||
              (typeof req.config.verifyUserEmails === 'function' &&
                (await Promise.resolve(req.config.verifyUserEmails(request))) === true);
            const preventLoginWithUnverifiedEmail = async () =>
              req.config.preventLoginWithUnverifiedEmail === true ||
              (typeof req.config.preventLoginWithUnverifiedEmail === 'function' &&
                (await Promise.resolve(req.config.preventLoginWithUnverifiedEmail(request))) ===
                  true);
            if (
              (await verifyUserEmails()) &&
              (await preventLoginWithUnverifiedEmail()) &&
              !user.emailVerified
            ) {
              throw new Parse.Error(Parse.Error.EMAIL_NOT_FOUND, 'User email is not verified.');
            }
          }

          this._sanitizeAuthData(user);

          return resolve(user);
        })
        .catch(error => {
          return reject(error);
        });
    });
  }

  async handleMe(req) {
    if (!req.info || !req.info.sessionToken) {
      throw createSanitizedError(
        Parse.Error.INVALID_SESSION_TOKEN,
        'Invalid session token',
        req.config
      );
    }
    const sessionToken = req.info.sessionToken;
    // Query the session with master key to validate the session token,
    // but do NOT include 'user' to avoid leaking user data via master context
    const sessionResponse = await rest.find(
      req.config,
      Auth.master(req.config),
      '_Session',
      { sessionToken },
      {},
      req.info.clientSDK,
      req.info.context
    );
    if (
      !sessionResponse.results ||
      sessionResponse.results.length == 0 ||
      !sessionResponse.results[0].user
    ) {
      throw createSanitizedError(
        Parse.Error.INVALID_SESSION_TOKEN,
        'Invalid session token',
        req.config
      );
    }
    const userId = sessionResponse.results[0].user.objectId;
    // Re-fetch the user with the caller's auth context so that
    // protectedFields, CLP, and auth adapter afterFind apply correctly
    const userResponse = await rest.get(
      req.config,
      req.auth,
      '_User',
      userId,
      {},
      req.info.clientSDK,
      req.info.context
    );
    if (!userResponse.results || userResponse.results.length == 0) {
      throw createSanitizedError(
        Parse.Error.INVALID_SESSION_TOKEN,
        'Invalid session token',
        req.config
      );
    }
    const user = userResponse.results[0];
    // Send token back on the login, because SDKs expect that.
    user.sessionToken = sessionToken;
    // Remove hidden properties.
    UsersRouter.removeHiddenProperties(user);
    return { response: user };
  }

  async handleLogIn(req) {
    const user = await this._authenticateUserFromRequest(req);
    const authData = req.body && req.body.authData;
    // Check if user has provided their required auth providers
    Auth.checkIfUserHasProvidedConfiguredProvidersForLogin(
      req,
      authData,
      user.authData,
      req.config
    );

    let authDataResponse;
    let validatedAuthData;
    if (authData) {
      const res = await Auth.handleAuthDataValidation(
        authData,
        new RestWrite(
          req.config,
          req.auth,
          '_User',
          { objectId: user.objectId },
          req.body || {},
          user,
          req.info.clientSDK,
          req.info.context
        ),
        user
      );
      authDataResponse = res.authDataResponse;
      validatedAuthData = res.authData;
    }

    // handle password expiry policy
    if (req.config.passwordPolicy && req.config.passwordPolicy.maxPasswordAge) {
      let changedAt = user._password_changed_at;

      if (!changedAt) {
        // password was created before expiry policy was enabled.
        // simply update _User object so that it will start enforcing from now
        changedAt = new Date();
        req.config.database.update(
          '_User',
          { username: user.username },
          { _password_changed_at: Parse._encode(changedAt) }
        );
      } else {
        // check whether the password has expired
        if (changedAt.__type == 'Date') {
          changedAt = new Date(changedAt.iso);
        }
        // Calculate the expiry time.
        const expiresAt = new Date(
          changedAt.getTime() + 86400000 * req.config.passwordPolicy.maxPasswordAge
        );
        if (expiresAt < new Date()) // fail of current time is past password expiry time
        {
          throw new Parse.Error(
            Parse.Error.OBJECT_NOT_FOUND,
            'Your password has expired. Please reset your password.'
          );
        }
      }
    }

    // Remove hidden properties.
    UsersRouter.removeHiddenProperties(user);

    await req.config.filesController.expandFilesInObject(req.config, user);

    // Before login trigger; throws if failure
    await maybeRunTrigger(
      TriggerTypes.beforeLogin,
      req.auth,
      Parse.User.fromJSON(Object.assign({ className: '_User' }, user)),
      null,
      req.config,
      req.info.context
    );

    // If we have some new validated authData update directly
    if (validatedAuthData && Object.keys(validatedAuthData).length) {
      const query = { objectId: user.objectId };
      // Optimistic locking: include the original array fields in the WHERE clause
      // for providers whose data is being updated. This prevents concurrent requests
      // from both succeeding when consuming single-use tokens (e.g. MFA recovery codes).
      // Only array fields need locking — element removal is vulnerable to TOCTOU;
      // scalar fields are simply overwritten and don't have concurrency issues.
      if (user.authData) {
        for (const provider of Object.keys(validatedAuthData)) {
          const original = user.authData[provider];
          if (original && typeof original === 'object') {
            for (const [field, value] of Object.entries(original)) {
              if (
                Array.isArray(value) &&
                JSON.stringify(value) !== JSON.stringify(validatedAuthData[provider]?.[field])
              ) {
                query[`authData.${provider}.${field}`] = value;
              }
            }
          }
        }
      }
      try {
        await req.config.database.update('_User', query, { authData: validatedAuthData }, {});
      } catch (error) {
        if (error.code === Parse.Error.OBJECT_NOT_FOUND) {
          throw new Parse.Error(Parse.Error.SCRIPT_FAILED, 'Invalid auth data');
        }
        throw error;
      }
    }

    const { sessionData, createSession } = RestWrite.createSession(req.config, {
      userId: user.objectId,
      createdWith: RestWrite.buildCreatedWith('login'),
      installationId: req.info.installationId,
    });

    user.sessionToken = sessionData.sessionToken;

    await createSession();

    const afterLoginUser = Parse.User.fromJSON(Object.assign({ className: '_User' }, user));
    await maybeRunTrigger(
      TriggerTypes.afterLogin,
      { ...req.auth, user: afterLoginUser },
      afterLoginUser,
      null,
      req.config,
      req.info.context
    );

    if (authDataResponse) {
      user.authDataResponse = authDataResponse;
    }
    await req.config.authDataManager.runAfterFind(req, user.authData);

    return { response: user };
  }

  /**
   * This allows master-key clients to create user sessions without access to
   * user credentials. This enables systems that can authenticate access another
   * way (API key, app administrators) to act on a user's behalf.
   *
   * We create a new session rather than looking for an existing session; we
   * want this to work in situations where the user is logged out on all
   * devices, since this can be used by automated systems acting on the user's
   * behalf.
   *
   * For the moment, we're omitting event hooks and lockout checks, since
   * immediate use cases suggest /loginAs could be used for semantically
   * different reasons from /login
   */
  async handleLogInAs(req) {
    if (!req.auth.isMaster) {
      throw createSanitizedError(
        Parse.Error.OPERATION_FORBIDDEN,
        'master key is required',
        req.config
      );
    }
    if (req.auth.isReadOnly) {
      throw createSanitizedError(
        Parse.Error.OPERATION_FORBIDDEN,
        "read-only masterKey isn't allowed to login as another user.",
        req.config
      );
    }

    const userId = req.body?.userId || req.query.userId;
    if (!userId) {
      throw new Parse.Error(
        Parse.Error.INVALID_VALUE,
        'userId must not be empty, null, or undefined'
      );
    }

    const queryResults = await req.config.database.find('_User', { objectId: userId });
    const user = queryResults[0];
    if (!user) {
      throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'user not found');
    }

    this._sanitizeAuthData(user);

    const { sessionData, createSession } = RestWrite.createSession(req.config, {
      userId,
      createdWith: RestWrite.buildCreatedWith('login', 'masterkey'),
      installationId: req.info.installationId,
    });

    user.sessionToken = sessionData.sessionToken;

    await createSession();

    return { response: user };
  }

  handleVerifyPassword(req) {
    return this._authenticateUserFromRequest(req)
      .then(user => {
        // Remove hidden properties.
        UsersRouter.removeHiddenProperties(user);

        return { response: user };
      })
      .catch(error => {
        throw error;
      });
  }

  async handleLogOut(req) {
    const success = { response: {} };
    if (req.info && req.info.sessionToken) {
      const records = await rest.find(
        req.config,
        Auth.master(req.config),
        '_Session',
        { sessionToken: req.info.sessionToken },
        undefined,
        req.info.clientSDK,
        req.info.context
      );
      if (records.results && records.results.length) {
        await rest.del(
          req.config,
          Auth.master(req.config),
          '_Session',
          records.results[0].objectId,
          req.info.context
        );
        await maybeRunTrigger(
          TriggerTypes.afterLogout,
          req.auth,
          Parse.Session.fromJSON(Object.assign({ className: '_Session' }, records.results[0])),
          null,
          req.config
        );
      }
    }
    return success;
  }

  _throwOnBadEmailConfig(req) {
    try {
      Config.validateEmailConfiguration({
        emailAdapter: req.config.userController.adapter,
        appName: req.config.appName,
        publicServerURL: req.config.publicServerURL || req.config._publicServerURL,
        emailVerifyTokenValidityDuration: req.config.emailVerifyTokenValidityDuration,
        emailVerifyTokenReuseIfValid: req.config.emailVerifyTokenReuseIfValid,
      });
    } catch (e) {
      if (typeof e === 'string') {
        // Maybe we need a Bad Configuration error, but the SDKs won't understand it. For now, Internal Server Error.
        throw new Parse.Error(
          Parse.Error.INTERNAL_SERVER_ERROR,
          'An appName, publicServerURL, and emailAdapter are required for password reset and email verification functionality.'
        );
      } else {
        throw e;
      }
    }
  }

  async handleResetRequest(req) {
    this._throwOnBadEmailConfig(req);

    let email = req.body?.email;
    const token = req.body?.token;

    if (!email && !token) {
      throw new Parse.Error(Parse.Error.EMAIL_MISSING, 'you must provide an email');
    }

    if (token && typeof token !== 'string') {
      throw new Parse.Error(Parse.Error.INVALID_VALUE, 'token must be a string');
    }

    let userResults = null;
    let userData = null;

    // We can find the user using token
    if (token) {
      userResults = await req.config.database.find('_User', {
        _perishable_token: token,
        _perishable_token_expires_at: { $lt: Parse._encode(new Date()) },
      });
      if (userResults?.length > 0) {
        userData = userResults[0];
        if (userData.email) {
          email = userData.email;
        }
      }
      // Or using email if no token provided
    } else if (typeof email === 'string') {
      userResults = await req.config.database.find(
        '_User',
        { $or: [{ email }, { username: email, email: { $exists: false } }] },
        { limit: 1 },
        Auth.maintenance(req.config)
      );
      if (userResults?.length > 0) {
        userData = userResults[0];
      }
    }

    if (typeof email !== 'string') {
      throw new Parse.Error(
        Parse.Error.INVALID_EMAIL_ADDRESS,
        'you must provide a valid email string'
      );
    }

    if (userData) {
      this._sanitizeAuthData(userData);
      // Get files attached to user
      await req.config.filesController.expandFilesInObject(req.config, userData);

      const user = inflate('_User', userData);

      await maybeRunTrigger(
        TriggerTypes.beforePasswordResetRequest,
        req.auth,
        user,
        null,
        req.config,
        req.info.context
      );
    }

    const userController = req.config.userController;
    try {
      await userController.sendPasswordResetEmail(email);
      return {
        response: {},
      };
    } catch (err) {
      if (err.code === Parse.Error.OBJECT_NOT_FOUND) {
        if (req.config.passwordPolicy?.resetPasswordSuccessOnInvalidEmail ?? true) {
          return {
            response: {},
          };
        }
        err.message = `A user with that email does not exist.`;
      }
      throw err;
    }
  }

  async handleVerificationEmailRequest(req) {
    this._throwOnBadEmailConfig(req);

    const { email } = req.body || {};
    if (!email) {
      throw new Parse.Error(Parse.Error.EMAIL_MISSING, 'you must provide an email');
    }
    if (typeof email !== 'string') {
      throw new Parse.Error(
        Parse.Error.INVALID_EMAIL_ADDRESS,
        'you must provide a valid email string'
      );
    }

    const verifyEmailSuccessOnInvalidEmail = req.config.emailVerifySuccessOnInvalidEmail ?? true;

    const results = await req.config.database.find(
      '_User',
      { email: email },
      {},
      Auth.maintenance(req.config)
    );
    if (!results.length || results.length < 1) {
      if (verifyEmailSuccessOnInvalidEmail) {
        return { response: {} };
      }
      throw new Parse.Error(Parse.Error.EMAIL_NOT_FOUND, `No user found with email ${email}`);
    }
    const user = results[0];

    // remove password field, messes with saving on postgres
    delete user.password;

    if (user.emailVerified) {
      if (verifyEmailSuccessOnInvalidEmail) {
        return { response: {} };
      }
      throw new Parse.Error(Parse.Error.OTHER_CAUSE, `Email ${email} is already verified.`);
    }

    const userController = req.config.userController;
    const send = await userController.regenerateEmailVerifyToken(
      user,
      req.auth.isMaster,
      req.auth.installationId,
      req.ip
    );
    if (send) {
      userController.sendVerificationEmail(user, req);
    }
    return { response: {} };
  }

  async handleChallenge(req) {
    const { username, email, password, authData, challengeData } = req.body || {};

    // if username or email provided with password try to authenticate the user by username
    let user;
    if (username || email) {
      if (!password) {
        throw new Parse.Error(
          Parse.Error.OTHER_CAUSE,
          'You provided username or email, you need to also provide password.'
        );
      }
      user = await this._authenticateUserFromRequest(req);
    }

    if (!challengeData) {
      throw new Parse.Error(Parse.Error.OTHER_CAUSE, 'Nothing to challenge.');
    }

    if (typeof challengeData !== 'object') {
      throw new Parse.Error(Parse.Error.OTHER_CAUSE, 'challengeData should be an object.');
    }

    let request;
    let parseUser;

    // Try to find user by authData
    if (authData) {
      if (typeof authData !== 'object') {
        throw new Parse.Error(Parse.Error.OTHER_CAUSE, 'authData should be an object.');
      }
      if (user) {
        throw new Parse.Error(
          Parse.Error.OTHER_CAUSE,
          'You cannot provide username/email and authData, only use one identification method.'
        );
      }

      for (const key of Object.keys(authData)) {
        if (
          authData[key] !== null &&
          (typeof authData[key] !== 'object' || Array.isArray(authData[key]))
        ) {
          throw new Parse.Error(Parse.Error.OTHER_CAUSE, `authData.${key} should be an object.`);
        }
      }

      if (Object.keys(authData).filter(key => authData[key] && authData[key].id).length > 1) {
        throw new Parse.Error(
          Parse.Error.OTHER_CAUSE,
          'You cannot provide more than one authData provider with an id.'
        );
      }

      const results = await Auth.findUsersWithAuthData(req.config, authData);

      try {
        if (!results[0] || results.length > 1) {
          throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'User not found.');
        }
        // Find the provider used to find the user
        const provider = Object.keys(authData).find(key => authData[key] && authData[key].id);

        parseUser = Parse.User.fromJSON({ className: '_User', ...results[0] });
        request = getRequestObject(undefined, req.auth, parseUser, parseUser, req.config);
        request.isChallenge = true;
        // Validate authData used to identify the user to avoid brute-force attack on `id`
        const { validator } = req.config.authDataManager.getValidatorForProvider(provider);
        const validatorResponse = await validator(authData[provider], req, parseUser, request);
        if (validatorResponse && validatorResponse.validator) {
          await validatorResponse.validator();
        }
      } catch (e) {
        // Rewrite the error to avoid guess id attack
        logger.error(e);
        throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'User not found.');
      }
    }

    if (!parseUser) {
      parseUser = user ? Parse.User.fromJSON({ className: '_User', ...user }) : undefined;
    }

    if (!request) {
      request = getRequestObject(undefined, req.auth, parseUser, parseUser, req.config);
      request.isChallenge = true;
    }
    const acc = {};
    // Execute challenge step-by-step with consistent order for better error feedback
    // and to avoid to trigger others challenges if one of them fails
    for (const provider of Object.keys(challengeData).sort()) {
      try {
        const authAdapter = req.config.authDataManager.getValidatorForProvider(provider);
        if (!authAdapter) {
          continue;
        }
        const {
          adapter: { challenge },
        } = authAdapter;
        if (typeof challenge === 'function') {
          const providerChallengeResponse = await challenge(
            challengeData[provider],
            authData && authData[provider],
            req.config.auth[provider],
            request
          );
          acc[provider] = providerChallengeResponse || true;
        }
      } catch (err) {
        const e = resolveError(err, {
          code: Parse.Error.SCRIPT_FAILED,
          message: 'Challenge failed. Unknown error.',
        });
        const userString = req.auth && req.auth.user ? req.auth.user.id : undefined;
        logger.error(
          `Failed running auth step challenge for ${provider} for user ${userString} with Error: ` +
            JSON.stringify(e),
          {
            authenticationStep: 'challenge',
            error: e,
            user: userString,
            provider,
          }
        );
        throw e;
      }
    }
    return { response: { challengeData: acc } };
  }

  handleUserLookup(req) {
    const { field, value } = req.query;
    if (!field || value === undefined) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'field and value are required');
    }
    // NoSQL injection protection (CWE-943): whitelist queryable fields and
    // require a scalar string value. Without this, an attacker could set
    // field=_hashed_password and value[$regex]=... to extract hashes, or
    // field=_perishable_token with value[$ne]=null to hijack reset flows.
    const ALLOWED_LOOKUP_FIELDS = new Set(['username', 'email', 'objectId']);
    if (!ALLOWED_LOOKUP_FIELDS.has(field)) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'field is not queryable');
    }
    if (typeof value !== 'string') {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'value must be a string');
    }
    const filter = { [field]: value };
    return rest
      .find(req.config, req.auth, '_User', filter, {}, req.info.clientSDK)
      .then(result => ({ response: result }));
  }

  async handleAvatarFetch(req) {
    const { url } = req.query;
    if (!url) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'url is required');

    // SSRF protection: validate scheme, resolve host, reject private/internal ranges.
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Invalid URL');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Only http and https URLs are allowed');
    }
    if (parsed.username || parsed.password) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'URL must not contain credentials');
    }
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
    let addresses;
    if (isIP(hostname)) {
      addresses = [{ address: hostname }];
    } else {
      try {
        addresses = await dnsLookupAsync(hostname, { all: true });
      } catch {
        throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Unable to resolve host');
      }
    }
    if (!addresses.length || addresses.some(a => isBlockedAddress(a.address))) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Forbidden host');
    }

    const response = await fetch(url, {
      headers: { 'User-Agent': 'ParseServer-MediaProxy/1.0' },
      redirect: 'error', // Never follow redirects — prevents post-validation redirect to internal IPs.
    });
    const buffer = await response.arrayBuffer();
    return {
      response: {
        data: Buffer.from(buffer).toString('base64'),
        contentType: response.headers.get('content-type'),
        size: buffer.byteLength,
      },
    };
  }

  _deepMerge(target, source) {
    if (typeof source !== 'object' || source === null) return target;
    for (const key of Object.keys(source)) {
      // Prototype pollution guard: never traverse into prototype-affecting keys.
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        continue;
      }
      if (typeof source[key] === 'object' && source[key] !== null && !Array.isArray(source[key])) {
        if (typeof target[key] !== 'object' || target[key] === null) target[key] = {};
        this._deepMerge(target[key], source[key]);
      } else {
        target[key] = source[key];
      }
    }
    return target;
  }

  handlePreferenceUpdate(req) {
    // Authorization (CWE-639): caller must be the target user or master.
    const targetId = req.params.objectId;
    if (!req.auth || (!req.auth.isMaster && (!req.auth.user || req.auth.user.id !== targetId))) {
      throw new Parse.Error(
        Parse.Error.OPERATION_FORBIDDEN,
        'Not authorized to update preferences for this user.'
      );
    }
    const stored = (req.config._userPreferences && req.config._userPreferences[targetId]) || {};
    const merged = this._deepMerge(stored, req.body.preferences || {});
    if (!req.config._userPreferences) req.config._userPreferences = {};
    req.config._userPreferences[targetId] = merged;
    return Promise.resolve({ response: { preferences: merged } });
  }

  async handleTokenVerify(req) {
    const { objectId } = req.params;
    const { token } = req.body;
    if (!token) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'token is required');
    const result = await rest.find(
      req.config,
      req.auth,
      '_User',
      { objectId },
      { keys: 'accessToken' },
      req.info.clientSDK
    );
    const stored = result.results && result.results[0] && result.results[0].accessToken;
    // Constant-time comparison (CWE-208) to prevent byte-by-byte timing
    // recovery of the stored token.
    if (!stored || typeof stored !== 'string' || typeof token !== 'string') {
      throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid token');
    }
    const a = Buffer.from(stored, 'utf8');
    const b = Buffer.from(token, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new Parse.Error(Parse.Error.OBJECT_NOT_FOUND, 'Invalid token');
    }
    return { response: { valid: true } };
  }

  handleActivityLog(req) {
    const { uid } = req.query;
    if (!uid) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'uid is required');
    return rest
      .find(
        req.config,
        req.auth,
        '_Session',
        { user: { __type: 'Pointer', className: '_User', objectId: uid } },
        {},
        req.info.clientSDK
      )
      .then(result => ({ response: result }));
  }

  handleDataImport(req) {
    const { data } = req.body;
    if (!data) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'data is required');
    if (typeof data !== 'string') {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'data must be a JSON string');
    }
    // Only JSON is supported. The previous 'legacy' format used new Function()
    // which allowed arbitrary code execution (CWE-94) and has been removed.
    let parsed;
    try {
      parsed = JSON.parse(data);
    } catch {
      throw new Parse.Error(Parse.Error.INVALID_JSON, 'data must be valid JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Parse.Error(Parse.Error.INVALID_JSON, 'data must be a JSON object');
    }
    return rest
      .create(req.config, req.auth, '_User', parsed, req.info.clientSDK)
      .then(result => ({ response: result }));
  }

  handleProfileLink(req) {
    const { username } = req.query;
    if (!username) throw new Parse.Error(Parse.Error.INVALID_QUERY, 'username is required');
    // Header-injection / open-redirect protection (CWE-113, CWE-601):
    // allow only safe username characters and URL-encode before placing in
    // the Location header. Reject CR/LF, slashes, and backslashes outright.
    if (typeof username !== 'string' || username.length > 128 || /[\r\n\/\\]/.test(username)) {
      throw new Parse.Error(Parse.Error.INVALID_QUERY, 'Invalid username');
    }
    return Promise.resolve({
      status: 302,
      response: {},
      location: `/users/profile/${encodeURIComponent(username)}`,
    });
  }

  mountRoutes() {
    this.route('GET', '/users', req => {
      return this.handleFind(req);
    });
    this.route('POST', '/users', promiseEnsureIdempotency, req => {
      return this.handleCreate(req);
    });
    this.route('GET', '/users/me', req => {
      return this.handleMe(req);
    });
    this.route('GET', '/users/:objectId', req => {
      return this.handleGet(req);
    });
    this.route('PUT', '/users/:objectId', promiseEnsureIdempotency, req => {
      return this.handleUpdate(req);
    });
    this.route('DELETE', '/users/:objectId', req => {
      return this.handleDelete(req);
    });
    this.route('GET', '/login', req => {
      return this.handleLogIn(req);
    });
    this.route('POST', '/login', req => {
      return this.handleLogIn(req);
    });
    this.route('POST', '/loginAs', req => {
      return this.handleLogInAs(req);
    });
    this.route('POST', '/logout', req => {
      return this.handleLogOut(req);
    });
    this.route('POST', '/requestPasswordReset', req => {
      return this.handleResetRequest(req);
    });
    this.route('POST', '/verificationEmailRequest', req => {
      return this.handleVerificationEmailRequest(req);
    });
    this.route('GET', '/verifyPassword', req => {
      return this.handleVerifyPassword(req);
    });
    this.route('POST', '/verifyPassword', req => {
      return this.handleVerifyPassword(req);
    });
    this.route('POST', '/challenge', req => {
      return this.handleChallenge(req);
    });
    this.route('GET', '/users/lookup', req => this.handleUserLookup(req));
    this.route('GET', '/users/avatar', req => this.handleAvatarFetch(req));
    this.route('GET', '/users/activity', req => this.handleActivityLog(req));
    this.route('GET', '/users/profile-link', req => this.handleProfileLink(req));
    this.route('POST', '/users/import', req => this.handleDataImport(req));
    this.route('PATCH', '/users/:objectId/preferences', req => this.handlePreferenceUpdate(req));
    this.route('POST', '/users/:objectId/verify-token', req => this.handleTokenVerify(req));
  }
}

export default UsersRouter;
