/**
 * Keycloak Bearer token authentication middleware for bulk-pack-transformer.
 *
 * Validates tokens against Keycloak's userinfo endpoint (online strategy).
 * All POST/PUT endpoints should require authentication since they
 * ingest data from mobile devices and field services.
 *
 * Dev-mode bypass: If PRIVATE_KEYCLOAK_BASE_URL is not set, auth is skipped
 * entirely so developers can run the service locally without Keycloak.
 */

// Read Keycloak connection settings from environment
const KEYCLOAK_BASE_URL = process.env.PRIVATE_KEYCLOAK_BASE_URL || '';
const KEYCLOAK_REALM = process.env.PRIVATE_KEYCLOAK_REALM || 'treetracker';

/**
 * Extract Bearer token from Authorization header.
 */
function extractBearerToken(req) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return null;
  return auth.slice(7);
}

/**
 * Verify a Bearer token by calling Keycloak's OpenID Connect userinfo endpoint.
 * This validates the token server-side and returns user claims.
 *
 * @param {string} token - Raw Bearer token
 * @returns {Promise<object>} Decoded user claims (sub, preferred_username, roles, etc.)
 * @throws {Error} If the token is invalid, expired, or Keycloak is unreachable
 */
async function verifyToken(token) {
  const userinfoUrl = `${KEYCLOAK_BASE_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/userinfo`;

  const response = await fetch(userinfoUrl, {
    headers: { Authorization: `Bearer ${token}` },
  });

  if (!response.ok) {
    throw new Error(`Token verification failed: ${response.status}`);
  }

  return response.json();
}

/**
 * Express middleware that requires a valid Keycloak Bearer token.
 * Attaches decoded user info to req.user for downstream handlers.
 *
 * Dev-mode bypass: If PRIVATE_KEYCLOAK_BASE_URL is not configured,
 * the middleware is a no-op (allows running without Keycloak in local development).
 *
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
function keycloakAuth(req, res, next) {
  if (!KEYCLOAK_BASE_URL) {
    // Keycloak not configured — skip auth (dev mode)
    return next();
  }

  const token = extractBearerToken(req);
  if (!token) {
    return res.status(401).json({ error: 'Missing authorization token' });
  }

  verifyToken(token)
    .then((user) => {
      req.user = user;
      next();
    })
    .catch((err) => {
      res.status(401).json({ error: err.message || 'Authentication failed' });
    });
}

module.exports = { keycloakAuth };
