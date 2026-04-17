/**
 * Keycloak Bearer token authentication middleware for bulk-pack-transformer.
 *
 * Validates tokens against Keycloak's userinfo endpoint.
 * All POST/PUT endpoints should require authentication since they
 * ingest data from mobile devices and field services.
 */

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
 * Verify token against Keycloak userinfo endpoint.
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
 * Middleware that requires a valid Keycloak Bearer token.
 * Attaches decoded user info to req.user.
 *
 * If PRIVATE_KEYCLOAK_BASE_URL is not configured, middleware is a no-op
 * (allows running without Keycloak in development).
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
