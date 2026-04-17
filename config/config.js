exports.connectionString = process.env.DATABASE_URL
exports.useFieldDataService = process.env.USE_FIELD_DATA
exports.fieldDataURL = process.env.FIELD_DATA_URL

// Keycloak configuration
exports.keycloakBaseUrl = process.env.PRIVATE_KEYCLOAK_BASE_URL
exports.keycloakRealm = process.env.PRIVATE_KEYCLOAK_REALM || 'treetracker'