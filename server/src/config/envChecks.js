// Startup checks. Kept free of dotenv so they can be tested on their own.

const PLACEHOLDER_SECRETS = new Set([
  'change-this-to-a-long-random-string',
  'dev-only-insecure-secret',
  'secret',
  'changeme',
]);

/** Optional bind address. Empty string means "not configured": keep Node's default binding. */
export const parseHost = (value) => String(value || '').trim();

/**
 * Optional R2 object-key namespace. Empty string means "not configured":
 * keys are stored exactly as before (backward compatible). A set prefix is
 * prepended to every new upload key. Throws on path traversal or characters
 * outside letters, digits, dot, underscore and hyphen so a bad value fails
 * startup instead of scattering objects or escaping the namespace.
 */
export function parsePrefix(value) {
  const cleaned = String(value || '').trim().replace(/^\/+|\/+$/g, '');
  if (!cleaned) return '';
  const segments = cleaned.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw new Error('Unsafe R2_OBJECT_PREFIX: empty, "." or ".." path segments are not allowed');
  }
  if (!/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/.test(cleaned)) {
    throw new Error('Unsafe R2_OBJECT_PREFIX: only letters, digits, ".", "_" and "-" are allowed');
  }
  return cleaned;
}

/** Returns a list of problems that must stop the server from starting in production. */
export function productionProblems(e) {
  const problems = [];
  if (!e.jwtSecret || e.jwtSecret.length < 32 || PLACEHOLDER_SECRETS.has(e.jwtSecret)) {
    problems.push('JWT_SECRET must be set to a random string of at least 32 characters');
  }
  if (!e.mongoUriFromEnv) problems.push('MONGODB_URI must be set (production never falls back to a local database)');
  if (!e.clientOriginFromEnv) problems.push('CLIENT_ORIGIN must be set to your frontend address, for example https://yourapp.vercel.app');
  if (e.clientOrigins.some((o) => o === '*')) problems.push('CLIENT_ORIGIN must not be *');
  return problems;
}

export const parseOrigins = (value) =>
  String(value || '')
    .split(',')
    .map((o) => o.trim().replace(/\/+$/, ''))
    .filter(Boolean);
