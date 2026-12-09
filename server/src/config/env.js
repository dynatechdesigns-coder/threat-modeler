import crypto from 'node:crypto';
import dotenv from 'dotenv';
import { productionProblems, parseOrigins, parseHost, parsePrefix } from './envChecks.js';

dotenv.config();

const nodeEnv = process.env.NODE_ENV || 'development';
const isProd = nodeEnv === 'production';

// No hardcoded fallback secret. In development a random one is made per start (set JWT_SECRET to stay logged in).
const jwtSecretFromEnv = process.env.JWT_SECRET || '';
const jwtSecret = jwtSecretFromEnv || (isProd ? '' : crypto.randomBytes(32).toString('hex'));


const AI_KEYS = {
  anthropic: process.env.ANTHROPIC_API_KEY || '',
  openai: process.env.OPENAI_API_KEY || '',
  gemini: process.env.GEMINI_API_KEY || '',
};
// AI_PROVIDER wins; otherwise use whichever provider has a key set.
const aiProvider = (
  process.env.AI_PROVIDER ||
  (AI_KEYS.anthropic ? 'anthropic' : AI_KEYS.openai ? 'openai' : AI_KEYS.gemini ? 'gemini' : 'anthropic')
).toLowerCase();
if (!(aiProvider in AI_KEYS)) throw new Error('AI_PROVIDER must be one of: anthropic, openai, gemini');

export const env = {
  nodeEnv,
  isProd,
  port: Number(process.env.PORT) || 5000,
  // Optional bind address. Empty means "not configured": server.js keeps the
  // existing app.listen(port) behavior (all interfaces). Set HOST=127.0.0.1
  // when running behind a reverse proxy.
  host: parseHost(process.env.HOST),
  mongoUri: process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/threat-modeler',
  jwtSecret,
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '7d',
  clientOrigins: parseOrigins(process.env.CLIENT_ORIGIN || 'http://localhost:5173'),
  // Upload gate only: the scanner itself skips oversized entries gracefully and analyzes the rest.
  maxUploadMb: Number(process.env.MAX_UPLOAD_MB) || 100,
  scannerProvider: process.env.SCANNER_PROVIDER || 'agent',
  osvEnabled: process.env.OSV_ENABLED !== 'false',
  scanIncludeTests: process.env.SCAN_INCLUDE_TESTS === 'true',
  deleteUploadsAfterScan: process.env.DELETE_UPLOADS_AFTER_SCAN !== 'false',
  publicApiUrl: (process.env.PUBLIC_API_URL || '').replace(/\/+$/, ''),
  // Email (Brevo). Optional: without a key, the email features switch themselves off.
  appUrl: (process.env.APP_URL || '').replace(/\/+$/, ''),
  brevoApiKey: process.env.BREVO_API_KEY || '',
  emailFrom: process.env.EMAIL_FROM || '',
  emailFromName: process.env.EMAIL_FROM_NAME || 'Dynatech Guardian',
  adminEmails: (process.env.ADMIN_EMAILS || '').split(',').map((e) => e.trim().toLowerCase()).filter(Boolean),
  googleClientId: process.env.GOOGLE_CLIENT_ID || '',
  // Paid plans (Paystack). With BILLING_ENABLED unset, everyone gets the Team limits (early access) and nothing is enforced.
  billing: {
    enabled: process.env.BILLING_ENABLED === 'true',
    secretKey: process.env.PAYSTACK_SECRET_KEY || '',
    planCodes: {
      pro_monthly: process.env.PAYSTACK_PLAN_PRO_MONTHLY || '',
      pro_annual: process.env.PAYSTACK_PLAN_PRO_ANNUAL || '',
      team_monthly: process.env.PAYSTACK_PLAN_TEAM_MONTHLY || '',
      team_annual: process.env.PAYSTACK_PLAN_TEAM_ANNUAL || '',
    },
  },
  safeBrowsingKey: process.env.SAFE_BROWSING_API_KEY || '',
  // One-click judge/demo sign-in (POST /api/auth/demo). Off unless explicitly
  // enabled: it creates a token without a password, so only turn it on for
  // hackathon judging / demos, never for a production launch.
  demoLogin: {
    enabled: process.env.DEMO_LOGIN_ENABLED === 'true',
    email: (process.env.DEMO_LOGIN_EMAIL || 'judge@hackathon.com').toLowerCase(),
  },
  ai: {
    provider: aiProvider,
    apiKey: AI_KEYS[aiProvider],
    model: process.env.AI_MODEL || (aiProvider === 'anthropic' ? process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5' : ''),
    baseUrl: process.env.AI_BASE_URL || '',
    maxChars: Number(process.env.AI_MAX_CHARS) || 150000,
    maxBatches: Number(process.env.AI_MAX_BATCHES) || 4,
    timeoutSeconds: Number(process.env.AI_TIMEOUT_SECONDS) || 120,
  },
  r2: {
    accountId: process.env.R2_ACCOUNT_ID || '',
    accessKeyId: process.env.R2_ACCESS_KEY_ID || '',
    secretAccessKey: process.env.R2_SECRET_ACCESS_KEY || '',
    bucket: process.env.R2_BUCKET || '',
    // Jurisdiction of the R2 bucket. Set to "eu" for EU-jurisdiction
    // buckets (uses <account>.eu.r2.cloudflarestorage.com). Empty or
    // anything else keeps the standard endpoint for existing deployments.
    jurisdiction: process.env.R2_JURISDICTION || '',
    // Namespace prepended to every new upload key (e.g. "guardian").
    // Empty (the default) keeps the existing unprefixed keys, so Threat
    // Modeler behavior is unchanged.
    objectPrefix: parsePrefix(process.env.R2_OBJECT_PREFIX),
  },
};

if (!jwtSecretFromEnv && !isProd) {
  console.warn('[warn] JWT_SECRET is not set, so a temporary one is used. You will be logged out whenever the server restarts.');
}

if (isProd) {
  const problems = productionProblems({
    jwtSecret,
    mongoUriFromEnv: Boolean(process.env.MONGODB_URI),
    clientOriginFromEnv: Boolean(process.env.CLIENT_ORIGIN),
    clientOrigins: env.clientOrigins,
  });
  if (problems.length) throw new Error(`Unsafe production configuration:\n- ${problems.join('\n- ')}`);
}
