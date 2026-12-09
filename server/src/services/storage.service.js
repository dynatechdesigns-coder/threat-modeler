import fs from 'fs/promises';
import path from 'path';
import { randomUUID } from 'crypto';
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
} from '@aws-sdk/client-s3';
import { env } from '../config/env.js';

const LOCAL_DIR = path.resolve(process.cwd(), 'uploads');

export const isR2Configured = () =>
  Boolean(env.r2.accountId && env.r2.accessKeyId && env.r2.secretAccessKey && env.r2.bucket);

/**
 * Builds the S3-compatible endpoint for a Cloudflare R2 account.
 * R2_ACCOUNT_ID stays the bare account ID; jurisdiction is separate.
 * Buckets with EU jurisdiction reject the standard endpoint with
 * AccessDenied (403), so R2_JURISDICTION=eu selects the EU endpoint.
 * Anything else (unset, empty, unknown) keeps the standard endpoint,
 * preserving existing deployments.
 */
export function r2Endpoint(accountId, jurisdiction) {
  const id = String(accountId || '').trim();
  if (String(jurisdiction || '').trim().toLowerCase() === 'eu') {
    return `https://${id}.eu.r2.cloudflarestorage.com`;
  }
  return `https://${id}.r2.cloudflarestorage.com`;
}

let client;
function r2() {
  if (!client) {
    client = new S3Client({
      region: 'auto',
      endpoint: r2Endpoint(env.r2.accountId, env.r2.jurisdiction),
      credentials: {
        accessKeyId: env.r2.accessKeyId,
        secretAccessKey: env.r2.secretAccessKey,
      },
    });
  }
  return client;
}

const safeName = (name) => name.replace(/[^a-zA-Z0-9._-]/g, '_');

/** Namespace prepended to new upload keys. Empty by default (no prefix). */
export const storagePrefix = () => env.r2.objectPrefix || '';

/** Prepends the configured namespace to a generated key. Identity when unset. */
export function keyWithPrefix(key, prefix = storagePrefix()) {
  return prefix ? `${prefix}/${key}` : key;
}

/**
 * Rejects keys that could escape the storage root: absolute paths, parent or
 * current-directory segments, backslashes, empty segments and anything outside
 * letters, digits, "/", ".", "_" and "-". Generated keys always pass; stored
 * legacy keys (with or without a namespace) pass unchanged; anything else is
 * refused before any R2 or disk access. Throws on invalid keys.
 */
export function assertSafeKey(key) {
  if (typeof key !== 'string' || !key) throw new Error('Invalid storage key');
  if (key.startsWith('/') || key.includes('\\')) throw new Error('Invalid storage key');
  const segments = key.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw new Error('Invalid storage key');
  }
  if (!/^[A-Za-z0-9._/-]+$/.test(key)) throw new Error('Invalid storage key');
}

/**
 * Stores one uploaded file (multer memory file) and returns its metadata.
 * Uses Cloudflare R2 when configured, otherwise the local ./uploads folder.
 */
export async function saveFile(file, userId) {
  const base = `${userId}/${Date.now()}-${randomUUID()}-${safeName(file.originalname)}`;
  const key = keyWithPrefix(base);
  assertSafeKey(key);

  if (isR2Configured()) {
    await r2().send(
      new PutObjectCommand({
        Bucket: env.r2.bucket,
        Key: key,
        Body: file.buffer,
        ContentType: file.mimetype,
      })
    );
    return { key, storage: 'r2', originalName: file.originalname, size: file.size, mimeType: file.mimetype };
  }

  const target = path.join(LOCAL_DIR, key);
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, file.buffer);
  return { key, storage: 'local', originalName: file.originalname, size: file.size, mimeType: file.mimetype };
}

/** Returns the file contents as a Buffer. Used by scanner providers. */
export async function readFile(key, storage = isR2Configured() ? 'r2' : 'local') {
  assertSafeKey(key);
  if (storage === 'r2') {
    const res = await r2().send(new GetObjectCommand({ Bucket: env.r2.bucket, Key: key }));
    const bytes = await res.Body.transformToByteArray();
    return Buffer.from(bytes);
  }
  return fs.readFile(path.join(LOCAL_DIR, key));
}

export async function deleteFile(key, storage = isR2Configured() ? 'r2' : 'local') {
  assertSafeKey(key);
  if (storage === 'r2') {
    await r2().send(new DeleteObjectCommand({ Bucket: env.r2.bucket, Key: key }));
    return;
  }
  await fs.rm(path.join(LOCAL_DIR, key), { force: true });
}
