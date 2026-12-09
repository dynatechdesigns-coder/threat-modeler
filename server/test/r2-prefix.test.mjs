import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { parsePrefix } from '../src/config/envChecks.js';
import { env } from '../src/config/env.js';
import { keyWithPrefix, assertSafeKey, saveFile, readFile, deleteFile } from '../src/services/storage.service.js';

// R2_OBJECT_PREFIX namespacing: new uploads live under the configured prefix
// (Guardian production uses "guardian"), Threat Modeler keeps unprefixed keys,
// and previously saved objects keep working through their stored keys.

test('parsePrefix: empty or missing stays empty (backward compatible)', () => {
  assert.equal(parsePrefix(''), '');
  assert.equal(parsePrefix(undefined), '');
  assert.equal(parsePrefix('   '), '');
});

test('parsePrefix: trims whitespace and surrounding slashes', () => {
  assert.equal(parsePrefix('  guardian  '), 'guardian');
  assert.equal(parsePrefix('/guardian/'), 'guardian');
  assert.equal(parsePrefix('///guardian///'), 'guardian');
});

test('parsePrefix: allows nested namespaces', () => {
  assert.equal(parsePrefix('guardian/uploads'), 'guardian/uploads');
  assert.equal(parsePrefix('a.b_c-d/e_f'), 'a.b_c-d/e_f');
});

test('parsePrefix: rejects traversal and unsafe values', () => {
  for (const bad of ['..', '../guardian', 'guardian/..', 'guardian/../x', '.', './x', '/..', 'a//b', 'a b', 'a\\b', 'guardian!', 'güardian']) {
    assert.throws(() => parsePrefix(bad), /R2_OBJECT_PREFIX/, JSON.stringify(bad));
  }
});

test('keyWithPrefix: identity when no prefix is configured', () => {
  assert.equal(keyWithPrefix('abc/123-file.zip', ''), 'abc/123-file.zip');
});

test('keyWithPrefix: prepends the namespace for Guardian uploads', () => {
  assert.equal(keyWithPrefix('abc/123-file.zip', 'guardian'), 'guardian/abc/123-file.zip');
});

test('assertSafeKey: accepts generated and legacy stored keys', () => {
  assert.doesNotThrow(() => assertSafeKey('64f1a2b3c4d5e6f7890abcde/1700000000000-uuid-app.zip'));
  assert.doesNotThrow(() => assertSafeKey('guardian/64f1a2b3c4d5e6f7890abcde/1700000000000-uuid-app.zip'));
  assert.doesNotThrow(() => assertSafeKey('demo/1700000000000-uuid-notes.txt'));
});

test('assertSafeKey: rejects traversal and untrusted keys', () => {
  for (const bad of ['', '/abs/key', '..', '../x', 'a/../../b', 'a/./b', 'a//b', 'a\\b', 'a b', 'key;rm -rf', 'k?x', null, undefined, 42]) {
    assert.throws(() => assertSafeKey(bad), /Invalid storage key/, JSON.stringify(bad));
  }
});

test('an unsafe R2_OBJECT_PREFIX fails startup instead of scattering objects', () => {
  assert.throws(
    () => execFileSync(process.execPath, ['--input-type=module', '-e', 'await import("./src/config/env.js")'], {
      cwd: path.join(path.dirname(fileURLToPath(import.meta.url)), '..'),
      env: { ...process.env, R2_OBJECT_PREFIX: '../escape' },
      stdio: 'pipe',
    }),
    /R2_OBJECT_PREFIX/
  );
});

const LOCAL_DIR = path.resolve(process.cwd(), 'uploads');

test('local roundtrip: prefixed save/read/delete stay under the namespace', async (t) => {
  const previous = env.r2.objectPrefix;
  env.r2.objectPrefix = 'testns';
  t.after(() => { env.r2.objectPrefix = previous; });
  const userId = `testuser-${Date.now()}`;
  const saved = await saveFile({ originalname: 'hello.txt', mimetype: 'text/plain', size: 5, buffer: Buffer.from('hello') }, userId);
  assert.equal(saved.storage, 'local');
  assert.ok(saved.key.startsWith(`testns/${userId}/`), saved.key);
  t.after(async () => { await fs.rm(path.join(LOCAL_DIR, 'testns', userId), { recursive: true, force: true }); });
  const bytes = await readFile(saved.key, 'local');
  assert.equal(bytes.toString(), 'hello');
  await deleteFile(saved.key, 'local');
  await assert.rejects(fs.readFile(path.join(LOCAL_DIR, saved.key)));
});

test('local roundtrip: empty prefix keeps legacy unprefixed keys', async (t) => {
  const previous = env.r2.objectPrefix;
  env.r2.objectPrefix = '';
  t.after(() => { env.r2.objectPrefix = previous; });
  const userId = `legacyuser-${Date.now()}`;
  const saved = await saveFile({ originalname: 'legacy.txt', mimetype: 'text/plain', size: 6, buffer: Buffer.from('legacy!') }, userId);
  assert.ok(!saved.key.includes('/guardian/') && !saved.key.startsWith('testns/'), saved.key);
  t.after(async () => { await fs.rm(path.join(LOCAL_DIR, userId), { recursive: true, force: true }); });
  assert.equal((await readFile(saved.key, 'local')).toString(), 'legacy!');
  await deleteFile(saved.key, 'local');
});
