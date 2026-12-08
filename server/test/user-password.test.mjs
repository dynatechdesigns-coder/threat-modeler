import test from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';
import { User } from '../src/models/User.js';

// The registered pre('save') password hook, run without a database by
// invoking it directly on a document. Mongoose 9 does not pass a `next`
// callback to async pre hooks, so the hook must be callback-free.
const hook = () => {
  const pres = User.schema.s.hooks._pres.get('save') || [];
  const found = pres.map((h) => h.fn).find((fn) => fn.name === 'hashPassword');
  assert.ok(found, 'hashPassword pre-save hook is registered');
  return found;
};

const userWithPassword = (password = 'correct horse 999') =>
  new User({ name: 'Test User', email: 'test@example.com', password });

test('the pre-save hook takes no callback parameter', () => {
  assert.equal(hook().length, 0);
});

test('a new password is hashed with bcrypt before saving', async () => {
  const user = userWithPassword();
  await hook().call(user);
  assert.notEqual(user.password, 'correct horse 999');
  assert.equal(bcrypt.getRounds(user.password), 12);
  assert.ok(bcrypt.compareSync('correct horse 999', user.password));
});

test('the hook resolves instead of throwing "next is not a function"', async () => {
  const user = userWithPassword();
  await assert.doesNotReject(hook().call(user));
  const googleUser = new User({ name: 'Google User', email: 'g@example.com', googleId: 'google-id-1' });
  await assert.doesNotReject(hook().call(googleUser));
});

test('the password is rehashed only when modified', async () => {
  const user = userWithPassword();
  await hook().call(user);
  const firstHash = user.password;
  user.password = 'brand new pass 123';
  await hook().call(user);
  assert.notEqual(user.password, firstHash);
  assert.ok(bcrypt.compareSync('brand new pass 123', user.password));
});

test('saving unrelated fields does not change the password', async () => {
  const user = userWithPassword();
  await hook().call(user);
  const hash = user.password;
  user.$__reset(); // simulate the clean state after a save
  user.name = 'Renamed User';
  assert.ok(!user.isModified('password'));
  await hook().call(user);
  assert.equal(user.password, hash);
  assert.ok(bcrypt.compareSync('correct horse 999', user.password));
});

test('accounts without a password are left alone', async () => {
  const user = new User({ name: 'Google User', email: 'g@example.com', googleId: 'google-id-1' });
  await hook().call(user);
  assert.equal(user.password, undefined);
});
