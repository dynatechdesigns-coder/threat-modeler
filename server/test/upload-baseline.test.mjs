import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import mongoose from 'mongoose';
import { ScanReport } from '../src/models/ScanReport.js';
import { resolveBaseline } from '../src/controllers/upload.controller.js';
import { ApiError } from '../src/utils/ApiError.js';

const OWNED = '507f1f77bcf86cd799439011';
const CALLER = '507f1f77bcf86cd799439012';
const OTHER = '507f1f77bcf86cd799439013';

const controllerSrc = fs.readFileSync(new URL('../src/controllers/upload.controller.js', import.meta.url), 'utf8');
const routesSrc = fs.readFileSync(new URL('../src/routes/upload.routes.js', import.meta.url), 'utf8');

test('baseline is an optional ObjectId reference to ScanReport', () => {
  const path = ScanReport.schema.path('baseline');
  assert.ok(path, 'ScanReport schema should define baseline so verify scans can link their original report');
  assert.equal(path.instance, 'ObjectId');
  assert.equal(path.options.ref, 'ScanReport');
  assert.ok(!path.isRequired, 'baseline must stay optional so existing uploads keep working');
});

test('omitted baselineId leaves normal uploads unchanged and never queries', async () => {
  const finder = () => { throw new Error('finder must not run without a baselineId'); };
  for (const missing of [undefined, '', '   ']) {
    assert.equal(await resolveBaseline(missing, CALLER, finder), undefined);
  }
});

test('valid completed owned baseline resolves to its id with an ownership-scoped query', async () => {
  let seen;
  const finder = async (query) => {
    seen = query;
    return { _id: new mongoose.Types.ObjectId(OWNED), status: 'completed' };
  };
  const id = await resolveBaseline(OWNED, CALLER, finder);
  assert.equal(String(id), OWNED);
  assert.deepEqual(seen, { _id: OWNED, user: CALLER });
});

test('malformed baselineId is a safe 400', async () => {
  for (const bad of ['not-an-id', '123', 'x'.repeat(24), '507f1f77bcf86cd79943901!']) {
    await assert.rejects(resolveBaseline(bad, CALLER, async () => ({})), (err) => {
      assert.ok(err instanceof ApiError);
      assert.equal(err.statusCode, 400);
      return true;
    });
  }
});

test('missing baseline is a 404', async () => {
  await assert.rejects(resolveBaseline(OWNED, CALLER, async () => null), (err) => {
    assert.equal(err.statusCode, 404);
    return true;
  });
});

test("another user's baseline is indistinguishable from missing (404, still ownership-scoped)", async () => {
  let seen;
  const finder = async (query) => {
    seen = query;
    return null; // scoped lookup finds nothing outside the caller's own reports
  };
  await assert.rejects(resolveBaseline(OWNED, OTHER, finder), (err) => {
    assert.equal(err.statusCode, 404);
    return true;
  });
  assert.deepEqual(seen, { _id: OWNED, user: OTHER });
});

test('incomplete baselines are rejected with 400', async () => {
  for (const status of ['uploaded', 'running', 'failed']) {
    await assert.rejects(resolveBaseline(OWNED, CALLER, async () => ({ _id: OWNED, status })), (err) => {
      assert.equal(err.statusCode, 400);
      return true;
    });
  }
});

test('baselineId supplied as an array is a 400', async () => {
  await assert.rejects(resolveBaseline([OWNED], CALLER, async () => ({})), (err) => {
    assert.equal(err.statusCode, 400);
    return true;
  });
});

test('baselineId supplied as an object is a 400', async () => {
  await assert.rejects(resolveBaseline({ id: OWNED }, CALLER, async () => ({})), (err) => {
    assert.equal(err.statusCode, 400);
    return true;
  });
});

test('baselineId supplied as whitespace-only is treated as omitted', async () => {
  const finder = () => { throw new Error('finder must not run for omitted baselineId'); };
  assert.equal(await resolveBaseline('   \t\n  ', CALLER, finder), undefined);
});

test('valid completed owned baseline is accepted', async () => {
  const finder = async () => ({ _id: new mongoose.Types.ObjectId(OWNED), status: 'completed' });
  assert.equal(String(await resolveBaseline(OWNED, CALLER, finder)), OWNED);
});

test('foreign baseline resolves to 404', async () => {
  await assert.rejects(resolveBaseline(OWNED, OTHER, async () => null), (err) => {
    assert.equal(err.statusCode, 404);
    return true;
  });
});

test('upload route keeps auth, limits and multer-before-controller ordering', () => {
  const postLine = routesSrc.split('\n').find((line) => line.includes('router.post('));
  assert.ok(postLine, 'upload route must keep its POST handler');
  const order = ['protect', 'uploadLimiter', 'limitContentLength', 'uploadFiles', 'limitTotalSize', 'uploadAndCreateReport']
    .map((name) => postLine.indexOf(name));
  assert.ok(order.every((i) => i >= 0), 'upload route must keep every middleware and the controller');
  assert.deepEqual([...order].sort((a, b) => a - b), order, 'multipart body must be parsed (multer) before the controller reads baselineId');
});

test('upload controller stores the baseline only when one resolved', () => {
  assert.ok(controllerSrc.includes('saveFile(file, req.user._id)'), 'uploads must keep the existing storage path');
  assert.ok(controllerSrc.includes('ScanReport.create'), 'uploads must keep creating reports the existing way');
  assert.ok(controllerSrc.includes('baseline'), 'resolved baseline must be stored on the new report');
  assert.ok(controllerSrc.includes('...('), 'baseline must be conditional so omitted ids change nothing');
  assert.match(controllerSrc, /status:\s*'uploaded'/);
});
