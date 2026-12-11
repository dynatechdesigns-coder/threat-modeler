import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ScanReport } from '../src/models/ScanReport.js';
import { User } from '../src/models/User.js';
import { executeScan } from '../src/services/scanRunner.js';
import { getScanner } from '../src/services/scanner/index.js';
import {
  updateScan,
  triggerScan,
  getScan,
  deleteScan,
  getDemoScan,
} from '../src/controllers/scan.controller.js';

const controllerSrc = fs.readFileSync(new URL('../src/controllers/scan.controller.js', import.meta.url), 'utf8');
const scanRoutesSrc = fs.readFileSync(new URL('../src/routes/scan.routes.js', import.meta.url), 'utf8');

// The handlers reach the database only through ScanReport.findOne, so these
// tests replace that one static with an in-memory stand-in. No database needed.
const realFindOne = ScanReport.findOne;
const restore = () => {
  ScanReport.findOne = realFindOne;
};

const mockRes = () => {
  const res = { statusCode: 200, body: undefined };
  res.status = (code) => {
    res.statusCode = code;
    return res;
  };
  res.json = (body) => {
    res.body = body;
    return res;
  };
  return res;
};

const run = async (handler, req) => {
  const res = mockRes();
  const errors = [];
  await handler(req, res, (err) => errors.push(err));
  return { res, errors };
};

const ownedDoc = ({ owner = 'user-A', shared = false } = {}) => {
  const doc = {
    _id: 'report-1',
    user: owner,
    status: 'uploaded',
    shareToken: shared ? 'share-token-value' : undefined,
    resultData: undefined,
    files: [],
    saved: false,
    deleted: false,
    save: async () => {
      doc.saved = true;
    },
    deleteOne: async () => {
      doc.deleted = true;
    },
  };
  return doc;
};

// Only the owner sees their report: every other user gets "not found", never the report.
const ownerOnlyFindOne = (doc) => async (filter) => {
  if (filter && filter.user && String(filter.user) !== String(doc.user)) return null;
  return doc;
};

test('updateScan no longer references the undefined Scan model', () => {
  assert.equal(controllerSrc.includes('Scan.findById'), false, 'updateScan must not call Scan.findById');
  assert.ok(controllerSrc.includes('findOwned(req)'), 'updateScan must go through the ownership check');
  assert.ok(controllerSrc.includes('asyncHandler'), 'updateScan must use asyncHandler');
});

test('updateScan: the owner can save status and result data', async () => {
  const doc = ownedDoc();
  ScanReport.findOne = ownerOnlyFindOne(doc);
  try {
    const { res, errors } = await run(updateScan, {
      params: { id: 'report-1' },
      user: { _id: 'user-A' },
      body: { status: 'completed', resultData: { matrix: [1] } },
    });
    assert.deepEqual(errors, []);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.equal(doc.status, 'completed');
    assert.deepEqual(doc.resultData, { matrix: [1] });
    assert.equal(doc.saved, true);
  } finally {
    restore();
  }
});

test('updateScan: an AI matrix cannot complete a failed verification', async (t) => {
  const doc = { ...ownedDoc(), status: 'failed', baseline: 'baseline-1' };
  t.mock.method(ScanReport, 'findOne', ownerOnlyFindOne(doc));
  const { errors } = await run(updateScan, {
    params: { id: doc._id },
    user: { _id: doc.user },
    body: { status: 'completed', resultData: { matrix: [1] } },
  });
  assert.equal(errors[0]?.statusCode, 409);
  assert.equal(doc.status, 'failed');
  assert.equal(doc.resultData, undefined);
  assert.equal(doc.saved, false);
});

test('updateScan: ordinary report updates cannot create or overwrite source coverage', async (t) => {
  for (const ruleCoverage of [undefined, ['original.c']]) {
    const doc = ownedDoc();
    Object.assign(doc, { status: 'completed', ruleCoverage, qnxCoverage: ruleCoverage && ['original binding'] });
    t.mock.method(ScanReport, 'findOne', ownerOnlyFindOne(doc));
    const { res, errors } = await run(updateScan, {
      params: { id: doc._id },
      user: { _id: doc.user },
      body: { ruleCoverage: ['forged.c'], qnxCoverage: ['forged binding'], resultData: { ruleCoverage: ['forged.c'] } },
    });
    assert.deepEqual(errors, []);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body.scan.ruleCoverage, ruleCoverage);
    assert.deepEqual(res.body.scan.qnxCoverage, ruleCoverage && ['original binding']);
    assert.equal(doc.saved, true);
    t.mock.restoreAll();
  }
});

test('triggerScan: retry re-enters the scan runner with the original baseline and clears stale coverage', async (t) => {
  const doc = ownedDoc();
  Object.assign(doc, { status: 'failed', baseline: 'baseline-1', ruleCoverage: ['driver.c'], files: [{ originalName: 'driver.c' }] });
  t.mock.method(ScanReport, 'findOne', ownerOnlyFindOne(doc));
  t.mock.method(ScanReport, 'countDocuments', async () => 0);
  t.mock.method(User, 'updateOne', async () => ({ matchedCount: 1 }));
  let markStarted;
  const started = new Promise((resolve) => { markStarted = resolve; });
  t.mock.method(ScanReport, 'findById', async (id) => {
    markStarted(id);
    return null;
  });
  const { res, errors } = await run(triggerScan, { params: { id: doc._id }, user: { _id: doc.user } });
  assert.deepEqual(errors, []);
  assert.equal(res.statusCode, 202);
  assert.equal(doc.status, 'running');
  assert.equal(doc.baseline, 'baseline-1');
  assert.equal(doc.ruleCoverage, undefined);
  assert.equal(doc.saved, true);
  assert.equal(await started, doc._id);
});

test('triggerScan: retry requires a fresh upload when source files were deleted', async (t) => {
  const doc = { ...ownedDoc(), status: 'failed', baseline: 'baseline-1', filesDeleted: true };
  t.mock.method(ScanReport, 'findOne', ownerOnlyFindOne(doc));
  const { errors } = await run(triggerScan, { params: { id: doc._id }, user: { _id: doc.user } });
  assert.equal(errors[0]?.statusCode, 400);
  assert.match(errors[0].message, /Upload it again/);
  assert.equal(doc.status, 'failed');
  assert.equal(doc.saved, false);
});

test('executeScan stores server coverage with completion and leaves it unset on failure', async (t) => {
  const doc = { _id: 'report-1', files: [], mode: 'quick' };
  t.mock.method(ScanReport, 'findById', async () => doc);
  const writes = t.mock.method(ScanReport, 'updateOne', async () => ({}));
  const scanner = t.mock.method(getScanner(), 'scan', async () => ({ findings: [], ruleCoverage: ['driver.c'], qnxCoverage: ['recorded binding'] }));

  await executeScan(doc._id);
  const completed = writes.mock.calls.at(-1).arguments[1].$set;
  assert.equal(completed.status, 'completed');
  const stored = new ScanReport({ name: 'Source review', ...completed });
  assert.deepEqual(stored.toJSON().ruleCoverage, ['driver.c']);
  assert.deepEqual(stored.toJSON().qnxCoverage, ['recorded binding']);
  assert.equal(new ScanReport({ name: 'Older report' }).toJSON().ruleCoverage, undefined);

  scanner.mock.mockImplementation(async () => { throw new Error('Source unavailable'); });
  await executeScan(doc._id);
  const failed = writes.mock.calls.at(-1).arguments[1].$set;
  assert.equal(failed.status, 'failed');
  assert.equal(failed.error, 'Source unavailable');
  assert.equal(failed.ruleCoverage, undefined);
  assert.equal(failed.qnxCoverage, undefined);
});

test('updateScan: user B cannot update user A report (404, nothing saved)', async () => {
  const doc = ownedDoc();
  ScanReport.findOne = ownerOnlyFindOne(doc);
  try {
    const { res, errors } = await run(updateScan, {
      params: { id: 'report-1' },
      user: { _id: 'user-B' },
      body: { status: 'completed', resultData: { matrix: [1] } },
    });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].statusCode, 404);
    assert.equal(doc.saved, false);
    assert.equal(res.body, undefined);
  } finally {
    restore();
  }
});

test('updateScan: an invalid status is rejected before any report is touched', async () => {
  let lookedUp = false;
  ScanReport.findOne = async () => {
    lookedUp = true;
    return null;
  };
  try {
    const { errors } = await run(updateScan, {
      params: { id: 'report-1' },
      user: { _id: 'user-A' },
      body: { status: 'published' },
    });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].statusCode, 400);
    assert.equal(lookedUp, false);
  } finally {
    restore();
  }
});

test('updateScan: result data is refused on a shared report, status still saves', async () => {
  const doc = ownedDoc({ shared: true });
  ScanReport.findOne = ownerOnlyFindOne(doc);
  try {
    const { errors } = await run(updateScan, {
      params: { id: 'report-1' },
      user: { _id: 'user-A' },
      body: { status: 'completed', resultData: { matrix: [1] } },
    });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].statusCode, 403);
    assert.equal(doc.saved, false);
  } finally {
    restore();
  }
});

test('getScan: user B cannot read user A report', async () => {
  const doc = ownedDoc();
  ScanReport.findOne = ownerOnlyFindOne(doc);
  try {
    const { res, errors } = await run(getScan, { params: { id: 'report-1' }, user: { _id: 'user-B' } });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].statusCode, 404);
    assert.equal(res.body, undefined);
  } finally {
    restore();
  }
});

test('deleteScan: user B cannot delete user A report', async () => {
  const doc = ownedDoc();
  ScanReport.findOne = ownerOnlyFindOne(doc);
  try {
    const { errors } = await run(deleteScan, { params: { id: 'report-1' }, user: { _id: 'user-B' } });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].statusCode, 404);
    assert.equal(doc.deleted, false);
  } finally {
    restore();
  }
});

test('getDemoScan: an anonymous visitor cannot reach a private (non-demo) report', async () => {
  ScanReport.findOne = async () => null; // what the database returns for a non-demo id
  try {
    const { res, errors } = await run(getDemoScan, { params: { id: 'private-report-id' } });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].statusCode, 404);
    assert.equal(res.body, undefined);
  } finally {
    restore();
  }
  assert.ok(
    controllerSrc.includes("'origin.kind': 'demo'"),
    'getDemoScan must constrain the lookup to demo-origin reports'
  );
});

test('getDemoScan: a demo report is returned stripped of owner and storage identifiers', async () => {
  const demoDoc = {
    toObject: () => ({
      _id: 'demo-1',
      user: 'user-A',
      shareToken: 'share-token-value',
      __v: 0,
      name: 'Demo',
      status: 'completed',
      ruleCoverage: ['internal-archive-path/a.js'],
      origin: { kind: 'demo' },
      files: [{ originalName: 'a.js', key: 'demo/1-a.js', size: 10, mimeType: 'text/plain', storage: 'r2' }],
      findings: [{ _id: 'g1', title: 'XSS', severity: 'high' }],
      summary: { high: 1 },
    }),
  };
  ScanReport.findOne = async () => demoDoc;
  try {
    const { res, errors } = await run(getDemoScan, { params: { id: 'demo-1' } });
    assert.deepEqual(errors, []);
    assert.equal(res.statusCode, 200);
    const json = JSON.stringify(res.body.report);
    for (const leaked of ['user-A', 'share-token-value', 'demo/1-a.js', 'internal-archive-path', 'ruleCoverage', 'storage', '__v']) {
      assert.equal(json.includes(leaked), false, `demo response leaked ${leaked}`);
    }
    assert.equal(res.body.report._id, 'demo-1');
  } finally {
    restore();
  }
});

test('scan routes keep every report endpoint behind authentication except the public demo ones', () => {
  const authed = ['listScans', 'getScan', 'updateScan', 'triggerScan', 'deleteScan', 'rescan', 'enableShare', 'disableShare', 'remediateFinding'];
  for (const name of authed) {
    assert.ok(scanRoutesSrc.includes(name), `scan routes should wire ${name}`);
  }
  assert.ok(scanRoutesSrc.includes('router.use(protect)'), 'report endpoints must sit behind protect');
  assert.ok(scanRoutesSrc.includes("router.put('/:id'"), 'PUT /:id must stay wired to updateScan');
});
