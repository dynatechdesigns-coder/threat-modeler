// Compares two scans of the same project.
//
// Matching is rule-aware:
//   - A finding with a nonempty ruleId matches by ruleId + normalized file
//     path, so a renamed title or a moved line still counts as the same
//     problem. Two findings with different nonempty ruleIds NEVER match,
//     even when title/category/file are identical.
//   - A finding without a ruleId (reports written before ruleIds, plus
//     dependency and AI findings, which carry none) matches the legacy way:
//     category + title + file.
//   - Mixed reports (only one side carries a ruleId) fall back to the
//     legacy category/title/file key, so history written before ruleIds
//     still compares. Exact ruleId matches are consumed first; the legacy
//     fallback only pairs leftovers, and it never pairs two findings that
//     both carry different nonempty ruleIds.
//
// Line numbers are never matching keys: moving code around does not make a
// problem look new.

/** Scans started by a push are named "owner/repo @ abc1234". The project name is the part before " @ ". */
export const projectName = (name = '') => String(name).replace(/ @ [0-9a-f]{7}$/i, '');

const hasRuleId = (f) => typeof f?.ruleId === 'string' && f.ruleId.trim() !== '';

/** Forward slashes everywhere, so the same file matches on any OS. */
const normFile = (file) => String(file || '').replace(/\\/g, '/');

const qnxKey = (finding) => {
  const evidence = finding.qnxEvidence;
  return evidence && JSON.stringify([normFile(finding.file), normFile(evidence.policyFile), normFile(evidence.mappingFile), evidence.processType]);
};

/**
 * Exact-match key: rule identity when known, legacy display key otherwise.
 * Findings with a nonempty ruleId use ruleId + normalized file path;
 * findings without one keep the legacy category + title + file key.
 */
const keyOf = (f) => (hasRuleId(f)
  ? `rule:${f.ruleId.trim()}|${qnxKey(f) || normFile(f.file)}`
  : `legacy:${f.category || ''}|${f.title || ''}|${f.file || ''}`);

/** Legacy fallback key for mixed old/new reports: category|title|file. */
const legacyKeyOf = (f) => `${f.category || ''}|${f.title || ''}|${f.file || ''}`;

function indexByKey(findings = [], keyFn = keyOf) {
  const map = new Map();
  for (const f of findings) {
    const key = keyFn(f);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(f);
  }
  return map;
}

const groupLegacy = (items) => {
  const map = new Map();
  for (const f of items) {
    const key = legacyKeyOf(f);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(f);
  }
  return map;
};

const takeLegacy = (map, key) => {
  const list = map.get(key);
  if (!list || !list.length) return null;
  const f = list.shift();
  if (!list.length) map.delete(key);
  return f;
};

/** older -> newer. Returns { added, fixed, remaining, scoreChange, totalChange }. */
export function compareScans(older, newer) {
  const before = indexByKey(older?.findings);
  const after = indexByKey(newer?.findings);
  const added = [];
  const fixed = [];
  const remaining = [];

  // Phase 1: exact matches (same ruleId + file, or same legacy key),
  // consumed one-to-one, as before.
  const pendingNew = [];
  const pendingOld = [];
  for (const [key, items] of after) {
    const had = before.get(key) || [];
    items.forEach((f, i) => (i < had.length ? remaining : pendingNew).push(f));
  }
  for (const [key, items] of before) {
    const has = after.get(key) || [];
    items.forEach((f, i) => {
      if (i >= has.length) pendingOld.push(f);
    });
  }

  // Phase 2: legacy fallback for mixed reports. A leftover WITH a ruleId
  // may absorb a same-looking leftover WITHOUT one (either direction), but
  // two leftovers that both carry ruleIds never pair with each other.
  const oldRule = pendingOld.filter(hasRuleId);
  const oldLegacy = groupLegacy(pendingOld.filter((f) => !hasRuleId(f)));
  const newRule = pendingNew.filter(hasRuleId);
  const newLegacy = groupLegacy(pendingNew.filter((f) => !hasRuleId(f)));

  // `remaining` always holds the newer side's object, as in phase 1.
  const addedRest = [];
  for (const f of newRule) {
    if (takeLegacy(oldLegacy, legacyKeyOf(f))) remaining.push(f);
    else addedRest.push(f);
  }
  const fixedRest = [];
  for (const f of oldRule) {
    const match = takeLegacy(newLegacy, legacyKeyOf(f));
    if (match) remaining.push(match);
    else fixedRest.push(f);
  }
  // Leftover legacy findings on either side are real count changes.
  for (const list of oldLegacy.values()) fixedRest.push(...list);
  for (const list of newLegacy.values()) addedRest.push(...list);

  added.push(...addedRest);
  fixed.push(...fixedRest);

  const order = ['critical', 'high', 'medium', 'low'];
  const bySeverity = (a, b) => order.indexOf(a.severity) - order.indexOf(b.severity);
  [added, fixed, remaining].forEach((list) => list.sort(bySeverity));

  return {
    added,
    fixed,
    remaining,
    scoreChange: (newer?.riskScore || 0) - (older?.riskScore || 0),
    totalChange: (newer?.findings?.length || 0) - (older?.findings?.length || 0),
  };
}

/** Compare stored web reports using the later scan's recorded source coverage. */
export function compareVerifiedScans(older, newer) {
  if (older?.status !== 'completed' || newer?.status !== 'completed') return null;

  const result = compareScans(older, newer);
  const covered = new Set((newer.ruleCoverage || []).map(normFile));
  const previouslyCovered = Array.isArray(older.ruleCoverage) ? new Set(older.ruleCoverage.map(normFile)) : null;
  const coveredQnx = new Set(newer.qnxCoverage || []);
  const fixed = [];
  const notVerifiable = [];
  for (const finding of result.fixed) {
    const isStaticRule = finding.source === 'rule' || (!finding.source && hasRuleId(finding));
    const evidenceKey = qnxKey(finding);
    const file = normFile(finding.file);
    const sourceCovered = covered.has(file) && (!previouslyCovered || previouslyCovered.has(file));
    const evidenceCovered = !evidenceKey || coveredQnx.has(evidenceKey);
    const group = isStaticRule && sourceCovered && evidenceCovered ? fixed : notVerifiable;
    group.push(finding);
  }
  return { ...result, fixed, notVerifiable };
}

/**
 * Picks sensible defaults from the list of reports: the later scan (the one given, or the newest finished one) and the
 * scan before it, preferring one with the same name.
 */
export function defaultPair(reports = [], newerId = null) {
  const done = reports
    .filter((r) => r.status === 'completed')
    .sort((x, y) => new Date(y.completedAt || y.createdAt) - new Date(x.completedAt || x.createdAt));
  const newer = (newerId && done.find((r) => r._id === newerId)) || done[0];
  if (!newer) return { older: null, newer: null };
  const stamp = (r) => new Date(r.completedAt || r.createdAt);
  const others = done.filter((r) => r._id !== newer._id);
  const before = others.filter((r) => stamp(r) <= stamp(newer));
  const older = before.find((r) => projectName(r.name) === projectName(newer.name)) || before[0] || others.find((r) => projectName(r.name) === projectName(newer.name)) || others[0] || null;
  return { older: older?._id || null, newer: newer._id };
}
