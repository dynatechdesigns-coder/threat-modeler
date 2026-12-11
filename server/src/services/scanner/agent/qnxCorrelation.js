import { posix } from 'node:path';
import { QNX_EXTS } from './qnxRules.js';

const TYPE = /^[A-Za-z_]\w{0,127}$/;

function projectPath(mappingFile, value) {
  if (typeof value !== 'string' || value.includes('\\') || value.includes(':') || value.includes('\0')) return null;
  if (value.split('/').some((part) => !part || part === '.' || part === '..')) return null;
  return posix.join(posix.dirname(mappingFile), value);
}

function readBindings(mapping) {
  try {
    const parsed = JSON.parse(mapping.content);
    return Array.isArray(parsed?.bindings) ? parsed.bindings : [];
  } catch {
    return [];
  }
}

// Recognize an explicit, stand-alone io grant for a single declared type.
// Decline to interpret additional io clauses for that type or set selectors.
function ioGrant(policy, processType) {
  const text = policy.content.replace(/#[^\r\n]*/g, '');
  let offset = 0;
  let declarations = 0;
  let grant = null;
  const statements = text.split(';');
  if (statements.pop().trim()) return null;
  for (const statement of statements) {
    const declaration = /^\s*type\s+(\w+)\s*$/.exec(statement);
    if (declaration?.[1] === processType) declarations++;
    if (/\bself\s*:\s*ability\b/.test(statement) && /\bio\b/.test(statement)) {
      const selector = /^\s*allow\s+(\w+)\s+self\s*:\s*ability\s*\{/.exec(statement);
      if (!selector) return null;
      if (selector[1] === processType) {
        const body = /^\s*(?:nonroot\s+)?(io)\s*:\s*(0(?:\s*[-,]\s*1)?)\s*}\s*$/.exec(statement.slice(selector[0].length));
        if (!body || grant) return null;
        const lineOffset = offset + selector[0].length + body[0].indexOf(body[1]);
        grant = { broad: body[2] !== '0', line: text.slice(0, lineOffset).split('\n').length };
      }
    }
    offset += statement.length + 1;
  }
  return declarations === 1 ? grant : null;
}

export function correlateQnxIo({ sources, qnxMappings, ruleFindings, ruleCoverage, ambiguousPaths }) {
  const covered = new Set(ruleCoverage);
  const byPath = new Map(sources.filter(({ path }) => covered.has(path)).map((source) => [source.path, source]));
  const bySource = new Map();
  for (const mapping of qnxMappings) {
    if (mapping.path.length > 1024 || ambiguousPaths.has(mapping.path)) continue;
    for (const binding of readBindings(mapping)) {
      const file = projectPath(mapping.path, binding?.source);
      if (!file) continue;
      const entries = bySource.get(file) || [];
      entries.push({ mapping, policyFile: projectPath(mapping.path, binding?.policy), processType: binding?.type });
      bySource.set(file, entries);
    }
  }

  const highRequests = new Set(ruleFindings.filter((f) => f.ruleId === 'qnx-threadctl-io-priv').map((f) => f.file));
  const lowRequests = new Map();
  for (const finding of ruleFindings) {
    if (finding.ruleId !== 'qnx-threadctl-io') continue;
    const entries = lowRequests.get(finding.file) || [];
    entries.push(finding);
    lowRequests.set(finding.file, entries);
  }
  const resolved = [];
  for (const [file, bindings] of bySource) {
    if (bindings.length !== 1) continue;
    const [{ mapping, policyFile, processType }] = bindings;
    const source = byPath.get(file);
    const policy = byPath.get(policyFile);
    if (!source || !QNX_EXTS.has(source.ext) || policy?.ext !== 'secpol') continue;
    if (source.group !== mapping.group || policy.group !== mapping.group) continue;
    if (typeof processType !== 'string' || processType === 'default' || !TYPE.test(processType)) continue;
    const grant = ioGrant(policy, processType);
    if (!grant) continue;
    resolved.push({ file, policyFile, mappingFile: mapping.path, processType, grant });
  }

  const typeKey = ({ policyFile, processType }) => JSON.stringify([policyFile, processType]);
  const elevatedTypes = new Set(resolved.filter(({ file }) => highRequests.has(file)).map(typeKey));
  const findings = [];
  const qnxCoverage = [];
  for (const binding of resolved) {
    const { file, policyFile, mappingFile, processType, grant } = binding;
    qnxCoverage.push(JSON.stringify([file, policyFile, mappingFile, processType]));
    if (!grant.broad || elevatedTypes.has(typeKey(binding))) continue;
    for (const request of lowRequests.get(file) || []) {
      findings.push({
        ruleId: 'qnx-policy-io-broader-than-request',
        title: 'Mapped QNX I/O grant includes an additional ability subrange',
        severity: 'low',
        category: 'Privilege Management',
        cwe: 'CWE-250',
        file,
        line: request.line,
        snippet: request.snippet,
        source: 'rule',
        description: `The project mapping associates this source with ${processType}. The observed ThreadCtl(_NTO_TCTL_IO, …) call requires io subrange 0. The related policy explicitly grants both 0 and 1. That relationship is visible in the submitted files. Whether subrange 1 is needed elsewhere or the policy is active on a target remains a review question.`,
        recommendation: 'Check all users of the type and its deployment settings. If no component needs subrange 1, restrict this grant to io:0 and validate the resulting policy in your QNX environment.',
        qnxEvidence: { policyFile, policyLine: grant.line, mappingFile, processType, confidence: 'high' },
      });
    }
  }
  return { findings, qnxCoverage };
}
