import { correlateQnxIo } from './qnxCorrelation.js';
import { MAX_RULE_LINE_LENGTH, runStaticRules } from './staticRules.js';

export function analyzeStaticScan({ sources, qnxMappings = [], ambiguousPaths = new Set() }) {
  const ruleFindings = runStaticRules(sources);
  const ruleCoverage = sources
    .filter(({ path, lines }) => path.length <= 1024 && !ambiguousPaths.has(path)
      && lines.every((line) => line.length <= MAX_RULE_LINE_LENGTH))
    .map(({ path }) => path);
  const correlation = correlateQnxIo({ sources, qnxMappings, ruleFindings, ruleCoverage, ambiguousPaths });
  return { findings: [...ruleFindings, ...correlation.findings], ruleCoverage, qnxCoverage: correlation.qnxCoverage };
}
