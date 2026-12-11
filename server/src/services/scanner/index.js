import { env } from '../../config/env.js';
import { agentScanner } from './agentScanner.js';
import { mockScanner } from './mockScanner.js';

export { createAgentScanner } from './agent/index.js';

/**
 * Provider switch used by the scan runner. SCANNER_PROVIDER=mock selects the
 * sample-data scanner for UI work; anything else selects the real agent.
 */
export function getScanner() {
  return env.scannerProvider === 'mock' ? mockScanner : agentScanner;
}
