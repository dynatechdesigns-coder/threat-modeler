#!/usr/bin/env node
import { chmod, copyFile, mkdir } from 'node:fs/promises';
import path from 'node:path';

const runtime = [
  'bin/guardian.mjs',
  'bin/guardian-terminal.mjs',
  'bin/guardian.cmd',
  'bin/guardian-package.json',
  'src/services/compare.js',
  'src/services/scanner/agent/fileLoader.js',
  'src/services/scanner/agent/infraRules.js',
  'src/services/scanner/agent/qnxCorrelation.js',
  'src/services/scanner/agent/qnxRules.js',
  'src/services/scanner/agent/qnxSecpol.js',
  'src/services/scanner/agent/staticRules.js',
  'src/services/scanner/agent/staticScan.js',
  'src/utils/zipReader.js',
];

const [destination, ...extra] = process.argv.slice(2);
if (!destination || extra.length) {
  console.error('Usage: node bin/stage-guardian-package.mjs NEW_DIRECTORY');
  process.exitCode = 1;
} else {
  const root = path.resolve(destination);
  try {
    await mkdir(root);
    for (const name of runtime) {
      const target = path.join(root, name);
      await mkdir(path.dirname(target), { recursive: true });
      await copyFile(new URL(`../${name}`, import.meta.url), target);
    }
    await copyFile(new URL('./guardian-package.json', import.meta.url), path.join(root, 'package.json'));
    await copyFile(new URL('../../docs/qnx/CLI.md', import.meta.url), path.join(root, 'README.md'));
    await chmod(path.join(root, 'bin', 'guardian.mjs'), 0o755);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
