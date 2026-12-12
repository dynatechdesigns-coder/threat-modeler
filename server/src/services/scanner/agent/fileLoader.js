import { readZip } from '../../../utils/zipReader.js';

const IGNORED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'coverage', 'vendor', '__pycache__',
  '.venv', 'venv', 'target', '.idea', '.vscode', '__MACOSX',
]);

const CODE_EXTENSIONS = new Set([
  'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'vue', 'svelte', 'py', 'php', 'rb', 'go', 'java', 'kt', 'cs',
  'rs', 'swift', 'c', 'cc', 'cpp', 'cxx', 'h', 'hpp', 'sh', 'bash', 'sql', 'yml', 'yaml', 'toml', 'ini', 'conf',
  'xml', 'html', 'tf', 'gradle', 'properties', 'ejs', 'hbs', 'secpol',
]);
const SPECIAL_FILES = new Set(['dockerfile', '.npmrc', '.htaccess']);
const MANIFESTS = new Set(['package.json', 'package-lock.json']);
export const QNX_MAPPING_NAME = 'guardian-qnx.json';

export const TEST_PATH = /(^|\/)(?:tests?|__tests__|spec|e2e|fixtures?)\/|\.(?:test|spec)\.[a-z]+$/i;

export const LIMITS = {
  maxFiles: 400,
  maxFileBytes: 300 * 1024,
  maxTotalBytes: 10 * 1024 * 1024,
  maxManifestBytes: 3 * 1024 * 1024,
};

const LOW_PRIORITY = /(^|\/)(data\/static|static|public|assets|i18n|locales?|docs?|examples?|samples?|migrations?)\//i;
const BROWSER_SIDE = /(^|\/)(frontend|client|web|ui|components|views|templates)\//i;
const SERVER_SIDE = /(^|\/)(routes?|controllers?|api|server|lib|models?|services?|middleware|handlers?|config|auth|db)\//i;

function priority(path) {
  if (LOW_PRIORITY.test(path)) return 3;
  if (SERVER_SIDE.test(path)) return 0;
  if (BROWSER_SIDE.test(path)) return 2;
  return 1;
}

export const byPriority = (a, b) =>
  priority(a.path) - priority(b.path) || a.path.split('/').length - b.path.split('/').length || (a.path < b.path ? -1 : 1);

export function extOf(path) {
  const base = path.split('/').pop();
  const i = base.lastIndexOf('.');
  return i > 0 ? base.slice(i + 1).toLowerCase() : '';
}

export function isEnvFile(path) {
  const base = path.split('/').pop().toLowerCase();
  return (base === '.env' || base.startsWith('.env.')) && !/\.(example|sample|template|dist)$/.test(base);
}

export async function loadSources({ files, readFile, log = () => {}, includeTests = false, maxPendingBytes = Infinity, maxPaths = Infinity }) {
  const sources = [];
  const manifests = [];
  const qnxMappings = [];
  const stats = { scanned: 0, ignored: 0, tooLarge: 0, unreadable: 0, tests: 0 };
  const intake = { excludedEntries: 0, skippedFiles: 0 };
  const pending = [];
  let pendingBytes = 0;
  const seenPaths = new Set();
  const ambiguousPaths = new Set();
  let trackedPaths = 0;
  const normalizePath = (name) => String(name).replace(/\\/g, '/').split('/')
    .filter((part) => part && part !== '.').join('/');
  const trackPath = (name) => {
    if (++trackedPaths > maxPaths || (maxPaths !== Infinity && name.length > 4096)) {
      throw new Error('Scan input exceeds the path limit. Scan a smaller set of files with shorter paths.');
    }
    const normalized = normalizePath(name);
    if (seenPaths.has(normalized)) ambiguousPaths.add(normalized);
    seenPaths.add(normalized);
    return normalized;
  };
  
  // Track metadata to generate smart errors if no code is found
  const rawExtensionsFound = new Set();
  let minDepth = Infinity;
  let totalFilesConsidered = 0;

  const consider = (rawPath, buf, group) => {
    const p = trackPath(rawPath);
    const parts = p.split('/');

    totalFilesConsidered++;
    // Depth 2 is normal (a zip of project files, or a GitHub download which
    // always wraps everything in one folder). Only deeper nesting everywhere
    // means the person zipped an outer folder by mistake.
    if (parts.length < minDepth) minDepth = parts.length;

    if (!p || parts.includes('..')) {
      stats.unreadable += 1;
      intake.excludedEntries++;
      return;
    }
    if (parts.slice(0, -1).some((d) => IGNORED_DIRS.has(d))) {
      stats.ignored += 1;
      intake.excludedEntries++;
      return;
    }

    const base = parts[parts.length - 1].toLowerCase();
    
    if (!includeTests && TEST_PATH.test(p) && !isEnvFile(p) && !MANIFESTS.has(base)) {
      stats.tests += 1;
      intake.skippedFiles++;
      return;
    }

    if (MANIFESTS.has(base)) {
      if (buf.length <= LIMITS.maxManifestBytes) {
        reserveBytes(buf.length);
        manifests.push({ path: p, content: buf.toString('utf8') });
      } else intake.skippedFiles++;
      return;
    }

    const ext = extOf(p);
    if (ext) rawExtensionsFound.add(ext.toLowerCase());

    const mapping = base === QNX_MAPPING_NAME;
    const scannable = mapping || CODE_EXTENSIONS.has(ext) || SPECIAL_FILES.has(base) || base.startsWith('dockerfile') || base.endsWith('.dockerfile') || isEnvFile(p);
    
    if (!scannable || base.endsWith('.min.js')) {
      stats.ignored += 1;
      intake.excludedEntries++;
      return;
    }
    if (buf.length > LIMITS.maxFileBytes) {
      stats.tooLarge += 1;
      intake.skippedFiles++;
      return;
    }
    
    if (!mapping && buf.length > 4096) {
      let lines = 1;
      for (let i = 0; i < buf.length; i++) if (buf[i] === 10) lines++;
      if (buf.length / lines > 150) {
        stats.ignored += 1;
        intake.skippedFiles++;
        return;
      }
    }
    if (buf.subarray(0, 8000).includes(0)) {
      stats.ignored += 1; 
      intake.skippedFiles++;
      return;
    }
    reserveBytes(buf.length);
    // Stored ZIP entries can be views into the entire archive buffer. Keep
    // only the candidate bytes when a caller requests a bounded intake.
    pending.push({ path: p, ext, buf: group && maxPendingBytes !== Infinity ? Buffer.from(buf) : buf, group, mapping });
  };

  function reserveBytes(size) {
    pendingBytes += size;
    if (pendingBytes > maxPendingBytes) {
      throw new Error('Scan input exceeds the candidate memory limit. Scan a smaller set of files.');
    }
  }

  for (const file of files) {
    let buf;
    try {
      buf = await readFile(file.key, file.storage);
    } catch (err) {
      stats.unreadable += 1;
      intake.skippedFiles++;
      trackPath(file.originalName);
      log(`[WARN] Could not read ${file.originalName}: ${err.message}`);
      continue;
    }

    if (/\.zip$/i.test(file.originalName)) {
      let archive;
      try {
        archive = readZip(buf);
      } catch (err) {
        intake.skippedFiles++;
        log(`[ERROR] ${file.originalName}: ${err.message}`);
      }
      if (archive) {
        const group = Symbol('archive');
        const { entries, skipped } = archive;
        for (const entry of skipped) trackPath(entry.name);
        log(`Extracted ${entries.length} file(s) from ${file.originalName}`);
        stats.tooLarge += skipped.filter((s) => /large/.test(s.reason)).length;
        const exclusions = skipped.filter(({ reason }) => !reason.startsWith('archive file limit reached'));
        intake.excludedEntries += exclusions.length;
        if (exclusions.length) log(`[WARN] Excluded ${exclusions.length} archive entr${exclusions.length === 1 ? 'y' : 'ies'} in ${file.originalName} (${exclusions[0].reason})`);
        if (exclusions.length !== skipped.length || skipped.some(({ reason }) => reason.includes('remaining files skipped'))) {
          log(`[WARN] Archive limit reached in ${file.originalName}. Unvisited entries are not counted.`);
        }
        for (const entry of entries) consider(entry.path, entry.buffer, group);
      }
    } else {
      consider(file.originalName, buf, file.sourceGroup);
    }
  }

  let totalBytes = 0;
  let capped = false;
  for (const f of pending.sort(byPriority)) {
    if (sources.length + qnxMappings.length >= LIMITS.maxFiles || totalBytes + f.buf.length > LIMITS.maxTotalBytes) {
      capped = true;
      intake.skippedFiles++;
      continue;
    }
    totalBytes += f.buf.length;
    const content = f.buf.toString('utf8');
    if (f.mapping) qnxMappings.push({ path: f.path, content, group: f.group });
    else sources.push({ path: f.path, ext: f.ext, content, lines: content.split(/\r?\n/), group: f.group });
  }

  if (capped) log('[WARN] Scan size limit reached, the less important files were not analyzed');
  stats.scanned = sources.length;

  let smartError = null;
  if (sources.length === 0 && totalFilesConsidered > 0) {
    const mediaExts = ['png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'mp4', 'webm', 'mp3', 'wav', 'woff', 'woff2', 'ttf', 'eot'];

    const found = Array.from(rawExtensionsFound);
    const onlyMediaFound = found.length > 0 && found.every((ext) => mediaExts.includes(ext));
    const sawExtensions = found.slice(0, 3).map((e) => `.${e}`).join(', ');

    if (onlyMediaFound) {
      smartError = 'We could not find any code to review — this looks like only photos, images, or media files. Upload your source code files (like .js, .py, or .php) or a zip of your project instead.';
    } else if (minDepth >= 3) {
      smartError = 'We could not find any code to review — everything is buried inside folders. Open your project folder, select the code files inside it, and zip those directly.';
    } else {
      const reasons = [];
      if (stats.ignored) reasons.push(`${stats.ignored} skipped (photos, videos, bundles, or file types we do not review)`);
      if (sawExtensions) reasons.push(`only ${sawExtensions} files found`);
      smartError =
        'We could not find any code to review' +
        (reasons.length ? ` — ${reasons.join('; ')}` : '') +
        '. Upload your source code files (like .js, .py, or .php) or a zip of your project instead.';
    }
  }

  return { sources, manifests, qnxMappings, stats, intake, smartError, ambiguousPaths };
}
