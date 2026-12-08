import mongoose from 'mongoose';
import { ScanReport } from '../models/ScanReport.js';
import { ApiError } from '../utils/ApiError.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { saveFile } from '../services/storage.service.js';

/**
 * Resolves an optional verify-fix baseline: the earlier report the new scan
 * re-tests. Returns the baseline id, or undefined when no baselineId was
 * sent (normal uploads are unchanged). The lookup is scoped to the caller's
 * own reports, so one user can never link to another user's scan: a foreign
 * id looks exactly like a missing one (404), and a malformed id is a 400.
 * Only finished reports can be baselines; anything else is a 400.
 */
export async function resolveBaseline(baselineId, userId, finder = (query) => ScanReport.findOne(query)) {
  if (baselineId === undefined || baselineId === null) return undefined;
  if (typeof baselineId !== 'string') throw new ApiError(400, 'That verification link is not valid. Start the verify flow again from the original report');
  const raw = baselineId.trim();
  if (!raw) return undefined;
  if (!mongoose.isValidObjectId(raw)) throw new ApiError(400, 'That verification link is not valid. Start the verify flow again from the original report');
  const baseline = await finder({ _id: raw, user: userId });
  if (!baseline) throw new ApiError(404, 'Baseline scan report not found');
  if (baseline.status !== 'completed') throw new ApiError(400, 'The baseline scan has not finished yet. Wait for it to complete, then verify again');
  return baseline._id;
}

/**
 * Resolves an optional scan depth requested at upload. Anything but the two
 * known modes is a 400, so a client typo can never silently change what a
 * scan does. Reports created before modes existed carry no value and scan
 * exactly as before (deep).
 */
export function resolveScanMode(scanMode) {
  if (scanMode === undefined || scanMode === null) return 'deep';
  if (typeof scanMode !== 'string') throw new ApiError(400, 'Scan mode must be "quick" or "deep"');
  const raw = scanMode.trim();
  if (!raw) return 'deep';
  if (raw === 'quick' || raw === 'deep') return raw;
  throw new ApiError(400, 'Scan mode must be "quick" or "deep"');
}

export const uploadAndCreateReport = asyncHandler(async (req, res) => {
  if (!req.files || req.files.length === 0) throw new ApiError(400, 'No files uploaded');

  // Text fields arrive via multer (see upload.routes.js ordering), so the
  // baseline id and scan mode are read only after the multipart body has
  // been parsed.
  const baselineId = await resolveBaseline(req.body?.baselineId, req.user._id);
  const mode = resolveScanMode(req.body?.scanMode);

  const files = [];
  for (const file of req.files) {
    files.push(await saveFile(file, req.user._id));
  }

  const name = (req.body.name || '').trim() || files[0].originalName;
  const report = await ScanReport.create({
    user: req.user._id,
    name,
    files,
    status: 'uploaded',
    mode,
    ...(baselineId ? { baseline: baselineId } : {}),
  });

  res.status(201).json({ report });
});
