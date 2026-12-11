import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { Loader2 } from 'lucide-react';
import { useGetScanQuery, useTriggerScanMutation } from '../features/scans/scansApi.js';
import { getErrorMessage } from '../lib/errors.js';
import Terminal from '../components/scan/Terminal.jsx';

export default function ActiveScan() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data: report, error: queryError } = useGetScanQuery(id, { pollingInterval: 2000 });
  const [triggerScan, { isLoading: starting }] = useTriggerScanMutation();
  const [startError, setStartError] = useState('');
  const status = report?.status;
  const baselineId = report?.baseline ? String(report.baseline) : '';

  useEffect(() => {
    if (status === 'completed') {
      navigate(baselineId ? `/compare?a=${baselineId}&b=${id}` : `/reports/${id}`, { replace: true });
    }
  }, [status, id, navigate, baselineId]);

  const runScan = async () => {
    setStartError('');
    try {
      await triggerScan(id).unwrap();
    } catch (err) {
      setStartError(getErrorMessage(err));
    }
  };

  const error = getErrorMessage(queryError) || startError;
  if (!report) {
    return error ? <p className="text-sm text-red-400">{error}</p> : <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />;
  }

  const lines = report.logs || [];
  const displayScanning = starting || status === 'running';
  const needsUpload = Boolean(report.filesDeleted);
  const vault = baselineId ? `/vault?verify=${encodeURIComponent(baselineId)}` : '/vault';

  return (
    <div>
      <h1 className="text-2xl font-semibold text-white">Active Scan</h1>
      <p className="mt-1 mb-6 text-sm text-slate-400">{report.name}</p>
      {error && <p className="mb-4 text-sm text-red-400">{error}</p>}

      {(status === 'uploaded' || status === 'failed') && (
        <div className={`card mb-4 p-6 ${status === 'failed' ? 'border-red-500/30' : ''}`}>
          {status === 'failed' && (
            <>
              <p className="text-sm font-medium text-red-400">Analysis failed</p>
              <p className="mt-1 text-sm text-slate-400">{report.error || 'The scan could not be completed.'}</p>
            </>
          )}
          {needsUpload && <p className="mt-1 text-sm text-slate-400">Upload the source files again to retry. The previous upload was deleted after scanning.</p>}
          <div className="mt-4 flex gap-3">
            {!needsUpload && (
              <button className="btn-primary" onClick={runScan} disabled={starting}>
                {starting ? 'Starting…' : status === 'failed' ? 'Retry scan' : 'Start scan'}
              </button>
            )}
            <Link to={vault} className="btn-ghost">{needsUpload ? 'Upload again' : 'Back to vault'}</Link>
          </div>
        </div>
      )}

      {(displayScanning || status === 'completed' || (status === 'failed' && lines.length > 0)) && (
        <>
          {status !== 'failed' && (
            <div className="mb-4">
              <div className="mb-1 flex justify-between text-xs text-slate-400">
                <span>{status === 'completed' ? 'Complete, redirecting…' : 'Analyzing source files…'}</span>
                <span>{lines.length} log line{lines.length === 1 ? '' : 's'}</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                <div className={`h-full w-full rounded-full bg-cyan-500 ${displayScanning ? 'animate-pulse opacity-70' : ''}`} />
              </div>
            </div>
          )}
          <Terminal lines={lines} title={`threat-agent: ${report.name}`} running={displayScanning} />
        </>
      )}
    </div>
  );
}
