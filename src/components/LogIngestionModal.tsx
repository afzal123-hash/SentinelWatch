import React, { useState } from 'react';
import { Upload, CheckCircle2, AlertCircle, RefreshCw } from 'lucide-react';
import { ModalShell } from './ui/ModalShell';
import { ModalHeader } from './ui/ModalHeader';

interface LogIngestionModalProps {
  onClose: () => void;
  onIngestFile: (content: string, fileName: string) => Promise<void>;
  onLoadSamples: () => Promise<void>;
}

export const LogIngestionModal: React.FC<LogIngestionModalProps> = ({
  onClose,
  onIngestFile,
  onLoadSamples,
}) => {
  const [activeTab, setActiveTab] = useState<'upload' | 'paste' | 'samples'>('upload');
  const [pastedContent, setPastedContent] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setIsProcessing(true);
    setErrorMsg(null);
    setSuccessMsg(null);

    try {
      const text = await file.text();
      await onIngestFile(text, file.name);
      setSuccessMsg(`Successfully ingested and parsed "${file.name}" into SentinelWatch.`);
      setTimeout(() => onClose(), 1500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to parse log file format.');
    } finally {
      setIsProcessing(false);
    }
  };

  const handlePasteSubmit = async () => {
    if (!pastedContent.trim()) return;

    setIsProcessing(true);
    setErrorMsg(null);
    setSuccessMsg(null);

    try {
      await onIngestFile(pastedContent, 'pasted_waf_logs.txt');
      setSuccessMsg('Successfully parsed pasted WAF log lines.');
      setTimeout(() => onClose(), 1500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to parse pasted WAF log lines.');
    } finally {
      setIsProcessing(false);
    }
  };

  const handleResetToSamples = async () => {
    setIsProcessing(true);
    try {
      await onLoadSamples();
      setSuccessMsg('Reset workspace to bundled default ModSecurity & AWS WAF sample logs.');
      setTimeout(() => onClose(), 1500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to reload sample logs.');
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <ModalShell
      onClose={onClose}
      labelledBy="ingestion-modal-title"
      size="md"
      panelClassName="font-mono"
    >
      <ModalHeader
        id="ingestion-modal-title"
        icon={<Upload className="w-5 h-5" />}
        title="WAF Log Ingestion Engine"
        subtitle="Upload ModSecurity, NGINX, Apache, or AWS WAF JSON log files"
        onClose={onClose}
        closeLabel="Close ingestion modal"
      />

      {/* Tabs Switcher */}
      <div className="p-2 bg-surface-3 border-b border-gray-800 flex items-center gap-2 text-xs" role="tablist">
        {(
          [
            { id: 'upload', label: 'Upload File (.log / .json)' },
            { id: 'paste', label: 'Paste Raw Log Lines' },
            { id: 'samples', label: 'Sample Dataset' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            role="tab"
            aria-selected={activeTab === tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`flex-1 py-1.5 rounded text-center font-medium transition-all ${
              activeTab === tab.id
                ? 'bg-gray-800 text-blue-400 font-mono shadow-sm'
                : 'text-gray-400 hover:text-gray-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab Body */}
      <div className="p-6 space-y-4">
        {errorMsg && (
          <div
            role="alert"
            className="p-3 bg-red-950/60 border border-red-500/40 rounded-lg text-red-300 text-xs flex items-center gap-2 font-sans"
          >
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {successMsg && (
          <div className="p-3 bg-emerald-950/60 border border-emerald-500/40 rounded-lg text-emerald-300 text-xs flex items-center gap-2 font-sans">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{successMsg}</span>
          </div>
        )}

        {activeTab === 'upload' && (
          <div className="border-2 border-dashed border-gray-800 hover:border-blue-500/50 rounded-xl p-8 text-center space-y-3 transition-colors bg-bg">
            <Upload className="w-8 h-8 text-blue-400 mx-auto" />
            <div>
              <p className="text-xs font-semibold text-gray-200 font-sans">
                Select WAF Log file to upload
              </p>
              <p className="text-[11px] text-gray-500 mt-0.5 font-sans">
                Supports ModSecurity Audit Logs, NGINX Combined format, AWS WAF JSON, or Custom
                JSON arrays.
              </p>
            </div>

            <label className="inline-block px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded shadow cursor-pointer transition-all">
              {isProcessing ? 'Parsing File...' : 'Browse Computer'}
              <input
                type="file"
                accept=".log,.txt,.json,.csv"
                onChange={handleFileUpload}
                disabled={isProcessing}
                className="hidden"
              />
            </label>
          </div>
        )}

        {activeTab === 'paste' && (
          <div className="space-y-3">
            <label htmlFor="ingestion-paste" className="sr-only">
              Paste raw WAF log lines
            </label>
            <textarea
              id="ingestion-paste"
              rows={6}
              value={pastedContent}
              onChange={(e) => setPastedContent(e.target.value)}
              placeholder={`Paste raw log lines or JSON array here...\nExample: 185.220.101.5 - - [26/Jul/2026:04:30:00 +0000] "POST /api/v1/auth/login HTTP/1.1" 403 520 "admin' OR 1=1--"`}
              className="w-full bg-bg border border-gray-800 rounded p-3 text-xs font-mono text-gray-200 focus:outline-none focus:border-blue-500"
            />

            <button
              onClick={handlePasteSubmit}
              disabled={isProcessing || !pastedContent.trim()}
              className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded shadow transition-all disabled:opacity-50"
            >
              {isProcessing ? 'Parsing Log Lines...' : 'Parse & Ingest Log Lines'}
            </button>
          </div>
        )}

        {activeTab === 'samples' && (
          <div className="space-y-3 text-xs text-gray-300 font-sans">
            <p>
              Load pre-configured authentic WAF log entries representing OWASP Top 10 attack
              clusters (SQLi, XSS, Path Traversal, SSRF, RCE, and Scanner Bots).
            </p>
            <button
              onClick={handleResetToSamples}
              disabled={isProcessing}
              className="w-full py-2.5 bg-gray-800 hover:bg-gray-700 text-blue-400 border border-gray-700 font-mono text-xs font-semibold rounded transition-all flex items-center justify-center gap-2"
            >
              <RefreshCw className={`w-4 h-4 ${isProcessing ? 'animate-spin' : ''}`} />
              Load Authentic OWASP WAF Dataset
            </button>
          </div>
        )}
      </div>
    </ModalShell>
  );
};
