import React from 'react';
import { Sparkles, X } from 'lucide-react';
import { LogEvent } from '../types';
import { useDialog } from '../hooks/useDialog';
import { Skeleton } from './ui/Skeleton';
import { CopyButton } from './ui/CopyButton';

interface AiAnalystDrawerProps {
  event: LogEvent | null;
  analysisText: string | null;
  analysisSource: 'gemini' | 'fallback' | null;
  isLoading: boolean;
  onClose: () => void;
}

export const AiAnalystDrawer: React.FC<AiAnalystDrawerProps> = ({
  event,
  analysisText,
  analysisSource,
  isLoading,
  onClose,
}) => {
  const dialogRef = useDialog(onClose);

  if (!event) return null;

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-label="AI Security Analyst Triage"
      tabIndex={-1}
      className="fixed inset-y-0 right-0 z-50 w-full max-w-xl bg-surface border-l border-gray-800 shadow-2xl flex flex-col justify-between overflow-hidden animate-slide-in-right"
    >
      {/* Drawer Header */}
      <div className="p-4 bg-surface-3 border-b border-gray-800 flex items-center justify-between font-mono">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-emerald-500/10 rounded-lg text-emerald-400 border border-emerald-500/20">
            <Sparkles className="w-5 h-5 animate-pulse" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              AI Security Analyst Triage
            </h3>
            <p className="text-xs text-gray-400 font-sans">
              Automated Root-Cause Analysis &amp; OWASP Remediation Guidance
            </p>
          </div>
        </div>

        <button
          onClick={onClose}
          aria-label="Close AI analyst drawer"
          className="p-1.5 text-gray-400 hover:text-white hover:bg-gray-800 rounded-lg transition-colors"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Drawer Content */}
      <div className="p-6 space-y-6 flex-1 overflow-y-auto font-mono">
        {/* Incident Summary Card */}
        <div className="bg-surface-2 border border-gray-800 p-3.5 rounded-lg text-xs space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-bold text-amber-300 truncate">
              {event.method} {event.uri}
            </span>
            <span className="bg-red-900/30 text-red-400 border border-red-800/50 px-2 py-0.5 rounded text-[10px] font-bold shrink-0">
              {event.attackCategory} • Risk {event.riskScore}/100
            </span>
          </div>
          <div className="text-gray-400 text-[11px]">
            Target IP: <strong className="text-blue-400">{event.clientIp}</strong> ({event.country || 'Unknown'})
          </div>
        </div>

        {/* AI Analysis Loading State */}
        {isLoading ? (
          <div className="space-y-3 py-4" role="status" aria-live="polite">
            <Skeleton className="h-4 w-3/4" />
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-5/6" />
            <Skeleton className="h-4 w-2/3" />
            <Skeleton className="h-24 w-full" />
            <p className="text-[11px] text-gray-500">
              AI engine analyzing threat log — evaluating OWASP payload obfuscation and drafting mitigation steps.
            </p>
          </div>
        ) : analysisText ? (
          <div className="space-y-4 text-xs leading-relaxed text-gray-200">
            <div className="bg-surface-2 border border-gray-800 p-4 rounded-lg space-y-3 whitespace-pre-wrap font-mono text-[11px] text-gray-300">
              {analysisText}
            </div>
          </div>
        ) : (
          <div className="p-8 text-center text-gray-500 text-xs font-mono">
            No analysis report generated.
          </div>
        )}
      </div>

      {/* Drawer Footer */}
      <div className="p-4 bg-surface-3 border-t border-gray-800 flex items-center justify-between font-mono">
        <span className="text-xs text-gray-500">
          {analysisSource === 'gemini'
            ? 'Model: gemini-3.6-flash (Gemini)'
            : 'Source: Local Threat Engine (fallback)'}
        </span>

        <div className="flex items-center gap-2">
          {analysisText && (
            <CopyButton
              text={analysisText}
              label="Copy Triage Brief"
              className="px-3 py-1.5 bg-gray-800 hover:bg-gray-700 text-gray-200 text-xs font-medium rounded transition-all flex items-center gap-1.5"
            />
          )}
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-gray-800 hover:bg-gray-700 text-gray-200 text-xs font-medium rounded transition-all"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
