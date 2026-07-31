import React from 'react';
import { AlertCircle } from 'lucide-react';

interface ErrorStateProps {
  title?: string;
  description?: string;
  onRetry?: () => void;
  className?: string;
}

export const ErrorState: React.FC<ErrorStateProps> = ({
  title = 'Failed to load data',
  description = 'An unexpected error occurred while fetching data from the engine.',
  onRetry,
  className = '',
}) => (
  <div
    role="alert"
    className={`flex flex-col items-center justify-center text-center gap-2 p-10 bg-red-950/20 border border-red-800/40 rounded-xl ${className}`}
  >
    <div className="p-3 rounded-full bg-red-900/40 text-red-400">
      <AlertCircle className="w-6 h-6" />
    </div>
    <p className="text-sm font-semibold text-red-300">{title}</p>
    <p className="text-xs text-red-400/80 max-w-md font-sans leading-relaxed">{description}</p>
    {onRetry && (
      <button
        onClick={onRetry}
        className="mt-1 px-3.5 py-1.5 bg-red-900/60 hover:bg-red-900 text-red-200 border border-red-700 rounded-lg text-xs font-semibold transition-all"
      >
        Retry
      </button>
    )}
  </div>
);
