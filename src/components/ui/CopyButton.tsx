import React from 'react';
import { Check, Copy } from 'lucide-react';
import { useCopyToClipboard } from '../../hooks/useCopyToClipboard';

interface CopyButtonProps {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
}

/**
 * Copy-to-clipboard button with transient success feedback.
 */
export const CopyButton: React.FC<CopyButtonProps> = ({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  className = 'text-blue-400 hover:underline flex items-center gap-1 font-semibold',
}) => {
  const { copied, copy } = useCopyToClipboard();

  const handleClick = (e: React.MouseEvent) => {
    e.stopPropagation();
    copy(text);
  };

  return (
    <button
      onClick={handleClick}
      aria-live="polite"
      className={className}
    >
      {copied ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
      {copied ? copiedLabel : label}
    </button>
  );
};
