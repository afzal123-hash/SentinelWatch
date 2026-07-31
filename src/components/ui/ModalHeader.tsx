import React from 'react';
import { X } from 'lucide-react';

interface ModalHeaderProps {
  id: string;
  icon: React.ReactNode;
  title: string;
  subtitle?: string;
  onClose: () => void;
  closeLabel?: string;
  iconClassName?: string;
}

/**
 * Consistent modal/drawer header: icon tile, title, subtitle, close button.
 */
export const ModalHeader: React.FC<ModalHeaderProps> = ({
  id,
  icon,
  title,
  subtitle,
  onClose,
  closeLabel = 'Close dialog',
  iconClassName = 'text-blue-400 border-blue-500/20',
}) => (
  <div className="p-4 bg-surface-3 border-b border-gray-800 flex items-center justify-between">
    <div className="flex items-center gap-3">
      <div className={`p-2 bg-blue-600/10 rounded-lg border ${iconClassName}`}>{icon}</div>
      <div>
        <h3 id={id} className="text-sm font-bold text-white">
          {title}
        </h3>
        {subtitle && <p className="text-xs text-gray-400 font-sans">{subtitle}</p>}
      </div>
    </div>
    <button
      onClick={onClose}
      aria-label={closeLabel}
      className="p-1.5 text-gray-400 hover:text-white hover:bg-gray-800 rounded-lg transition-colors"
    >
      <X className="w-5 h-5" />
    </button>
  </div>
);
