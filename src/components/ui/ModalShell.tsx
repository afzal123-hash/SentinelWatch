import React from 'react';
import { useDialog } from '../../hooks/useDialog';

interface ModalShellProps {
  onClose: () => void;
  labelledBy: string;
  describedBy?: string;
  size?: 'sm' | 'md' | 'lg' | 'xl';
  panelClassName?: string;
  children: React.ReactNode;
}

const SIZE_CLASSES: Record<string, string> = {
  sm: 'max-w-lg',
  md: 'max-w-xl',
  lg: 'max-w-2xl',
  xl: 'max-w-3xl',
};

/**
 * Accessible modal wrapper: Escape-to-close, body scroll lock, backdrop click,
 * focus restore, and ARIA dialog semantics.
 */
export const ModalShell: React.FC<ModalShellProps> = ({
  onClose,
  labelledBy,
  describedBy,
  size = 'md',
  panelClassName = '',
  children,
}) => {
  const dialogRef = useDialog(onClose);

  return (
    <div
      className="fixed inset-0 z-50 bg-bg/80 backdrop-blur-sm flex items-center justify-center p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        aria-describedby={describedBy}
        tabIndex={-1}
        className={`bg-surface border border-gray-800 rounded-2xl w-full ${SIZE_CLASSES[size]} shadow-2xl overflow-hidden ${panelClassName}`}
      >
        {children}
      </div>
    </div>
  );
};
