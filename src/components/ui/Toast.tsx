import React from 'react';
import { ShieldCheck, X } from 'lucide-react';

export type ToastType = 'info' | 'success' | 'alert';

interface ToastProps {
  toast: { type: ToastType; text: string };
  onDismiss: () => void;
}

const TOAST_STYLES: Record<ToastType, { box: string; icon: string }> = {
  alert: {
    box: 'bg-red-950/90 border-red-500/50 text-red-200 shadow-red-950/50',
    icon: 'text-red-400',
  },
  success: {
    box: 'bg-emerald-950/90 border-emerald-500/50 text-emerald-200 shadow-emerald-950/50',
    icon: 'text-emerald-400',
  },
  info: {
    box: 'bg-blue-950/90 border-blue-500/50 text-blue-200 shadow-blue-950/50',
    icon: 'text-blue-400',
  },
};

export const Toast: React.FC<ToastProps> = ({ toast, onDismiss }) => {
  const styles = TOAST_STYLES[toast.type];

  return (
    <div
      role={toast.type === 'alert' ? 'alert' : 'status'}
      aria-live={toast.type === 'info' ? 'polite' : 'assertive'}
      className={`fixed top-16 right-4 z-[60] max-w-md animate-in slide-in-from-top duration-300 ${styles.box}`}
    >
      <div className="p-3.5 rounded-xl shadow-2xl border flex items-center justify-between gap-3 text-xs font-mono">
        <div className="flex items-center gap-2">
          <ShieldCheck className={`w-4 h-4 shrink-0 ${styles.icon}`} />
          <span>{toast.text}</span>
        </div>
        <button
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="p-1 hover:bg-white/10 rounded transition-colors shrink-0"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
};
