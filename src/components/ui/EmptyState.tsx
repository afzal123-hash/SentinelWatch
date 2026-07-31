import React from 'react';
import { Inbox } from 'lucide-react';

interface EmptyStateProps {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon,
  title,
  description,
  action,
  className = '',
}) => (
  <div
    className={`flex flex-col items-center justify-center text-center gap-2 p-12 ${className}`}
  >
    <div className="p-3 rounded-full bg-gray-800/60 text-gray-500">
      {icon || <Inbox className="w-6 h-6" />}
    </div>
    <p className="text-sm font-semibold text-gray-300">{title}</p>
    {description && (
      <p className="text-xs text-gray-500 max-w-sm font-sans leading-relaxed">{description}</p>
    )}
    {action && <div className="mt-1">{action}</div>}
  </div>
);
