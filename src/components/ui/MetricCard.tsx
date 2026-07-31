import React from 'react';
import { Skeleton } from './Skeleton';

interface MetricCardProps {
  icon: React.ReactNode;
  label: string;
  value: string;
  labelClassName?: string;
  iconClassName?: string;
  footer?: React.ReactNode;
  footerClassName?: string;
  isLoading?: boolean;
  accentClassName?: string;
}

/**
 * KPI metric card used across the dashboard header row.
 */
export const MetricCard: React.FC<MetricCardProps> = ({
  icon,
  label,
  value,
  labelClassName = 'text-gray-400',
  iconClassName = 'text-blue-400',
  footer,
  footerClassName = 'text-gray-400',
  isLoading = false,
  accentClassName = '',
}) => (
  <div
    className={`bg-surface border border-gray-800 rounded-xl shadow-sm p-5 ${accentClassName}`}
  >
    <p
      className={`text-sm font-mono font-semibold uppercase mb-1 flex items-center gap-1.5 ${labelClassName}`}
    >
      <span className={`shrink-0 ${iconClassName}`}>{icon}</span>
      {label}
    </p>
    {isLoading ? (
      <Skeleton className="h-10 w-20" />
    ) : (
      <p className="text-4xl font-light text-white font-mono tabular-nums">{value}</p>
    )}
    {footer && <div className={`text-xs mt-2 font-mono ${footerClassName}`}>{footer}</div>}
  </div>
);
