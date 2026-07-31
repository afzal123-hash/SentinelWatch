import React from 'react';

export type BadgeTone =
  | 'neutral'
  | 'red'
  | 'redDark'
  | 'amber'
  | 'green'
  | 'blue'
  | 'purple'
  | 'pink'
  | 'gray';

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: 'bg-gray-800 text-gray-300 border border-gray-700',
  red: 'bg-red-900/30 text-red-400 border border-red-800/50',
  redDark: 'bg-red-950 text-red-300 border border-red-700',
  amber: 'bg-amber-900/30 text-amber-400 border border-amber-800/50',
  green: 'bg-emerald-900/30 text-emerald-400 border border-emerald-800/50',
  blue: 'bg-blue-900/30 text-blue-400 border border-blue-800/50',
  purple: 'bg-purple-900/30 text-purple-400 border border-purple-800/50',
  pink: 'bg-pink-900/30 text-pink-400 border border-pink-800/50',
  gray: 'bg-gray-800 text-gray-500 border border-gray-700',
};

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
}

export const Badge: React.FC<BadgeProps> = ({
  tone = 'neutral',
  className = '',
  children,
  ...props
}) => (
  <span
    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wide whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
    {...props}
  >
    {children}
  </span>
);
