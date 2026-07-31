import React from 'react';

interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  padded?: boolean;
}

export const Card: React.FC<CardProps> = ({
  padded = true,
  className = '',
  ...props
}) => (
  <div
    className={`bg-surface border border-gray-800 rounded-xl shadow-sm ${
      padded ? 'p-5' : ''
    } ${className}`}
    {...props}
  />
);

interface CardHeaderProps extends React.HTMLAttributes<HTMLDivElement> {}

export const CardHeader: React.FC<CardHeaderProps> = ({
  className = '',
  ...props
}) => (
  <div className={`flex items-center justify-between gap-3 ${className}`} {...props} />
);

interface CardTitleProps extends React.HTMLAttributes<HTMLHeadingElement> {
  icon?: React.ReactNode;
  iconClassName?: string;
}

export const CardTitle: React.FC<CardTitleProps> = ({
  icon,
  iconClassName = 'text-gray-400',
  className = '',
  children,
  ...props
}) => (
  <h3
    className={`flex items-center gap-2 text-base font-bold text-gray-300 uppercase tracking-widest font-mono ${className}`}
    {...props}
  >
    {icon && <span className={`shrink-0 ${iconClassName}`}>{icon}</span>}
    {children}
  </h3>
);
