import React from 'react';

interface PageHeaderProps {
  icon?: React.ReactNode;
  iconClassName?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}

export const PageHeader: React.FC<PageHeaderProps> = ({
  icon,
  iconClassName = 'text-blue-400',
  title,
  description,
  actions,
}) => (
  <div className="bg-surface border border-gray-800 rounded-xl p-5 shadow-sm flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
    <div>
      <h2 className="text-base font-bold text-white flex items-center gap-2 font-mono">
        {icon && <span className={`shrink-0 ${iconClassName}`}>{icon}</span>}
        {title}
      </h2>
      {description && (
        <p className="text-sm text-gray-300 font-sans mt-0.5">{description}</p>
      )}
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
  </div>
);
