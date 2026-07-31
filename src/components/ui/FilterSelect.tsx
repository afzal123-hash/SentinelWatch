import React from 'react';

interface FilterSelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  options: { value: string; label: string }[];
  selectClassName?: string;
}

/**
 * Labeled select used by filter bars. The visible label doubles as the
 * accessible label (htmlFor / id pairing).
 */
export const FilterSelect: React.FC<FilterSelectProps> = ({
  label,
  options,
  id,
  className = '',
  selectClassName = '',
  ...props
}) => {
  const selectId = id || `filter-${label.toLowerCase().replace(/\s+/g, '-')}`;
  return (
    <div className={className}>
      <label
        htmlFor={selectId}
        className="text-xs text-gray-400 block mb-1 uppercase font-mono font-semibold"
      >
        {label}
      </label>
      <select
        id={selectId}
        className={`w-full bg-surface-2 border border-gray-800 rounded-lg px-2.5 py-1.5 text-sm text-gray-200 focus:outline-none focus:border-blue-500 ${selectClassName}`}
        {...props}
      >
        {options.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </div>
  );
};
