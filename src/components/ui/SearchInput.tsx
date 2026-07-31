import React from 'react';
import { Search } from 'lucide-react';

interface SearchInputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  /** Accessible label. Defaults to the placeholder so the field is announced. */
  label?: string;
  containerClassName?: string;
}

/**
 * Icon-prefixed search input used by every list page (logs, IPs, alerts,
 * rules). Provides a real <label> for screen readers.
 */
export const SearchInput: React.FC<SearchInputProps> = ({
  label,
  placeholder = 'Search…',
  containerClassName = '',
  className = '',
  id,
  ...props
}) => {
  const inputId = id || `search-${placeholder.replace(/\s+/g, '-').toLowerCase()}`;
  return (
    <div className={`relative w-full ${containerClassName}`}>
      <Search className="w-4 h-4 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
      {label && (
        <label htmlFor={inputId} className="sr-only">
          {label}
        </label>
      )}
      <input
        id={inputId}
        type="text"
        placeholder={placeholder}
        aria-label={label || placeholder}
        className={`w-full bg-surface-2 border border-gray-800 rounded-lg pl-9 pr-3 py-2 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:border-blue-500 transition-all ${className}`}
        {...props}
      />
    </div>
  );
};
