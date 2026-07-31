import React from 'react';

interface SkeletonProps {
  className?: string;
}

/** Pulsing placeholder block used while data is loading. */
export const Skeleton: React.FC<SkeletonProps> = ({ className = '' }) => (
  <div
    aria-hidden="true"
    className={`animate-pulse bg-gray-800/60 rounded ${className}`}
  />
);
