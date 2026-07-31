import React from 'react';
import { Skeleton } from './Skeleton';

/**
 * Lightweight placeholder shown while a lazy-loaded tab chunk is fetching.
 * Mirrors the standard page shell (header + card grid) so switching tabs
 * feels stable instead of blank.
 */
export const TabSkeleton: React.FC = () => (
  <div className="space-y-6" aria-hidden="true">
    <div className="bg-surface border border-gray-800 rounded-xl p-5 space-y-3">
      <Skeleton className="h-5 w-64" />
      <Skeleton className="h-4 w-96 max-w-full" />
    </div>
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <Skeleton className="h-28 w-full rounded-xl" />
      <Skeleton className="h-28 w-full rounded-xl" />
      <Skeleton className="h-28 w-full rounded-xl" />
      <Skeleton className="h-28 w-full rounded-xl" />
    </div>
    <Skeleton className="h-72 w-full rounded-xl" />
  </div>
);
