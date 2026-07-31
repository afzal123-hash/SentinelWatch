import { useEffect, useState } from 'react';

export interface PaginationState {
  page: number;
  setPage: (page: number) => void;
  pageSize: number;
  setPageSize: (size: number) => void;
  pageCount: number;
  start: number;
  end: number;
  slice: <T>(items: T[]) => T[];
}

/**
 * Client-side pagination state. Automatically clamps the current page when the
 * dataset shrinks below the current page.
 */
export function usePagination(totalItems: number, defaultPageSize = 20): PaginationState {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(defaultPageSize);

  const pageCount = Math.max(1, Math.ceil(totalItems / pageSize));

  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  const start = (page - 1) * pageSize;
  const end = Math.min(start + pageSize, totalItems);

  return {
    page,
    setPage,
    pageSize,
    setPageSize,
    pageCount,
    start,
    end,
    slice: <T,>(items: T[]): T[] => items.slice(start, end),
  };
}
