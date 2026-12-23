// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect } from 'react';
import { clampPage } from '@/lib/paging';

/**
 * Steps a list back to its last page when the page (1-based) is past the end: the rows of the last page were deleted,
 * or a remembered page belongs to a list that is shorter now. `pages` is undefined until the server has answered.
 */
export function useStepBack(page: number, pages: number | undefined, setPage: (page: number) => void): void {
  useEffect(() => {
    if (pages === undefined) return;
    const last = clampPage(page - 1, pages) + 1;
    if (page !== last) setPage(last);
  }, [page, pages, setPage]);
}
