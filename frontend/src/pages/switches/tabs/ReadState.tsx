// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ErrorState } from '@/components/ui/empty-state';
import { parseApiError } from '@/lib/api/errors';

/** One read behind a card: a query result, or the parts of it that say how the read went. */
export interface CardRead {
  data?: unknown;
  error: unknown;
  isLoading: boolean;
  refetch: () => unknown;
}

/** The read answered: only then may a card count its rows or call them none. */
export const wasRead = (read: CardRead) => !read.isLoading && !read.error;

/**
 * The content of one card, or why there is none: still loading, not served by this controller (HTTP 501: no retry,
 * a second try answers the same), or failed, with the server's reason and a retry. One card per read, so a failed
 * one does not take the others with it.
 */
export function ReadState({ read, loading, children }: { read: CardRead; loading?: string; children: ReactNode }) {
  const { t } = useTranslation('switches');
  if (read.isLoading) return <p className="text-sm text-muted-foreground py-4 text-center">{loading ?? t('ReadState.loading')}</p>;
  if (!read.error) return <>{children}</>;
  if (parseApiError(read.error).status === 501) {
    return <p className="text-sm text-muted-foreground py-4 text-center">{t('ReadState.notServed')}</p>;
  }
  return <ErrorState variant="compact" error={read.error} onRetry={() => { void read.refetch(); }} />;
}
