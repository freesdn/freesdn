// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useToast } from '@/hooks/use-toast';
import { getApiErrorMessage } from '@/lib/api/errors';

/** What failed, by name and reason: "Uplink, Core: why". Empty when nothing did. */
export function failureText<T>(items: readonly T[], results: PromiseSettledResult<unknown>[], nameOf: (item: T) => string): string {
  const byReason = new Map<string, string[]>();
  results.forEach((result, i) => {
    if (result.status === 'fulfilled') return;
    const reason = getApiErrorMessage(result.reason);
    byReason.set(reason, [...(byReason.get(reason) ?? []), nameOf(items[i])]);
  });
  return [...byReason].map(([reason, names]) => `${names.join(', ')}: ${reason}`).join('\n');
}

/**
 * One request per selected row, and one message about all of them. A message per row named no row, and with many rows
 * the first ones left the screen unread.
 */
export function useBulkRun() {
  const { toast } = useToast();
  const { t } = useTranslation('common');
  return useCallback(async <T,>(
    items: readonly T[],
    nameOf: (item: T) => string,
    run: (item: T) => Promise<unknown>,
    /** Always called, e.g. to read the list again. */
    settled: () => void,
    /** Said when none failed. */
    done?: { title: string; description?: string },
  ): Promise<void> => {
    if (items.length === 0) return;
    const results = await Promise.allSettled(items.map(run));
    settled();
    const failed = results.filter((result) => result.status === 'rejected').length;
    if (failed) {
      toast({
        title: t('BulkRun.failed', { failed, total: items.length }),
        description: failureText(items, results, nameOf),
        variant: 'destructive',
        duration: 10_000,
      });
    } else if (done) {
      toast(done);
    }
  }, [toast, t]);
}
