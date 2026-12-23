// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';

import { useToast } from '@/hooks/use-toast';
import { controllersApi } from '@/lib/api/controllers';
import { getApiErrorMessage } from '@/lib/api/errors';

/**
 * Starts a sync of every enabled controller, of one site if given, and says how many started. The server refuses
 * to sync a disabled one, so it is left out and not counted as a failure.
 * Resolves to how many controllers were asked, or null when the list could not be read.
 */
export function useSyncAllControllers() {
  const { t } = useTranslation('common');
  const { toast } = useToast();

  return useCallback(async (siteId?: string): Promise<number | null> => {
    try {
      const ids: string[] = [];
      for (let page = 1; ; page++) {
        const { data } = await controllersApi.getAll(siteId, 100, undefined, page, true);
        const items: { id: string }[] = data?.items ?? [];
        ids.push(...items.map((item) => item.id));
        if (items.length === 0 || ids.length >= (data?.total ?? 0)) break;
      }

      if (ids.length === 0) {
        toast({ title: t('CommandPalette.sync.none.title'), description: t('CommandPalette.sync.none.description') });
        return 0;
      }

      const results = await Promise.allSettled(ids.map((id) => controllersApi.sync(id)));
      const refused = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
      const count = results.filter((r) => r.status === 'fulfilled').length;
      if (!refused) {
        toast({ title: t('CommandPalette.sync.started.title'), description: t('CommandPalette.sync.started.description', { count }) });
        return ids.length;
      }
      const outcome = count === 0
        ? t('CommandPalette.sync.failed.description')
        : t('CommandPalette.sync.partial.description', { count, failed: ids.length - count });
      toast({
        title: t(count === 0 ? 'CommandPalette.sync.failed.title' : 'CommandPalette.sync.partial.title'),
        description: `${outcome} ${getApiErrorMessage(refused.reason, '')}`.trim(),
        variant: 'destructive',
      });
      return ids.length;
    } catch (error) {
      // The list could not be read: "no controllers" would be a guess.
      toast({
        title: t('CommandPalette.sync.failed.title'),
        description: getApiErrorMessage(error, t('CommandPalette.sync.error')),
        variant: 'destructive',
      });
      return null;
    }
  }, [t, toast]);
}
