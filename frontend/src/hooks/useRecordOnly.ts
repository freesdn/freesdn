// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';

import { useConfirm } from '@/components/ui/confirm-dialog';
import { useToast } from '@/hooks/use-toast';
import { sentences } from '@/lib/sentences';

/**
 * A delete goes to the controller or gateway first. When that does not delete it, FreeSDN keeps its record, so that
 * nothing is left on a device that no page shows. For a device that is gone for good the record could then never be
 * removed: this says why it was kept and offers to remove the record alone. True when it was removed.
 */
export function useRecordOnly() {
  const { t } = useTranslation('common');
  const { toast } = useToast();
  const confirm = useConfirm();
  return useCallback(async (explanation: string, removeRecord: () => Promise<unknown>): Promise<boolean> => {
    const body = t('RecordOnly.body');
    // The reason of a controller may come without a full stop.
    const ended = /[.?!。！？]$/.test(explanation) ? explanation : `${explanation}${body.slice(-1)}`;
    const only = await confirm({
      title: t('RecordOnly.title'),
      description: sentences(ended, body),
      confirmLabel: t('RecordOnly.action'),
      cancelLabel: t('RecordOnly.keep'),
      destructive: true,
    });
    if (!only) return false;
    await removeRecord();
    toast({ title: t('RecordOnly.done') });
    return true;
  }, [confirm, t, toast]);
}
