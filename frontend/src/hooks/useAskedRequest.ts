// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';

import { useConfirm } from '@/components/ui/confirm-dialog';
import { confirmationQuestion } from '@/lib/api/errors';

/**
 * Some changes the server answers with a question first (409, type "confirmation_required"): a rule that could cut
 * FreeSDN off from its router, a restart that would load such changes. Nothing is changed by then. This shows the
 * question, in the server's words, and sends the same request once more, confirmed, only when the operator agrees.
 *
 * Every request goes out unconfirmed first. A "no" resolves to undefined: nothing happened, which is no failure. Any
 * other refusal is final and is thrown as it came.
 */
export function useAskedRequest() {
  const { t } = useTranslation('common');
  const confirm = useConfirm();
  return useCallback(async <T,>(send: (confirmed: boolean) => Promise<T>): Promise<T | undefined> => {
    try {
      return await send(false);
    } catch (error) {
      const question = confirmationQuestion(error);
      if (!question) throw error;
      const agreed = await confirm({
        title: t('AskedRequest.title'),
        description: question,
        confirmLabel: t('AskedRequest.goAhead'),
        destructive: true,
      });
      return agreed ? send(true) : undefined;
    }
  }, [confirm, t]);
}
