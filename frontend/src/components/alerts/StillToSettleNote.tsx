// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { AlertTriangle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { AlertInstance } from '@/lib/api';

/** In the details of an alert that reads "resolved" and still makes FreeSDN refuse changes. */
export function StillToSettleNote({ alert }: { alert: Pick<AlertInstance, 'still_to_settle'> }) {
  const { t } = useTranslation('alerts');
  if (!alert.still_to_settle) return null;
  return (
    <div role="note" className="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning/10 p-3 text-sm">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
      <p>{t('AlertsPage.detail.stillToSettle')}</p>
    </div>
  );
}
