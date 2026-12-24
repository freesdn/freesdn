// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import type { MikroTikListResponse } from '@/lib/api';
import { formatLocale } from '@/lib/formatLocale';

/** Says that a list is longer than the rows the server gives of it. */
export function ListCut({ list }: { list?: MikroTikListResponse<unknown> }) {
  const { t } = useTranslation('firewall');
  if (!list || !(list.total > list.items.length)) return null;
  return (
    <p className="mb-3 text-sm text-muted-foreground" role="note">
      {t('MikroTikEdit.listCut', { shown: list.items.length.toLocaleString(formatLocale()), total: list.total.toLocaleString(formatLocale()) })}
    </p>
  );
}
