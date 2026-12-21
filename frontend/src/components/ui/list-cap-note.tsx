// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { formatLocale } from '@/lib/formatLocale';
import { cn } from '@/lib/utils';

/**
 * A list read with a page limit shows only part of what the server holds. When the reply's `total` is larger than
 * the rows it carried, say so: the table's search, sort and count work only on the rows shown.
 */
export function ListCapNote({ shown, total, className }: { shown: number; total?: number | null; className?: string }) {
  const { t } = useTranslation('common');
  if (total == null || !(total > shown)) return null;
  const nf = new Intl.NumberFormat(formatLocale());
  return (
    <p role="note" className={cn('text-sm text-muted-foreground', className)}>
      {t('ListCapNote.partial', { shown: nf.format(shown), total: nf.format(total) })}
    </p>
  );
}
