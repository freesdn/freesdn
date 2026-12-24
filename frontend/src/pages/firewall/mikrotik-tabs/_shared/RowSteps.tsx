// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '@/components/ui/button';
import { formatLocale } from '@/lib/formatLocale';

/** A list can hold 2,000 rows: drawing them all at once froze the page for seconds. */
export const ROW_STEP = 200;

export interface RowSteps<T> {
  rows: T[];
  /** Rows that are loaded and not drawn yet. */
  left: number;
  more: () => void;
  all: () => void;
}

/** The first rows of a table, and more of them on request. */
export function useRowSteps<T>(rows: T[]): RowSteps<T> {
  const [count, setCount] = useState(ROW_STEP);
  return {
    rows: rows.slice(0, count),
    left: Math.max(0, rows.length - count),
    more: () => setCount((c) => c + ROW_STEP),
    all: () => setCount(Infinity),
  };
}

/** The table's last row while there are more: how many are left, and the buttons that draw them. */
export function RowStepsFoot({ steps }: { steps: RowSteps<unknown> }) {
  const { t } = useTranslation('common');
  if (steps.left === 0) return null;
  const text = (n: number) => n.toLocaleString(formatLocale());
  return (
    <tfoot>
      <tr>
        <td colSpan={99} className="px-3 py-3">
          <div className="flex w-fit max-w-[calc(100vw-6rem)] flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onClick={steps.more}>
              {t('RowSteps.more', { next: text(Math.min(ROW_STEP, steps.left)) })}
            </Button>
            <Button size="sm" variant="ghost" onClick={steps.all}>{t('RowSteps.all')}</Button>
            <span className="text-sm text-muted-foreground">{t('RowSteps.left', { left: text(steps.left) })}</span>
          </div>
        </td>
      </tr>
    </tfoot>
  );
}
