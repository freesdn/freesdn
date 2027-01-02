// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { formatDateTime } from '@/lib/formatLocale';

/**
 * A date with its time for a table column: beside each other while there is room, else below each other. As one text
 * it broke anywhere ("Dec 30, 2026, 9:53:00" / "AM"), and kept on one line it pushed the columns after it out of view.
 */
export function DateTimeText({ value, className }: { value: Date | number; className?: string }) {
  return (
    <span className={className}>
      <span className="inline-block whitespace-nowrap">{formatDateTime(value, 'date')}</span>{' '}
      <span className="inline-block whitespace-nowrap">{formatDateTime(value, 'time')}</span>
    </span>
  );
}
