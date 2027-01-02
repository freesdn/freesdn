// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import { formatDateTime } from '@/lib/formatLocale';
import { browserZone } from '@/lib/timezones';
import { cn } from '@/lib/utils';

/** Whose time the fields beside it are in. A page that is used from another place than its devices has to say so. */
export function TimeZoneNote({ className }: { className?: string }) {
  const { t } = useTranslation('common');
  return <p className={cn('text-xs text-muted-foreground', className)}>{t('TimeZoneNote.yours', { zone: browserZone() })}</p>;
}

/** For times the server reads in UTC: what one of them is for the reader. */
export function UtcNote({ hour, className }: { hour: number; className?: string }) {
  const { t } = useTranslation('common');
  const time = formatDateTime(new Date(new Date().setUTCHours(hour, 0, 0, 0)), 'timeShort');
  return (
    <p className={cn('text-xs text-muted-foreground', className)}>
      {t('TimeZoneNote.utc', { utc: `${String(hour).padStart(2, '0')}:00`, time, zone: browserZone() })}
    </p>
  );
}
