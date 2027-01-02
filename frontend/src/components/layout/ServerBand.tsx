// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { RefreshCw, UserRound, WifiOff } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { formatDateTime } from '@/lib/formatLocale';
import { leavePage } from '@/lib/leavePage';
import { forgetOtherPerson, hasOtherPersonCome } from '@/lib/otherPerson';
import { connectNow, useServerReach } from '@/lib/serverReach';
import { cn } from '@/lib/utils';

const TODAY_MS = 12 * 60 * 60 * 1000;

/**
 * One line under the top bar while the server does not answer: since when, and that the figures are from before. Each
 * page only knows its own failed reads, and one without a timer has none. Then one line when the server has a new
 * release and this tab still runs the old one. And one after the page was loaded again for another person.
 * `floating`: over a camera wall, which has no top bar.
 */
export function ServerBand({ floating = false }: { floating?: boolean }) {
  const { t } = useTranslation('common');
  const { awaySince, updated } = useServerReach();
  // Set after the first drawing: a screen reader says only what comes into a line that is there already.
  const [otherPerson, setOtherPerson] = useState(false);
  useEffect(() => setOtherPerson(hasOtherPersonCome()), []);
  const kind = awaySince !== null ? 'away' : otherPerson ? 'otherPerson' : updated ? 'updated' : null;
  const away = kind === 'away';
  // A wall that nobody operates keeps its picture: nobody is there to press the button.
  const shown = kind && (away || !floating);
  const Icon = away ? WifiOff : kind === 'otherPerson' ? UserRound : RefreshCw;
  const press = () => {
    if (away) void connectNow();
    else if (kind === 'updated') leavePage.reload();
    else {
      forgetOtherPerson();
      setOtherPerson(false);
    }
  };
  return (
    <div role="status" className={cn('z-20', floating ? 'fixed inset-x-0 top-2 flex justify-center px-2' : 'sticky top-16 bg-background')}>
      {shown && (
        <div
          className={cn(
            'flex flex-wrap items-center gap-x-3 gap-y-1 text-sm px-3 py-2',
            floating ? 'rounded-md border bg-background shadow-lg' : 'border-b sm:px-6',
            away ? 'border-warning/40' : 'border-info/40',
            !floating && (away ? 'bg-warning/10' : 'bg-info/10'),
          )}
        >
          <Icon aria-hidden className={cn('h-4 w-4 shrink-0', away ? 'text-warning' : 'text-info')} />
          <span className="min-w-0 flex-1 basis-56">
            {awaySince !== null
              ? t('ServerBand.away', { time: formatDateTime(awaySince, Date.now() - awaySince < TODAY_MS ? 'timeShort' : 'dateTimeShort') })
              : t(`ServerBand.${kind}`)}
          </span>
          {!floating && (
            <Button type="button" variant="outline" size="sm" onClick={press}>
              {away ? t('ServerBand.tryNow') : kind === 'updated' ? t('ServerBand.reload') : t('ServerBand.understood')}
            </Button>
          )}
        </div>
      )}
    </div>
  );
}
