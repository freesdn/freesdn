// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * DiscoveryStats - the network scans the server still knows, in numbers.
 *
 * They come from the scan history, the list below the scan form: it covers the last hour and holds at most 20 scans.
 * What it does not hold (adopted or waiting devices) has no card.
 */

import {
  Radar,
  Server,
  Wifi,
  AlertCircle,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Card, CardContent } from '@/components/ui/card';
import { cn } from '@/lib/utils';
import { useScanHistory } from './useScanHistory';

export default function DiscoveryStats() {
  const { t } = useTranslation('common');
  const { data: scans } = useScanHistory();
  const count = (...states: string[]) => scans?.filter((s) => states.includes(s.status)).length;
  const stats = [
    { key: 'recentScans', value: scans?.length, icon: Radar, color: 'text-info', bg: 'bg-info/10' },
    { key: 'latestFound', value: scans?.find((s) => s.status === 'completed')?.total_discovered, icon: Server, color: 'text-success', bg: 'bg-success/10' },
    { key: 'activeScans', value: count('running', 'pending'), icon: Wifi, color: 'text-warning', bg: 'bg-warning/10', warn: true },
    { key: 'failedScans', value: count('failed'), icon: AlertCircle, color: 'text-destructive', bg: 'bg-destructive/10', warn: true },
  ];
  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
        {stats.map(({ key, value, icon: Icon, color, bg, warn }) => (
          <Card key={key}>
            <CardContent noOffset className="pb-3">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground">{t(`DiscoveryStats.stats.${key}`)}</p>
                  <p className={cn('text-2xl font-bold', warn && !!value && color)}>{value ?? '-'}</p>
                </div>
                <div className={cn('w-9 h-9 rounded-lg flex items-center justify-center', bg)}>
                  <Icon className={cn('h-5 w-5', color)} />
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">{t('DiscoveryStats.scope')}</p>
    </div>
  );
}
