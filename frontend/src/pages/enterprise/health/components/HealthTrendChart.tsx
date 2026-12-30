// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { enterpriseApi, type HealthDailySnapshotResponse } from '@/lib/api';
import { formatLocale } from '@/lib/formatLocale';
import { useRememberedState } from '@/hooks/useRememberedState';


type RangeKey = '7d' | '30d' | '90d';

const RANGES: Array<{ label: RangeKey }> = [
  { label: '7d' },
  { label: '30d' },
  { label: '90d' },
];

/**
 * One point per day. The API stores a row per site and day, so without a site it answers several rows for one date;
 * each average counts by the devices it was measured on (a site with none has no average and is left out).
 */
function dailyTrend(snapshots: HealthDailySnapshotResponse[]) {
  const days = new Map<string, { sum: number; devices: number }>();
  for (const snap of snapshots) {
    const day = days.get(snap.snapshot_date) ?? { sum: 0, devices: 0 };
    if (snap.avg_health_score != null) {
      const measured = snap.healthy_count + snap.warning_count + snap.degraded_count + snap.critical_count;
      // An average with no counts beside it still is a measurement: it counts once.
      const devices = measured > 0 ? measured : 1;
      day.sum += snap.avg_health_score * devices;
      day.devices += devices;
    }
    days.set(snap.snapshot_date, day);
  }
  return [...days.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, { sum, devices }]) => ({
      // A date without a time is read as midnight UTC: shown in UTC too, or it is the day before in the Americas.
      time: new Date(date).toLocaleDateString(formatLocale(), { month: 'short', day: 'numeric', timeZone: 'UTC' }),
      score: devices > 0 ? Math.round(sum / devices) : null,
    }));
}

export function HealthTrendChart({ siteId }: { siteId?: string }) {
  const { t } = useTranslation('enterprise');
  const [range, setRange] = useRememberedState<RangeKey>('healthTrendRange', '7d');

  // Fetch daily snapshots from API
  const { data: dailySnapshots, isLoading, isError, error: failure, dataUpdatedAt, refetch } = useQuery<HealthDailySnapshotResponse[]>({
    queryKey: ['health', 'history', range, siteId],
    queryFn: () =>
      enterpriseApi.getHealthHistory({ range, site_id: siteId }).then((r) => r.data),
    refetchInterval: 60000,
  });

  // Daily chart data from API snapshots
  const chartData = useMemo(() => dailyTrend(dailySnapshots ?? []), [dailySnapshots]);

  const hasData = chartData.some((point) => point.score !== null);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between pb-2">
        <CardTitle className="text-base">{t('HealthTrendChart.title')}</CardTitle>
        <div className="flex gap-1">
          {RANGES.map((r) => (
            <Button
              aria-pressed={range === r.label}
              key={r.label}
              variant={range === r.label ? 'default' : 'ghost'}
              size="sm"
              className="h-7 px-2 text-xs"
              onClick={() => setRange(r.label)}
            >
              {t(`HealthTrendChart.ranges.${r.label}`)}
            </Button>
          ))}
        </div>
      </CardHeader>
      <CardContent>
        <StaleReadBanner show={isError && !!dailySnapshots} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} className="mb-3" />
        {isLoading ? (
          <Skeleton className="h-48" />
        ) : isError && !dailySnapshots ? (
          <ErrorState variant="compact" error={failure} message={t('HealthTrendChart.failed')} onRetry={() => void refetch()} />
        ) : !hasData ? (
          <div className="flex items-center justify-center h-48 text-sm text-muted-foreground">
            {t('HealthTrendChart.empty')}
          </div>
        ) : (
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 5, right: 10, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="healthGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="hsl(var(--success))" stopOpacity={0.4} />
                    <stop offset="50%" stopColor="hsl(var(--warning))" stopOpacity={0.2} />
                    <stop offset="100%" stopColor="hsl(var(--destructive))" stopOpacity={0.1} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                <XAxis
                  dataKey="time"
                  tick={{ fontSize: 11 }}
                  className="text-muted-foreground"
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fontSize: 11 }}
                  className="text-muted-foreground"
                  width={35}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: 'hsl(var(--card))',
                    border: '1px solid hsl(var(--border))',
                    borderRadius: '0.5rem',
                    fontSize: '0.75rem',
                  }}
                  formatter={(value) => [`${Number(value)}`, t('HealthTrendChart.healthScore')]}
                />
                <Area
                  type="monotone"
                  dataKey="score"
                  stroke="hsl(var(--primary))"
                  strokeWidth={2}
                  fill="url(#healthGradient)"
                  animationDuration={800}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
