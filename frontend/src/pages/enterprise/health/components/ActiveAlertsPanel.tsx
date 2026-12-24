// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { Bell, ArrowRight } from 'lucide-react';
import { ReadProblem } from '@/components/ui/empty-state';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { alertRulesApi } from '@/lib/api';
import { useMinuteTick } from '@/hooks/useMinuteTick';

interface ActiveAlertsPanelProps {
  siteId?: string;
}

const severityStyles: Record<string, string> = {
  critical: 'bg-destructive/10 text-destructive border-destructive/20',
  warning: 'bg-warning/10 text-warning border-warning/20',
  info: 'bg-info/10 text-info border-info/20',
};

function timeAgo(dateStr: string, t: (key: string, options?: Record<string, unknown>) => string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const minutes = Math.floor(diff / 60_000);
  if (minutes < 1) return t('ActiveAlertsPanel.time.justNow');
  if (minutes < 60) return t('ActiveAlertsPanel.time.minutesAgo', { minutes });
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t('ActiveAlertsPanel.time.hoursAgo', { hours });
  const days = Math.floor(hours / 24);
  return t('ActiveAlertsPanel.time.daysAgo', { days });
}

export function ActiveAlertsPanel({ siteId }: ActiveAlertsPanelProps) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('enterprise');
  const read = useQuery({
    queryKey: ['health', 'active-alerts', { siteId }],
    queryFn: () =>
      alertRulesApi
        .listAlerts({ status: 'firing', limit: 10, site_id: siteId })
        .then((r) => r.data),
    refetchInterval: 30_000,
  });
  const { data, isLoading, isError } = read;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Bell className="h-4 w-4" />
          {t('ActiveAlertsPanel.title')}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ReadProblem read={read} message={t('ActiveAlertsPanel.error')} className="mb-3" />
        {isLoading ? (
          <div className="space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : isError && !data ? null : !data?.alerts.length ? (
          <div className="flex flex-col items-center py-8 text-muted-foreground text-sm">
            <Bell className="h-8 w-8 mb-2 opacity-30" />
            {t('ActiveAlertsPanel.empty')}
          </div>
        ) : (
          <div className="space-y-2">
            {data.alerts.map((alert) => (
              <div
                key={alert.id}
                className="flex items-start gap-3 rounded-lg border p-3"
              >
                <Badge
                  variant="outline"
                  className={severityStyles[alert.severity] ?? severityStyles.info}
                >
                  {statusText(t, alert.severity)}
                </Badge>
                <div className="min-w-0 flex-1">
                  <p title={alert.title ?? alert.message ?? t('ActiveAlertsPanel.fallbackTitle')} className="text-sm font-medium truncate">
                    {alert.title ?? alert.message ?? t('ActiveAlertsPanel.fallbackTitle')}
                  </p>
                  {alert.device_id && (
                    // The alert carries only the device's id; its page has the name.
                    <Link to={`/devices/${alert.device_id}`} className="mt-0.5 inline-block text-xs text-primary hover:underline">
                      {t('ActiveAlertsPanel.viewDevice')}
                    </Link>
                  )}
                </div>
                <span className="text-xs text-muted-foreground whitespace-nowrap flex-shrink-0">
                  {alert.fired_at ? timeAgo(alert.fired_at, t) : ''}
                </span>
              </div>
            ))}

            <Link
              to="/alerts"
              className="flex items-center justify-center gap-1 pt-2 text-sm text-primary hover:underline"
            >
              {t('ActiveAlertsPanel.viewAll')}
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
