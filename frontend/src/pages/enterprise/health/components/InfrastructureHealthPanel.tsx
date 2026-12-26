// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { statusText, humanizeValue } from '@/lib/statusText';
import { Database, HardDrive, Cog, CheckCircle2, AlertTriangle, XCircle } from 'lucide-react';
import { ReadProblem } from '@/components/ui/empty-state';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';

import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';
import { enterpriseApi } from '@/lib/api';

const COMPONENT_ICONS: Record<string, React.ElementType> = {
  database: Database,
  postgres: Database,
  redis: HardDrive,
  celery: Cog,
  worker: Cog,
};

/** The server still names the cache "redis"; what runs is Valkey. */
const componentName = (name: string): string => (name.toLowerCase() === 'redis' ? 'Valkey' : humanizeValue(name));

function statusDot(status: string): string {
  switch (status) {
    case 'healthy':
    case 'ok':
    case 'up':
      return 'bg-success';
    case 'warning':
    case 'degraded':
      return 'bg-warning';
    default:
      return 'bg-destructive';
  }
}

function statusBadgeClass(status: string): string {
  switch (status) {
    case 'healthy':
    case 'ok':
    case 'up':
      return 'bg-success/10 text-success border-success/20';
    case 'warning':
    case 'degraded':
      return 'bg-warning/10 text-warning border-warning/20';
    default:
      return 'bg-destructive/10 text-destructive border-destructive/20';
  }
}

export function InfrastructureHealthPanel() {
  const { t } = useTranslation('enterprise');
  const read = useQuery({
    queryKey: ['health', 'infrastructure'],
    queryFn: () => enterpriseApi.getInfrastructureHealth().then((r) => r.data),
    refetchInterval: 30_000,
  });
  const { data, isLoading, isError } = read;

  const overallStatus = data?.status ?? 'unknown';

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Database className="h-4 w-4" />
          {t('InfrastructureHealthPanel.title')}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ReadProblem read={read} message={t('InfrastructureHealthPanel.loadError')} className="mb-3" />
        {isLoading ? (
          <div className="space-y-3">
            <Skeleton className="h-8" />
            <div className="grid gap-3 sm:grid-cols-3">
              {Array.from({ length: 3 }).map((_, i) => (
                <Skeleton key={i} className="h-24" />
              ))}
            </div>
          </div>
        ) : isError && !data ? null : (
          <div className="space-y-4">
            {/* Overall status banner */}
            <div className={cn('rounded-lg p-3 flex items-center gap-2', statusBadgeClass(overallStatus))}>
              {overallStatus === 'healthy' || overallStatus === 'ok' || overallStatus === 'up' ? (
                <CheckCircle2 className="h-4 w-4" />
              ) : overallStatus === 'warning' || overallStatus === 'degraded' ? (
                <AlertTriangle className="h-4 w-4" />
              ) : (
                <XCircle className="h-4 w-4" />
              )}
              <span className="text-sm font-medium">
                {t('InfrastructureHealthPanel.systemStatus', { status: statusText(t, overallStatus) })}
              </span>
              {data?.uptime_seconds != null && (
                <span className="ml-auto text-xs">
                  {t('InfrastructureHealthPanel.uptime', {
                    hours: Math.floor(data.uptime_seconds / 3600),
                    minutes: Math.floor((data.uptime_seconds % 3600) / 60),
                  })}
                </span>
              )}
            </div>

            {/* Component cards */}
            <div className="grid gap-3 sm:grid-cols-3">
              {(data?.components ?? []).map((comp) => {
                const Icon = COMPONENT_ICONS[comp.name.toLowerCase()] ?? Cog;
                return (
                  <div key={comp.name} className="rounded-lg border p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <Icon className="h-4 w-4 text-muted-foreground" />
                      <span className="text-sm font-medium">{t(`InfrastructureHealthPanel.components.${comp.name.toLowerCase()}`, { defaultValue: componentName(comp.name) })}</span>
                      <span className={cn('h-2 w-2 rounded-full ml-auto', statusDot(comp.status))} />
                    </div>
                    <div className="text-xs text-muted-foreground">{statusText(t, comp.status)}</div>
                    {comp.latency_ms != null && (
                      <div className="text-xs text-muted-foreground mt-1">
                        {t('InfrastructureHealthPanel.latencyLabel')}{' '}
                        <span className="font-medium text-foreground">
                          {t('InfrastructureHealthPanel.latencyValue', { ms: comp.latency_ms })}
                        </span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
