// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { ReadProblem } from '@/components/ui/empty-state';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';
import { enterpriseApi } from '@/lib/api';
import { HealthStatusBadge } from './HealthStatusBadge';
import { keyLabel } from '@/lib/statusText';

/** The score components the API names (services/enterprise.py HEALTH_WEIGHTS) and their labels. */
const COMPONENT_KEYS: Record<string, string> = {
  reachability: 'reachability',
  latency: 'latency',
  drift: 'configDrift',
  error: 'errorRate',
  utilization: 'utilization',
  firmware: 'firmware',
};

interface TopIssuesPanelProps {
  siteId?: string;
}

function scoreColor(score: number): string {
  if (score >= 90) return 'text-success';
  if (score >= 70) return 'text-warning';
  if (score >= 50) return 'text-degraded';
  return 'text-destructive';
}

function componentBadgeColor(score: number | null, name: string | null): string {
  if (score == null || name == null) return 'text-muted-foreground';
  if (score >= 90) return 'bg-success/10 text-success border-success/20';
  if (score >= 70) return 'bg-warning/10 text-warning border-warning/20';
  if (score >= 50) return 'bg-degraded/10 text-degraded border-degraded/20';
  return 'bg-destructive/10 text-destructive border-destructive/20';
}

export function TopIssuesPanel({ siteId }: TopIssuesPanelProps) {
  const { t } = useTranslation('enterprise');
  const read = useQuery({
    queryKey: ['health', 'top-issues', { siteId }],
    queryFn: () => enterpriseApi.getTopIssues({ site_id: siteId, limit: 10 }).then((r) => r.data),
    refetchInterval: 60_000,
  });
  const { data, isLoading, isError } = read;

  // The server lists the ten lowest scores, also when every device is healthy (90 and up).
  const issues = (data?.issues ?? []).filter((issue) => issue.health_score < 90);

  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <AlertTriangle className="h-4 w-4" />
          {t('TopIssuesPanel.title')}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ReadProblem read={read} message={t('TopIssuesPanel.error')} className="mb-3" />
        {isLoading ? (
          <div className="space-y-3">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : isError && !data ? null : !issues.length ? (
          <div className="flex flex-col items-center py-8 text-muted-foreground text-sm">
            <AlertTriangle className="h-8 w-8 mb-2 opacity-30" />
            {t('TopIssuesPanel.empty')}
          </div>
        ) : (
          <div className="space-y-2">
            {issues.map((issue) => (
              <div
                key={issue.device_id}
                className="flex min-w-0 flex-col items-stretch gap-2 rounded-lg border p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <Link
                      to={`/devices/${issue.device_id}`}
                      title={issue.device_name}
                      className="font-medium text-sm hover:underline truncate"
                    >
                      {issue.device_name}
                    </Link>
                    <HealthStatusBadge status={issue.health_status} />
                  </div>
                  {issue.site_name && (
                    <p className="text-xs text-muted-foreground mt-0.5">{issue.site_name}</p>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-3 sm:ml-3 sm:shrink-0">
                  <Badge variant="outline" className={componentBadgeColor(issue.worst_component_score, issue.worst_component)}>
                    {issue.worst_component == null || issue.worst_component_score == null
                      ? t('common:Value.notAvailable')
                      : t('TopIssuesPanel.componentScore', {
                          name: COMPONENT_KEYS[issue.worst_component]
                            ? t(`DeviceHealthDrawer.scores.${COMPONENT_KEYS[issue.worst_component]}`)
                            : keyLabel(issue.worst_component),
                          score: issue.worst_component_score,
                        })}
                  </Badge>
                  <span className={cn('text-lg font-bold tabular-nums', scoreColor(issue.health_score))}>
                    {issue.health_score}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
