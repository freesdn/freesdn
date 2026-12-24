// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { ShieldCheck, ArrowRight } from 'lucide-react';
import { ReadProblem } from '@/components/ui/empty-state';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';
import { slaApi } from '@/lib/api';
import { formatDecimal } from '@/lib/number';

interface SLAComplianceCardProps {
  siteId?: string;
}

export function SLAComplianceCard({ siteId }: SLAComplianceCardProps) {
  const { t } = useTranslation('enterprise');
  const read = useQuery({
    queryKey: ['health', 'sla-summary', { siteId }],
    queryFn: () => slaApi.getSummary({ site_id: siteId }).then((r) => r.data),
    refetchInterval: 60_000,
  });
  const { data, isLoading, isError } = read;

  // Null while no policy has been evaluated (or measured): that is no 0%.
  const compliance = data?.avg_compliance_percent ?? null;
  const activePolicies = data?.active_policies ?? 0;
  // "0.0%" red is misleading when there are no SLA policies at all,
  // a fresh tenant sees a panic-coloured card on its first login because
  // the average of zero policies is mathematically 0. Treat 0 policies
  // as "N/A" with muted styling instead.
  const hasPolicies = activePolicies > 0;
  const complianceColor = !hasPolicies || compliance === null
    ? 'text-muted-foreground'
    : compliance >= 95 ? 'text-success'
    : compliance >= 80 ? 'text-warning'
    : 'text-destructive';

  const complianceBg = !hasPolicies || compliance === null
    ? 'bg-muted/30'
    : compliance >= 95 ? 'bg-success/10'
    : compliance >= 80 ? 'bg-warning/10'
    : 'bg-destructive/10';

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheck className="h-4 w-4" />
          {t('SLAComplianceCard.title')}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ReadProblem read={read} message={t('SLAComplianceCard.error')} className="mb-3" />
        {isLoading ? (
          <div className="space-y-3">
            <Skeleton className="h-20" />
            <Skeleton className="h-6 w-2/3" />
          </div>
        ) : isError && !data ? null : (
          <div className="space-y-4">
            <div className={cn('rounded-xl p-4 text-center', complianceBg)}>
              <span className={cn('text-4xl font-bold tabular-nums', complianceColor)}>
                {hasPolicies && compliance !== null ? `${formatDecimal(compliance, 1)}%` : t('SLAComplianceCard.notAvailable')}
              </span>
              <p className="text-xs text-muted-foreground mt-1">
                {!hasPolicies
                  ? t('SLAComplianceCard.noPolicies')
                  : compliance === null
                    ? t('SLAComplianceCard.notEvaluated')
                    : t('SLAComplianceCard.overallCompliance')}
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-lg border p-3 text-center">
                <div className="text-xl font-semibold">{data?.active_policies ?? 0}</div>
                <div className="text-xs text-muted-foreground">{t('SLAComplianceCard.activePolicies')}</div>
              </div>
              <div className="rounded-lg border p-3 text-center">
                <div className={cn('text-xl font-semibold', (data?.active_breaches ?? 0) > 0 ? 'text-destructive' : 'text-success')}>
                  {data?.active_breaches ?? 0}
                </div>
                <div className="text-xs text-muted-foreground">{t('SLAComplianceCard.activeBreaches')}</div>
              </div>
            </div>

            <Link
              to="/sla"
              className="flex items-center justify-center gap-1 text-sm text-primary hover:underline"
            >
              {t('SLAComplianceCard.viewDashboard')}
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
