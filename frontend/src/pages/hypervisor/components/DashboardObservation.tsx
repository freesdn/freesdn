// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useTranslation } from 'react-i18next';
import type { HypervisorDashboard } from '@/lib/api';
import { useObservationFreshness } from './dashboardObservationState';
import { formatDateTime } from '@/lib/formatLocale';
import { relativeAge } from '@/lib/relativeTime';

export type Observation = Pick<HypervisorDashboard, 'collection_started_at' | 'observed_at' | 'served_at' | 'observation_age_seconds' | 'stale_after_seconds' | 'coverage' | 'metric_coverage'>;

export function DashboardObservation({ data, fleet = false }: { data: Observation; fleet?: boolean }) {
  const { t } = useTranslation('hypervisor');
  const freshness = useObservationFreshness(data);
  // Only what is missing is listed: "3 of 3 nodes read" three times over says nothing.
  const gaps = (['cpu', 'memory', 'node_filesystem'] as const).filter((key) => {
    const c = data.metric_coverage?.[key];
    return !c || c.status !== 'available' || c.observed_nodes < c.expected_nodes || !!c.reasons?.length;
  });
  return <div className="rounded-lg border border-border bg-muted/30 p-4 space-y-2" role="status">
    <p className={freshness.state === 'current' && data.coverage === 'complete_visible' ? 'text-foreground' : 'text-warning'}>
      {t(`DashboardObservation.freshness.${freshness.state}`)} · {t(`DashboardObservation.coverage.${data.coverage}`)}
    </p>
    {freshness.age !== null && <p className="text-xs text-muted-foreground">{t('DashboardObservation.collected', { time: formatDateTime(new Date(data.collection_started_at!)), ago: relativeAge(freshness.age) })}</p>}
    <p className="text-xs text-muted-foreground">{t('DashboardObservation.visibleScope')}</p>
    <p className="text-xs text-muted-foreground">{t('DashboardObservation.storageScope')}</p>
    {fleet && <p className="text-xs text-warning">{t('DashboardObservation.registrationScope')}</p>}
    {gaps.length > 0 && <ul className="text-xs text-warning space-y-1">
      {gaps.map(key => {
        const coverage = data.metric_coverage?.[key];
        return <li key={key}>{t(`DashboardObservation.metrics.${key}`)}: {t(`DashboardObservation.metricStatus.${coverage?.status ?? 'unavailable'}`)}
          {coverage && <> · {t('DashboardObservation.contributors', { count: coverage.expected_nodes, observed: coverage.observed_nodes, expected: coverage.expected_nodes })}
            {coverage.reasons?.length ? ` · ${coverage.reasons.map(reason => t(`DashboardObservation.reasons.${reason}`)).join(', ')}` : ''}</>}
        </li>;
      })}
    </ul>}
  </div>;
}
