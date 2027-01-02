// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Cross-Site Comparison
 * =======================
 *
 * Compares every site in the operator's org side-by-side. Each metric
 * has a "worst" callout, the site with the lowest online-%, the site
 * with the most open alerts, etc., to help the operator triage
 * across a multi-site deployment without drilling into each site one
 * by one.
 *
 * Backed by GET /api/v1/analytics/sites/comparison (single batched
 * endpoint, total query cost is constant regardless of site count).
 */
import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import {
  AlertTriangle, MapPin, Activity, Phone, Server, Wifi, Camera,
  Shield, TrendingDown, ArrowRight, type LucideIcon,
} from 'lucide-react';
import { analyticsApi } from '@/lib/api/analytics';
import { PageHeader } from '@/components/layout';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { cn } from '@/lib/utils';
import { formatCount, formatDateTime } from '@/lib/formatLocale';
import { formatPercent } from '@/lib/number';

type SiteRow = NonNullable<Awaited<ReturnType<typeof analyticsApi.getSitesComparison>>['data']>['sites'][number];

function StatCell({
  value,
  subtext,
  worstHere,
}: {
  value: number | string | null | undefined;
  subtext?: string;
  worstHere?: boolean;
}) {
  const isEmpty = value == null || value === 0 || value === '';
  return (
    <td className={cn(
      'px-3 py-2 align-middle text-sm tabular-nums',
      worstHere && 'bg-destructive/5',
    )}>
      <div className="flex flex-col">
        <span className={cn(
          'font-medium',
          isEmpty && 'text-muted-foreground',
          worstHere && 'text-destructive',
        )}>
          {typeof value === 'number' ? formatCount(value) : value ?? '-'}
        </span>
        {subtext && (
          <span className="text-[10px] text-muted-foreground">{subtext}</span>
        )}
      </div>
    </td>
  );
}

/** The name of a metric. It stays in view while the sites scroll, so the cell itself is no flex box: that one was lower than its row and the numbers showed under it. */
function RowHeader({ icon: Icon, children }: { icon: LucideIcon; children: ReactNode }) {
  return (
    <th scope="row" className="sticky left-0 min-w-32 bg-surface px-4 py-2 text-left align-middle text-sm font-normal">
      <span className="flex items-center gap-2">
        <Icon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" /> {children}
      </span>
    </th>
  );
}

export function CrossSiteComparisonPage() {
  const { t } = useTranslation('analytics');
  const { data, isLoading, isError, error: failure, refetch, dataUpdatedAt } = useQuery({
    queryKey: ['analytics-sites-comparison'],
    queryFn: () => analyticsApi.getSitesComparison(),
    refetchInterval: 30_000,
    staleTime: 10_000,
  });

  const sites = data?.data?.sites ?? [];
  const summary = data?.data?.summary;

  // Identify the "worst" site per metric so the FE can highlight
  // outliers without forcing the operator to read every cell.
  const worstOnlinePct = sites.length > 0
    ? sites.reduce((acc, s) => {
        if (s.devices.online_pct == null) return acc;
        if (acc == null || s.devices.online_pct < acc.devices.online_pct!) return s;
        return acc;
      }, null as SiteRow | null)
    : null;
  const worstAlerts = sites.length > 0
    ? sites.reduce((acc, s) => {
        if (s.alerts.open === 0) return acc;
        if (acc == null || s.alerts.open > acc.alerts.open) return s;
        return acc;
      }, null as SiteRow | null)
    : null;
  const worstFwCompliance = sites.length > 0
    ? sites.reduce((acc, s) => {
        if (s.firmware.compliance_pct == null) return acc;
        if (acc == null || s.firmware.compliance_pct < acc.firmware.compliance_pct!) return s;
        return acc;
      }, null as SiteRow | null)
    : null;
  // A device whose state nobody could tell is neither online nor offline, and no part of the share either.
  const deviceStates = (s: SiteRow) => [
    t('CrossSiteComparisonPage.subtext.online', { count: s.devices.online }),
    ...(s.devices.unknown ? [t('CrossSiteComparisonPage.subtext.unknown', { count: s.devices.unknown })] : []),
  ].join(' · ');
  // The worst of the sites is an outlier only below these limits.
  const lowOnline = (worstOnlinePct?.devices.online_pct ?? 100) < 95;
  const unknownDevices = sites.reduce((n, s) => n + (s.devices.unknown ?? 0), 0);
  const lowCompliance = (worstFwCompliance?.firmware.compliance_pct ?? 100) < 80;

  return (
    <div className="space-y-6">
      <PageHeader
        icon={MapPin}
        title={t('CrossSiteComparisonPage.header.title')}
        description={t('CrossSiteComparisonPage.header.description')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
      />

      {isError && !data && (
        <ErrorState error={failure} message={t('CrossSiteComparisonPage.errors.loadFailed')} onRetry={() => refetch()} />
      )}

      {isLoading && (
        <div className="space-y-6" aria-busy="true">
          <Skeleton className="h-24 w-full rounded-xl" />
          <Skeleton className="h-96 w-full rounded-xl" />
        </div>
      )}

      {/* A later refresh failed: the numbers below are the last ones read. */}
      <StaleReadBanner show={isError && !!data} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      {/* Org-level rollup, hidden when there are no sites so the empty
          state isn't accompanied by a row of zeroed summary cards. */}
      {summary && summary.total_sites > 0 && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <Card>
            <CardContent noOffset className="p-4 flex items-center gap-3">
              <MapPin className="h-8 w-8 text-primary" />
              <div>
                <div className="text-2xl font-semibold tabular-nums">{summary.total_sites}</div>
                <div className="text-xs text-muted-foreground">{t('CrossSiteComparisonPage.summary.sites')}</div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent noOffset className="p-4 flex items-center gap-3">
              <Server className="h-8 w-8 text-primary" />
              <div>
                <div className="text-2xl font-semibold tabular-nums">
                  {formatCount(summary.total_online_devices)}/{formatCount(summary.total_devices)}
                </div>
                <div className="text-xs text-muted-foreground">{t('CrossSiteComparisonPage.summary.devicesOnline')}</div>
                {unknownDevices > 0 && (
                  <div className="text-xs text-muted-foreground">{t('CrossSiteComparisonPage.subtext.unknown', { count: unknownDevices })}</div>
                )}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent noOffset className="p-4 flex items-center gap-3">
              <Phone className="h-8 w-8 text-primary" />
              <div>
                <div className="text-2xl font-semibold tabular-nums">{formatCount(summary.total_phones)}</div>
                <div className="text-xs text-muted-foreground">{t('CrossSiteComparisonPage.summary.phones')}</div>
              </div>
            </CardContent>
          </Card>
          <Card className={summary.total_critical_open > 0 ? 'border-destructive' : ''}>
            <CardContent noOffset className="p-4 flex items-center gap-3">
              <AlertTriangle className={cn(
                'h-8 w-8',
                summary.total_critical_open > 0 ? 'text-destructive' : 'text-muted-foreground',
              )} />
              <div>
                <div className="text-2xl font-semibold tabular-nums">{formatCount(summary.total_alerts_open)}</div>
                <div className="text-xs text-muted-foreground">
                  {t('CrossSiteComparisonPage.summary.openAlerts', { critical: formatCount(summary.total_critical_open) })}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Outlier callouts, one row per metric where one site is
          materially worse than the others. */}
      {(worstAlerts || lowOnline || lowCompliance) && (
        <Card className="border-warning/40">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2">
              <TrendingDown className="h-4 w-4 text-warning" /> {t('CrossSiteComparisonPage.outliers.title')}
            </CardTitle>
          </CardHeader>
          <CardContent noOffset className="pt-0 pb-3 px-4 space-y-1 text-sm">
            {worstAlerts && worstAlerts.alerts.open > 0 && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-muted-foreground">{t('CrossSiteComparisonPage.outliers.mostOpenAlerts')}</span>
                <Badge variant="destructive" className="font-mono">{formatCount(worstAlerts.alerts.open)}</Badge>
                <Link to={`/sites/${worstAlerts.site_id}`}

                  className="min-w-0 font-medium wrap-anywhere hover:underline">
                  {worstAlerts.name}
                </Link>
                <span className="text-xs text-muted-foreground">
                  {t('CrossSiteComparisonPage.outliers.criticalCount', { critical: formatCount(worstAlerts.alerts.critical_open) })}
                </span>
              </div>
            )}
            {worstOnlinePct && lowOnline && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-muted-foreground">{t('CrossSiteComparisonPage.outliers.lowestOnlinePct')}</span>
                <Badge variant="warning" className="font-mono">{formatPercent(worstOnlinePct.devices.online_pct)}</Badge>
                <Link to={`/sites/${worstOnlinePct.site_id}`}

                  className="min-w-0 font-medium wrap-anywhere hover:underline">
                  {worstOnlinePct.name}
                </Link>
                <span className="text-xs text-muted-foreground">
                  {t('CrossSiteComparisonPage.outliers.reachable', { online: worstOnlinePct.devices.online, total: worstOnlinePct.devices.total - (worstOnlinePct.devices.unknown ?? 0) })}
                </span>
              </div>
            )}
            {worstFwCompliance && lowCompliance && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-muted-foreground">{t('CrossSiteComparisonPage.outliers.firmwareCompliance')}</span>
                <Badge variant="warning" className="font-mono">{formatPercent(worstFwCompliance.firmware.compliance_pct)}</Badge>
                <Link to={`/sites/${worstFwCompliance.site_id}`}

                  className="min-w-0 font-medium wrap-anywhere hover:underline">
                  {worstFwCompliance.name}
                </Link>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* The big side-by-side table. Each metric is a row, each site
          is a column header. This is the inverse of the usual
          "one row per site" listing, better for comparing the same
          metric across many sites at a glance. */}
      {sites.length > 0 && (
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('CrossSiteComparisonPage.table.title')}</CardTitle>
        </CardHeader>
        <CardContent noOffset className="pb-0 px-0">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b bg-muted/30">
                  <th className="text-left px-4 py-2 text-xs font-medium text-muted-foreground sticky left-0 bg-[color-mix(in_oklab,var(--color-muted)_30%,var(--surface,hsl(var(--background))))]">
                    {t('CrossSiteComparisonPage.table.metric')}
                  </th>
                  {sites.map((s) => (
                    <th
                      key={s.site_id}
                      className="text-left px-3 py-2 text-xs font-medium"
                      style={{ minWidth: '180px' }}>
                      <Link to={`/sites/${s.site_id}`}

                        className="flex items-center gap-1 hover:underline">
                        <MapPin className="h-3.5 w-3.5 text-primary" />
                        {s.name}
                        <ArrowRight className="h-3 w-3 text-muted-foreground" />
                      </Link>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y">
                {/* Devices section */}
                <tr className="bg-muted/10">
                  <td colSpan={sites.length + 1} className="px-4 py-1.5 text-[11px] uppercase font-semibold tracking-wide text-muted-foreground">
                    <span className="sticky left-4">{t('CrossSiteComparisonPage.sections.devices')}</span>
                  </td>
                </tr>
                <tr>
                  <RowHeader icon={Server}>{t('CrossSiteComparisonPage.rows.total')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.devices.total} subtext={deviceStates(s)} />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={Activity}>{t('CrossSiteComparisonPage.rows.onlinePct')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell
                      key={s.site_id}
                      value={s.devices.online_pct != null ? `${formatPercent(s.devices.online_pct)}` : null}
                      subtext={s.devices.online_pct != null ? undefined
                        : t(s.devices.total > 0 ? 'CrossSiteComparisonPage.subtext.noKnownState' : 'CrossSiteComparisonPage.subtext.noDevices')}
                      worstHere={s.site_id === worstOnlinePct?.site_id && (s.devices.online_pct ?? 100) < 95}
                    />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={Server}>{t('CrossSiteComparisonPage.rows.switches')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.devices.switches} />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={Wifi}>{t('CrossSiteComparisonPage.rows.accessPoints')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.devices.access_points} />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={Camera}>{t('CrossSiteComparisonPage.rows.cameras')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.devices.cameras} />
                  ))}
                </tr>

                {/* Phones section */}
                <tr className="bg-muted/10">
                  <td colSpan={sites.length + 1} className="px-4 py-1.5 text-[11px] uppercase font-semibold tracking-wide text-muted-foreground">
                    <span className="sticky left-4">{t('CrossSiteComparisonPage.sections.phones')}</span>
                  </td>
                </tr>
                <tr>
                  <RowHeader icon={Phone}>{t('CrossSiteComparisonPage.rows.totalPhones')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell
                      key={s.site_id}
                      value={s.phones.total}
                      subtext={t('CrossSiteComparisonPage.subtext.registered', { count: s.phones.sip_registered })}
                    />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={Phone}>{t('CrossSiteComparisonPage.rows.managed')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.phones.managed} />
                  ))}
                </tr>

                {/* Alerts section */}
                <tr className="bg-muted/10">
                  <td colSpan={sites.length + 1} className="px-4 py-1.5 text-[11px] uppercase font-semibold tracking-wide text-muted-foreground">
                    <span className="sticky left-4">{t('CrossSiteComparisonPage.sections.alerts')}</span>
                  </td>
                </tr>
                <tr>
                  <RowHeader icon={AlertTriangle}>{t('CrossSiteComparisonPage.rows.open')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell
                      key={s.site_id}
                      value={s.alerts.open}
                      subtext={s.alerts.critical_open > 0 ? t('CrossSiteComparisonPage.subtext.critical', { count: s.alerts.critical_open }) : undefined}
                      worstHere={s.site_id === worstAlerts?.site_id && s.alerts.open > 0}
                    />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={AlertTriangle}>{t('CrossSiteComparisonPage.rows.last24h')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.alerts.last_24h} />
                  ))}
                </tr>
                <tr>
                  <RowHeader icon={AlertTriangle}>{t('CrossSiteComparisonPage.rows.last7d')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell key={s.site_id} value={s.alerts.last_7d} />
                  ))}
                </tr>

                {/* Controllers section */}
                <tr className="bg-muted/10">
                  <td colSpan={sites.length + 1} className="px-4 py-1.5 text-[11px] uppercase font-semibold tracking-wide text-muted-foreground">
                    <span className="sticky left-4">{t('CrossSiteComparisonPage.sections.controllers')}</span>
                  </td>
                </tr>
                <tr>
                  <RowHeader icon={Server}>{t('CrossSiteComparisonPage.rows.total')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell
                      key={s.site_id}
                      value={s.controllers.total}
                      subtext={t('CrossSiteComparisonPage.subtext.connected', { count: s.controllers.connected })}
                    />
                  ))}
                </tr>

                {/* Firmware section */}
                <tr className="bg-muted/10">
                  <td colSpan={sites.length + 1} className="px-4 py-1.5 text-[11px] uppercase font-semibold tracking-wide text-muted-foreground">
                    <span className="sticky left-4">{t('CrossSiteComparisonPage.sections.firmwareCompliance')}</span>
                  </td>
                </tr>
                <tr>
                  <RowHeader icon={Shield}>{t('CrossSiteComparisonPage.rows.compliant')}</RowHeader>
                  {sites.map((s) => (
                    <StatCell
                      key={s.site_id}
                      value={s.firmware.compliance_pct != null ? `${formatPercent(s.firmware.compliance_pct)}` : null}
                      subtext={`${s.firmware.compliant}/${s.firmware.tracked}`}
                      worstHere={s.site_id === worstFwCompliance?.site_id && (s.firmware.compliance_pct ?? 100) < 80}
                    />
                  ))}
                </tr>
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
      )}

      {summary?.generated_at && (
        <div className="text-xs text-muted-foreground text-right">
          {t('CrossSiteComparisonPage.footer.generated', { timestamp: formatDateTime(new Date(summary.generated_at)) })}
        </div>
      )}

      {data && sites.length === 0 && (
        <Card>
          <CardContent noOffset className="p-8 text-center text-sm text-muted-foreground">
            {t('CrossSiteComparisonPage.empty.before')} <Button asChild variant="link"><Link to="/sites">{t('CrossSiteComparisonPage.empty.createOne')}</Link></Button> {t('CrossSiteComparisonPage.empty.after')}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

export default CrossSiteComparisonPage;
