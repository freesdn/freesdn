// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Enterprise · Health Dashboard
 *
 * Enterprise-grade health monitoring with 5 tabs:
 * Overview, Devices, Alerts & SLA, Infrastructure, Score Info
 */

import { useParams, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useToast } from '@/hooks/use-toast';
import { useSiteStore } from '@/stores/siteStore';
import {
  Activity,
  Heart,
  AlertTriangle,
  AlertOctagon,
  CheckCircle2,
  GitCompareArrows,
  Clock,
  Cpu,
  Download,
  Signal,
} from 'lucide-react';
import { useMayWrite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader } from '@/components/layout';
import { ReadProblem } from '@/components/ui/empty-state';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Skeleton } from '@/components/ui/skeleton';
import { devicesApi, enterpriseApi, type SiteHealthSummary } from '@/lib/api';
import {
  HealthGauge,
  HealthStatusBadge,
  ScoreBar,
  HealthTrendChart,
  TopIssuesPanel,
  DeviceHealthTable,
  ActiveAlertsPanel,
  SLAComplianceCard,
  InfrastructureHealthPanel,
  ModuleHealthGrid,
  WANHealthPanel,
  SiteRankingTable,
} from './components';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDecimal } from '@/lib/number';

// ─── Site Card ───────────────────────────────────────────────────────────────

function SiteCard({ site }: { site: SiteHealthSummary }) {
  const { t } = useTranslation('enterprise');
  return (
    <Card className="min-w-0 hover:border-primary/30 transition-colors">
      <CardContent noOffset className="@container p-5">
        <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
          <div>
            <h3 className="font-semibold text-foreground break-words">{site.site_id ? site.site_name : t('HealthDashboardPage.noSite')}</h3>
            <p className="text-sm text-muted-foreground">
              {t('HealthDashboardPage.siteCard.deviceCount', { count: site.device_count })}
            </p>
            {site.uptime_percent != null && (
              <p className={`text-xs ${
                site.uptime_percent >= 99.5
                  ? 'text-success'
                  : site.uptime_percent >= 99
                    ? 'text-warning'
                    : 'text-destructive'
              }`}>
                &#8593; {t('HealthDashboardPage.siteCard.uptime', { percent: formatDecimal(site.uptime_percent, 1) })}
              </p>
            )}
          </div>
          <div className="w-36 max-w-full shrink-0 text-center">
            <HealthGauge score={site.avg_health_score} size="sm" />
            {site.measured_device_count != null && (
              <p className="text-xs text-muted-foreground">
                {t('HealthDashboardPage.measurementCoverage', { count: site.device_count, measured: site.measured_device_count, total: site.device_count })}
              </p>
            )}
          </div>
        </div>
        <div className="grid grid-cols-2 @[18rem]:grid-cols-4 gap-2">
          <div className="text-center">
            <div className="text-lg font-semibold text-success">{site.healthy}</div>
            <div className="text-[10px] text-muted-foreground">{t('HealthDashboardPage.status.healthy')}</div>
          </div>
          <div className="text-center">
            <div className="text-lg font-semibold text-warning">{site.warning}</div>
            <div className="text-[10px] text-muted-foreground">{t('HealthDashboardPage.status.warning')}</div>
          </div>
          <div className="text-center">
            <div className="text-lg font-semibold text-degraded">{site.degraded}</div>
            <div className="text-[10px] text-muted-foreground">{t('HealthDashboardPage.status.degraded')}</div>
          </div>
          <div className="text-center">
            <div className="text-lg font-semibold text-destructive">{site.critical}</div>
            <div className="text-[10px] text-muted-foreground">{t('HealthDashboardPage.status.critical')}</div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ─── Main Page ───────────────────────────────────────────────────────────────

const HEALTH_TABS = ['overview', 'devices', 'alerts', 'infrastructure', 'scores'] as const;

export default function HealthDashboardPage() {
  const { t } = useTranslation('enterprise');
  const navigate = useNavigate();
  const { tab: urlTab } = useParams<{ tab?: string }>();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const activeTab = HEALTH_TABS.includes(urlTab as any) ? urlTab! : 'overview';
  const setActiveTab = (v: string) =>
    navigate(v === 'overview' ? '/health' : `/health/${v}`, { replace: true });
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  const read = useQuery({
    queryKey: ['enterprise', 'health', 'org', selectedSiteId],
    queryFn: () =>
      enterpriseApi
        .getOrgHealth(selectedSiteId ? { site_id: selectedSiteId } : undefined)
        .then((r) => r.data),
    refetchInterval: 60000,
  });
  const { data: orgHealth, isLoading, isError } = read;

  // Health rows exist only for managed (or updating) devices, written every few minutes; the device total also counts
  // discovered, adopting, offline, error and other devices, and ones adopted minutes ago. The lab showed "8 devices" here and 9 everywhere else with no word why (SORT E91).
  const { data: deviceTotal } = useQuery({
    queryKey: ['health-device-total', selectedSiteId],
    queryFn: () => devicesApi.getStats(selectedSiteId ?? undefined).then((r) => r.data as { total_devices?: number }),
    refetchInterval: 60000,
  });
  const unmeasuredDevices =
    orgHealth && typeof deviceTotal?.total_devices === 'number' && typeof orgHealth.device_count === 'number'
      ? Math.max(0, deviceTotal.total_devices - orgHealth.device_count)
      : 0;

  // The server's own rule for a reconciliation run (enterprise.py), the only change here.
  const mayWrite = useMayWrite('config:write');

  const reconcileMutation = useMutation({
    // scope_id is optional for ``scope=organization`` (backend ignores it
    // and falls back to caller's org). Required for site/device.
    mutationFn: (data: { scope: string; scope_id?: string }) =>
      enterpriseApi.triggerReconcile(data),
    onSuccess: (resp) => {
      // Org gauge keys on ['enterprise','health',...]; the 11 sub-panels key on
      // ['health',...]. Invalidate BOTH so Reconcile All refreshes everything.
      queryClient.invalidateQueries({ queryKey: ['enterprise', 'health'] });
      queryClient.invalidateQueries({ queryKey: ['health'] });
      const total = resp?.data?.total ?? 0;
      toast({
        title: t('HealthDashboardPage.toast.reconcileDispatched.title'),
        description: t('HealthDashboardPage.toast.reconcileDispatched.description', { count: total }),
      });
    },
    onError: (err) => {
      const detail = getApiErrorMessage(err, t('HealthDashboardPage.toast.unknownError'));
      toast({
        variant: 'destructive',
        title: t('HealthDashboardPage.toast.reconcileFailed.title'),
        description: String(detail),
      });
    },
  });

  const score = orgHealth?.avg_health_score ?? null;
  const totalDevices = orgHealth?.device_count ?? 0;
  const totalSites = orgHealth?.site_count ?? 0;

  const healthyCounts = orgHealth?.sites.reduce(
    (acc, s) => ({
      healthy: acc.healthy + s.healthy,
      warning: acc.warning + s.warning,
      degraded: acc.degraded + s.degraded,
      critical: acc.critical + s.critical,
    }),
    { healthy: 0, warning: 0, degraded: 0, critical: 0 },
  ) ?? { healthy: 0, warning: 0, degraded: 0, critical: 0 };

  const stats = [
    {
      title: t('HealthDashboardPage.stats.overallScore'),
      value: isLoading ? '-' : score ?? t('common:Value.notAvailable'),
      icon: Heart,
      variant: (score == null ? 'default' : score >= 90 ? 'success' : score >= 70 ? 'warning' : 'destructive') as 'default' | 'success' | 'warning' | 'destructive',
    },
    { title: t('HealthDashboardPage.stats.healthyDevices'), value: healthyCounts.healthy, icon: CheckCircle2, variant: 'success' as const },
    { title: t('HealthDashboardPage.stats.warnings'), value: healthyCounts.warning + healthyCounts.degraded, icon: AlertTriangle, variant: 'warning' as const },
    { title: t('HealthDashboardPage.stats.critical'), value: healthyCounts.critical, icon: AlertOctagon, variant: 'destructive' as const },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Activity}
        title={t('HealthDashboardPage.title')}
        description={selectedSiteId
          ? t('HealthDashboardPage.description.site', isLoading || (isError && !orgHealth) ? { devices: '-' } : { count: totalDevices, devices: totalDevices })
          : t('HealthDashboardPage.description.org', isLoading || (isError && !orgHealth)
            ? { sites: '-', devices: '-' } // a plural form of '-' has no key: it printed 'Counted.sites'
            : { sites: t('common:Counted.sites', { count: totalSites }), devices: t('common:Counted.devices', { count: totalDevices }) })
        }
        onRefresh={() => {
          // Org gauge keys on ['enterprise','health',...]; the 11 sub-panels key
          // on ['health',...]. Invalidate BOTH so Refresh updates everything.
          queryClient.invalidateQueries({ queryKey: ['enterprise', 'health'] });
          queryClient.invalidateQueries({ queryKey: ['health'] });
          queryClient.invalidateQueries({ queryKey: ['health-device-total'] });
        }}
      />

      <ViewOnlyNote show={!mayWrite} />

      <ReadProblem read={read} message={t('HealthDashboardPage.error.loadFailed')} />

      <StatsGrid stats={stats} isLoading={isLoading} unavailable={isError && !orgHealth} />

      {/* Org-level gauge + summary */}
      {!isLoading && orgHealth && (
        <Card>
          <CardContent noOffset className="flex flex-col md:flex-row items-center gap-8">
            <div className="text-center">
              <HealthGauge score={score} size="lg" />
              {orgHealth.measured_device_count != null && (
                <p className="text-xs text-muted-foreground">
                  {t('HealthDashboardPage.measurementCoverage', { count: orgHealth.device_count, measured: orgHealth.measured_device_count, total: orgHealth.device_count })}
                </p>
              )}
              {unmeasuredDevices > 0 && (
                <p className="mt-1 max-w-[16rem] text-xs text-muted-foreground">
                  {t('HealthDashboardPage.unmeasured', { count: unmeasuredDevices })}{' '}
                  <button type="button" className="underline underline-offset-2 hover:text-foreground" onClick={() => navigate('/lifecycle')}>
                    {t('HealthDashboardPage.unmeasuredLink')}
                  </button>
                </p>
              )}
            </div>
            <div className="flex-1 space-y-3">
              <div className="flex items-center gap-2">
                <h2 className="text-xl font-semibold">{t('HealthDashboardPage.orgHealth.heading')}</h2>
                <HealthStatusBadge status={orgHealth.health_status} />
              </div>
              <p className="text-sm text-muted-foreground">
                {t('HealthDashboardPage.orgHealth.summary', { sites: t('common:Counted.sites', { count: totalSites }), devices: t('common:Counted.devices', { count: totalDevices }) })}
              </p>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    // The page shows the site in the header, so the run covers that site.
                    reconcileMutation.mutate(
                      selectedSiteId ? { scope: 'site', scope_id: selectedSiteId } : { scope: 'organization' },
                    )
                  }
                  disabled={!mayWrite || reconcileMutation.isPending}
                >
                  <GitCompareArrows className="h-4 w-4 mr-2" />
                  {t(selectedSiteId ? 'HealthDashboardPage.actions.reconcileSite' : 'HealthDashboardPage.actions.reconcileAll')}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ─── 5-Tab Layout ──────────────────────────────────────────────────── */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="overview">{t('HealthDashboardPage.tabs.overview')}</TabsTrigger>
          <TabsTrigger value="devices">{t('HealthDashboardPage.tabs.devices')}</TabsTrigger>
          <TabsTrigger value="alerts">{t('HealthDashboardPage.tabs.alerts')}</TabsTrigger>
          <TabsTrigger value="infrastructure">{t('HealthDashboardPage.tabs.infrastructure')}</TabsTrigger>
          <TabsTrigger value="scores">{t('HealthDashboardPage.tabs.scores')}</TabsTrigger>
        </TabsList>

        {/* ── Tab 1: Overview ──────────────────────────────────────────────── */}
        <TabsContent value="overview" className="mt-4 space-y-6">
          {/* Health trend chart */}
          {/* It has its own read: a failed read of the organization must not take it away. */}
          {(!orgHealth || orgHealth.sites?.length > 0) && (
            <HealthTrendChart siteId={selectedSiteId ?? undefined} />
          )}

          {/* Two-column: top issues + site grid */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <div className="min-w-0 lg:col-span-1">
              <TopIssuesPanel siteId={selectedSiteId ?? undefined} />
            </div>
            <div className="min-w-0 lg:col-span-2">
              {isLoading ? (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {Array.from({ length: 4 }).map((_, i) => (
                    <Card key={i}>
                      <CardContent noOffset className="p-5">
                        <Skeleton className="h-32" />
                      </CardContent>
                    </Card>
                  ))}
                </div>
              ) : !orgHealth && isError ? null : orgHealth?.sites.length ? (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {orgHealth.sites
                    .sort((a, b) => (a.avg_health_score ?? Infinity) - (b.avg_health_score ?? Infinity))
                    .map((site) => (
                      <SiteCard key={site.site_id} site={site} />
                    ))}
                </div>
              ) : (
                <Card>
                  <CardContent noOffset className="p-8 text-center text-muted-foreground">
                    <Activity className="h-12 w-12 mx-auto mb-4 opacity-30" />
                    <p>{t('HealthDashboardPage.empty.noData')}</p>
                  </CardContent>
                </Card>
              )}
            </div>
          </div>

          {/* Site ranking table */}
          <SiteRankingTable siteId={selectedSiteId ?? undefined} />
        </TabsContent>

        {/* ── Tab 2: Devices ───────────────────────────────────────────────── */}
        <TabsContent value="devices" className="mt-4">
          <DeviceHealthTable siteId={selectedSiteId ?? undefined} />
        </TabsContent>

        {/* ── Tab 3: Alerts & SLA ──────────────────────────────────────────── */}
        <TabsContent value="alerts" className="mt-4">
          {/* grid-cols-1 bounds the track: an implicit auto column grew to the
              longest unwrapped alert title and pushed both cards off a phone. */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <ActiveAlertsPanel siteId={selectedSiteId ?? undefined} />
            <SLAComplianceCard siteId={selectedSiteId ?? undefined} />
          </div>
        </TabsContent>

        {/* ── Tab 4: Infrastructure ────────────────────────────────────────── */}
        <TabsContent value="infrastructure" className="mt-4 space-y-6">
          <InfrastructureHealthPanel />
          <WANHealthPanel siteId={selectedSiteId ?? undefined} />
          <ModuleHealthGrid siteId={selectedSiteId ?? undefined} />
        </TabsContent>

        {/* ── Tab 5: Score Info ────────────────────────────────────────────── */}
        <TabsContent value="scores" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>{t('HealthDashboardPage.scoreInfo.title')}</CardTitle>
              <CardDescription>
                {t('HealthDashboardPage.scoreInfo.description')}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="grid gap-6 md:grid-cols-2">
                <div className="space-y-4">
                  <h3 className="text-sm font-medium text-foreground">
                    {t('HealthDashboardPage.scoreInfo.weightsHeading')}
                  </h3>
                  {/* Honesty pass: only reachability +
                      config-drift are computed today; latency / utilization /
                      error-rate / firmware are wired in the score formula but
                      sourced from stubs in tasks/reconciliation.py. Marking
                      them "(preview)" so operators don't read a false
                      promise off the dashboard. */}
                  <ScoreBar label={t('HealthDashboardPage.scoreInfo.weights.reachability')} score={30} icon={Signal} neutral />
                  <ScoreBar label={t('HealthDashboardPage.scoreInfo.weights.configDrift')} score={20} icon={GitCompareArrows} neutral />
                  <ScoreBar label={t('HealthDashboardPage.scoreInfo.weights.latency')} score={15} icon={Clock} neutral />
                  <ScoreBar label={t('HealthDashboardPage.scoreInfo.weights.errorRate')} score={15} icon={AlertTriangle} neutral />
                  <ScoreBar label={t('HealthDashboardPage.scoreInfo.weights.utilization')} score={10} icon={Cpu} neutral />
                  <ScoreBar label={t('HealthDashboardPage.scoreInfo.weights.firmware')} score={10} icon={Download} neutral />
                  <p className="text-xs text-muted-foreground pt-2">
                    {t('HealthDashboardPage.scoreInfo.previewNote')}
                  </p>
                </div>
                <div className="space-y-4">
                  <h3 className="text-sm font-medium text-foreground">
                    {t('HealthDashboardPage.scoreInfo.thresholdsHeading')}
                  </h3>
                  <div className="space-y-3">
                    <div className="flex items-center gap-3">
                      <div className="w-3 h-3 rounded-full bg-success" />
                      <span className="text-sm">{t('HealthDashboardPage.scoreInfo.thresholds.healthy')}</span>
                    </div>
                    <div className="flex items-center gap-3">
                      <div className="w-3 h-3 rounded-full bg-warning" />
                      <span className="text-sm">{t('HealthDashboardPage.scoreInfo.thresholds.warning')}</span>
                    </div>
                    <div className="flex items-center gap-3">
                      <div className="w-3 h-3 rounded-full bg-degraded" />
                      <span className="text-sm">{t('HealthDashboardPage.scoreInfo.thresholds.degraded')}</span>
                    </div>
                    <div className="flex items-center gap-3">
                      <div className="w-3 h-3 rounded-full bg-destructive" />
                      <span className="text-sm">{t('HealthDashboardPage.scoreInfo.thresholds.critical')}</span>
                    </div>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
