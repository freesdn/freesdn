// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · VoIP Fleet Dashboard
 *
 * GDMS-style fleet overview with:
 *  - Status & lifecycle metric cards
 *  - Vendor / firmware distribution charts
 *  - Recent discoveries & pending actions
 *  - Quick-action buttons (scan, provision, bulk ops)
 */

import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useSiteStore } from '@/stores/siteStore';
import {
  Phone, Wifi, WifiOff, Radar, Upload, CheckCircle, Wrench,
  XCircle, Download, BarChart3, Cpu, Shield,
  Activity, Server, HardDrive, Plus, Search, AlertTriangle,
} from 'lucide-react';
import { useNavigate, Link } from 'react-router-dom';
import { useMayWrite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { StatsGrid } from '@/components/ui/stats-grid';
import { ErrorState } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { Progress } from '@/components/ui/progress';
import { voipApi } from '@/lib/api';
import { cn } from '@/lib/utils';
import { PageHeader } from '@/components/layout';
import type { FleetDashboard } from './types';
import { formatPercent } from '@/lib/number';
import { vendorLabel } from '@/components/ui/type-badge';

import { pollUntilFinal } from '@/lib/api/liveRead';
export default function FleetDashboardPage() {
  const { t } = useTranslation('voip');
  // The server's own rule for adding a phone (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  const navigate = useNavigate();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  const { data: dashRes, isLoading, isError, error: failure, refetch } = useQuery({
    queryKey: ['voip-fleet-dashboard', { siteId: selectedSiteId }],
    queryFn: () => voipApi.getFleetDashboard(selectedSiteId ?? undefined),
    refetchInterval: pollUntilFinal(30_000),
    staleTime: 15_000,
  });

  const dash: FleetDashboard | null = dashRes?.data ?? null;

  const totalPhones = dash?.total_phones ?? 0;
  // The server counts a phone in a call apart from the online ones; it is online all the same.
  const inCall = dash?.in_call ?? 0;
  const online = (dash?.online ?? 0) + inCall;
  const offline = dash?.offline ?? 0;
  const sipReg = dash?.sip_registered ?? 0;
  const sipUnreg = dash?.sip_unregistered ?? 0;
  const discovered = dash?.recently_discovered ?? 0;
  const pendProv = dash?.pending_provision ?? 0;

  const managed = dash?.by_lifecycle?.managed ?? 0;
  const maint = dash?.by_lifecycle?.maintenance ?? 0;
  const disco = dash?.by_lifecycle?.discovered ?? 0;
  const onboarding = dash?.by_lifecycle?.onboarding ?? 0;
  const updating = dash?.by_lifecycle?.firmware_updating ?? 0;
  const decomm = dash?.by_lifecycle?.decommissioned ?? 0;

  const topVendors = Object.entries(dash?.by_vendor ?? {}).sort((a, b) => b[1] - a[1]);
  const topModels = Object.entries(dash?.by_model ?? {}).sort((a, b) => b[1] - a[1]);
  const topFW = Object.entries(dash?.by_firmware ?? {}).sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-6">
      <PageHeader
        icon={BarChart3}
        title={t('FleetDashboardPage.header.title')}
        subtitle={t('FleetDashboardPage.header.subtitle')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        primaryAction={{
          label: t('FleetDashboardPage.actions.discoverDevices'),
          icon: Radar,
          onClick: () => navigate('/voip/discovery'),
        }}
        secondaryActions={[
          { label: t('FleetDashboardPage.actions.addPhone'), icon: Plus, onClick: () => navigate('/voip/phones?action=add'), disabled: !mayWrite },
          { label: t('FleetDashboardPage.actions.viewAllPhones'), icon: Phone, onClick: () => navigate('/voip/phones') },
        ]}
      />

      <ViewOnlyNote show={!mayWrite} />

      {isError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('FleetDashboardPage.error.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      {/* Top metrics row */}
      <StatsGrid
        columns={6}
        isLoading={isLoading}
        unavailable={isError && !dash}
        stats={[
          { title: t('FleetDashboardPage.stats.totalPhones'), value: totalPhones, icon: Phone, variant: 'primary' },
          { title: t('FleetDashboardPage.stats.online'), value: online, icon: CheckCircle, variant: 'success', description: inCall > 0 ? t('FleetDashboardPage.stats.inCall', { count: inCall }) : undefined },
          { title: t('FleetDashboardPage.stats.offline'), value: offline, icon: XCircle, variant: 'destructive' },
          { title: t('FleetDashboardPage.stats.sipRegistered'), value: sipReg, icon: Wifi, variant: 'success' },
          { title: t('FleetDashboardPage.stats.recentlyDiscovered'), value: discovered, icon: Radar, variant: 'info', description: t('FleetDashboardPage.stats.last24h') },
          { title: t('FleetDashboardPage.stats.pendingProvision'), value: pendProv, icon: Upload, variant: 'warning' },
        ]}
      />

      {/* Until the dashboard answers there is nothing to break down: no zeros, no "No data" (error-state sweep,
          2026-12-19). */}
      {!dash ? (
        isLoading ? (
          <Skeleton className="h-64 w-full rounded-lg" />
        ) : (
          <ErrorState error={failure} onRetry={() => void refetch()} variant="card" />
        )
      ) : (
      <>
      {/* Lifecycle breakdown + Quick Actions */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Lifecycle */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Activity className="h-5 w-5 text-primary" />
              {t('FleetDashboardPage.lifecycle.title')}
            </CardTitle>
            <CardDescription>{t('FleetDashboardPage.lifecycle.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <LifecycleBar label={t('FleetDashboardPage.lifecycle.discovered')} value={disco} total={totalPhones} color="bg-info" icon={Radar} />
              <LifecycleBar label={t('FleetDashboardPage.lifecycle.onboarding')} value={onboarding} total={totalPhones} color="bg-cyan-500" icon={Upload} />
              <LifecycleBar label={t('FleetDashboardPage.lifecycle.managed')} value={managed} total={totalPhones} color="bg-success" icon={CheckCircle} />
              <LifecycleBar label={t('FleetDashboardPage.lifecycle.maintenance')} value={maint} total={totalPhones} color="bg-warning" icon={Wrench} />
              <LifecycleBar label={t('FleetDashboardPage.lifecycle.firmwareUpdating')} value={updating} total={totalPhones} color="bg-primary" icon={Download} />
              <LifecycleBar label={t('FleetDashboardPage.lifecycle.decommissioned')} value={decomm} total={totalPhones} color="bg-muted-foreground" icon={XCircle} />
            </div>
          </CardContent>
        </Card>

        {/* Quick Actions */}
        <Card>
          <CardHeader>
            <CardTitle>{t('FleetDashboardPage.quickActions.title')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Button asChild className="h-auto min-h-9 w-full justify-start gap-2 whitespace-normal text-left" variant="outline"
><Link to="/voip/discovery">
              <Radar className="h-4 w-4 shrink-0" /> {t('FleetDashboardPage.quickActions.runDiscoveryScan')}
            </Link></Button>
            <Button asChild className="h-auto min-h-9 w-full justify-start gap-2 whitespace-normal text-left" variant="outline"
><Link to="/voip/phones?lifecycle=discovered">
              <Search className="h-4 w-4 shrink-0" /> {t('FleetDashboardPage.quickActions.reviewDiscovered', { count: disco })}
            </Link></Button>
            <Button asChild className="h-auto min-h-9 w-full justify-start gap-2 whitespace-normal text-left" variant="outline"
><Link to="/voip/templates">
              <HardDrive className="h-4 w-4 shrink-0" /> {t('FleetDashboardPage.quickActions.configTemplates')}
            </Link></Button>
            <Button asChild className="h-auto min-h-9 w-full justify-start gap-2 whitespace-normal text-left" variant="outline"
><Link to="/voip/firmware">
              <Download className="h-4 w-4 shrink-0" /> {t('FleetDashboardPage.quickActions.firmwareCompliance')}
            </Link></Button>
            <Button asChild className="h-auto min-h-9 w-full justify-start gap-2 whitespace-normal text-left" variant="outline"
><Link to="/voip/pbx">
              <Server className="h-4 w-4 shrink-0" /> {t('FleetDashboardPage.quickActions.pbxSystems')}
            </Link></Button>
          </CardContent>
        </Card>
      </div>

      {/* Vendor distribution + Model distribution + Firmware */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <DistributionCard title={t('FleetDashboardPage.distribution.vendor')} icon={Shield} entries={topVendors} max={6} total={totalPhones} vendorNames />
        <DistributionCard title={t('FleetDashboardPage.distribution.model')} icon={Cpu} entries={topModels} max={8} total={totalPhones} />
        <DistributionCard title={t('FleetDashboardPage.distribution.firmware')} icon={HardDrive} entries={topFW} max={8} total={totalPhones} />
      </div>

      {/* SIP Registration overview */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Wifi className="h-5 w-5 text-primary" />
            {t('FleetDashboardPage.sip.title')}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex items-center gap-6">
            <div className="flex-1">
              <div className="flex items-center justify-between mb-2">
                <span className="text-sm font-medium text-success flex items-center gap-1">
                  <Wifi className="h-4 w-4" /> {t('FleetDashboardPage.sip.registered')}
                </span>
                <span className="text-sm font-bold">{sipReg}</span>
              </div>
              <Progress value={totalPhones > 0 ? (sipReg / totalPhones) * 100 : 0}
                className="h-3 bg-muted" />
            </div>
            <div className="flex-1">
              <div className="flex items-center justify-between mb-2">
                <span className="text-sm font-medium text-destructive flex items-center gap-1">
                  <WifiOff className="h-4 w-4" /> {t('FleetDashboardPage.sip.unregistered')}
                </span>
                <span className="text-sm font-bold">{sipUnreg}</span>
              </div>
              <Progress value={totalPhones > 0 ? (sipUnreg / totalPhones) * 100 : 0}
                className="h-3 bg-muted" />
            </div>
          </div>
        </CardContent>
      </Card>
      </>
      )}
    </div>
  );
}


// ── Sub-components ──────────────────────────────────────────────────────────

function LifecycleBar({ label, value, total, color, icon: Icon }: {
  label: string; value: number; total: number; color: string; icon: typeof CheckCircle;
}) {
  const pct = total > 0 ? (value / total) * 100 : 0;
  return (
    <div className="flex items-center gap-2 sm:gap-3">
      <Icon className="h-4 w-4 text-muted-foreground shrink-0" />
      <span title={label} className="w-32 sm:w-36 text-sm font-medium break-words">{label}</span>
      <div className="flex-1 bg-muted rounded-full h-5 overflow-hidden">
        <div className={cn('h-full rounded-full transition-all', color)}
          style={{ width: `${value > 0 ? Math.max(pct, 1) : 0}%` }} />
      </div>
      <span className="w-8 sm:w-12 text-xs text-right text-muted-foreground font-mono">{value}</span>
      <span className="w-10 sm:w-14 text-xs text-right text-muted-foreground">{formatPercent(pct, 0)}</span>
    </div>
  );
}

function DistributionCard({ title, icon: Icon, entries: all, max, total, vendorNames }: {
  title: string; icon: typeof Shield; entries: [string, number][]; total: number;
  /** Rows shown; the others are added up in one row. */
  max: number;
  /** Entries are vendor ids ("grandstream"): shown by name. */
  vendorNames?: boolean;
}) {
  const { t } = useTranslation('voip');
  const COLORS = [
    'bg-chart-1', 'bg-chart-2', 'bg-chart-3', 'bg-chart-4',
    'bg-chart-5', 'bg-chart-6', 'bg-chart-7', 'bg-chart-8',
  ];
  const entries = all.slice(0, max);
  const others = all.slice(max);
  const othersCount = others.reduce((sum, [, count]) => sum + count, 0);

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <Icon className="h-4 w-4 text-primary" />
          {title}
        </CardTitle>
      </CardHeader>
      <CardContent>
        {entries.length === 0 ? (
          <p className="text-sm text-muted-foreground text-center py-4">{t('FleetDashboardPage.distribution.noData')}</p>
        ) : (
          <div className="space-y-2">
            {entries.map(([name, count], idx) => {
              const pct = total > 0 ? (count / total) * 100 : 0;
              return (
                <div key={name} className="flex items-center gap-2">
                  <div className={cn('h-2.5 w-2.5 rounded-full shrink-0', COLORS[idx % COLORS.length])} />
                  <span title={name || t('FleetDashboardPage.distribution.unknown')} className="flex-1 text-sm truncate">{name ? (vendorNames ? vendorLabel(name) : name) : t('FleetDashboardPage.distribution.unknown')}</span>
                  <span className="text-xs text-muted-foreground font-mono">{count}</span>
                  <span className="text-xs text-muted-foreground w-10 text-right">{formatPercent(pct, 0)}</span>
                </div>
              );
            })}
            {others.length > 0 && (
              <div className="flex items-center gap-2">
                <div className="h-2.5 w-2.5 rounded-full shrink-0 bg-muted-foreground/40" />
                <span className="flex-1 text-sm truncate">{t('FleetDashboardPage.distribution.others', { count: others.length })}</span>
                <span className="text-xs text-muted-foreground font-mono">{othersCount}</span>
                <span className="text-xs text-muted-foreground w-10 text-right">{formatPercent(total > 0 ? (othersCount / total) * 100 : 0, 0)}</span>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
