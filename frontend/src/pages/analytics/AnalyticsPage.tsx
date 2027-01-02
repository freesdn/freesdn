// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Enterprise Analytics Dashboard
 *
 * Real-time fleet, security, client and traffic insights powered by the
 * unified `/analytics/dashboard/enterprise` endpoint. Honours the global
 * site filter (useSiteStore) and a 1D / 1W / 1M time range.
 *
 * Tabs (URL-deep-linked via PageTabs at /analytics/:tab):
 *   overview  · fleet health, resource pressure, distribution, top devices
 *   insights  · security posture, audit trail, incidents
 *   wifi      · bands, signal quality, SSIDs, Wi-Fi health radar
 *   clients   · connectivity mix, signal, traffic
 *   traffic   · port utilisation, PoE, per-site breakdown
 */

import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  BarChart3,
  Activity,
  Wifi,
  Users,
  AlertTriangle,
  TrendingUp,
  ArrowUpRight,
  ArrowDownRight,
  Globe,
  CheckCircle,
  Server,
  Zap,
  Signal,
  Shield,
  ShieldAlert,
  Eye,
  Lock,
  Thermometer,
  Cable,
  Cpu,
  MemoryStick,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
  RadarChart,
  Radar,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
} from 'recharts';


import { PageHeader, PageTabs, type PageTab } from '@/components/layout';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { StatsGrid, type StatItem } from '@/components/ui/stats-grid';
import { EmptyState, ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { cn } from '@/lib/utils';
import { analyticsApi, type EnterpriseAnalytics } from '@/lib/api';
import { resourceTypeText, statusText } from '@/lib/statusText';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { clientsOnlineBy } from '@/lib/clientCounts';
import { formatDateTime } from '@/lib/formatLocale';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useAuthStore } from '@/stores/authStore';
import { formatDecimal, formatMeasure, formatPercent } from '@/lib/number';
import { typeLabel } from '@/components/ui/type-badge';
import { makerCounts } from '@/lib/makerCounts';

// ─── Constants ───────────────────────────────────────────────────────────────

interface TimeRange {
  value: string;
  label: string;
  hours: number;
}

const TIME_RANGES: TimeRange[] = [
  { value: '1D', label: '24h', hours: 24 },
  { value: '1W', label: '7d', hours: 168 },
  { value: '1M', label: '30d', hours: 720 },
];

// Theme tokens, so the charts follow light and dark mode: states in their status colours, everything else in the
// chart palette (secondary and accent were two more blues and violets, now the palette's own violet and cyan).
const COLORS = {
  primary: 'hsl(var(--chart-1))',
  secondary: 'hsl(var(--chart-4))',
  accent: 'hsl(var(--chart-5))',
  warning: 'hsl(var(--warning))',
  danger: 'hsl(var(--destructive))',
  success: 'hsl(var(--success))',
  info: 'hsl(var(--chart-6))',
  muted: 'hsl(var(--muted-foreground))',
};

/** One colour per series, in order; past eight they repeat. */
const CHART_COLORS = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `hsl(var(--chart-${n}))`);

const tooltipStyle = {
  backgroundColor: 'hsl(var(--card))',
  border: '1px solid hsl(var(--border))',
  borderRadius: '8px',
  fontSize: '12px',
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

function formatBytes(bytes: number, decimals = 1): string {
  if (!bytes || bytes === 0) return '0 B';
  return formatByteSize(bytes, { decimals });
}

/** A number in the reader's format; the server rounds these to one decimal. */
const num = (value: number) => formatDecimal(value, Number.isInteger(value) ? 0 : 1);

// Recharts copies every row field onto the bar's SVG path, `id` included, so the same device in the CPU and
// memory charts produced duplicate element ids. The charts only need the name and the value.
function withoutId<T extends { id?: unknown }>(rows: T[]): Omit<T, 'id'>[] {
  return rows.map(({ id: _id, ...rest }) => rest);
}

/**
 * The reply with "nothing measured" as null. Today's server rates an installation without devices 60, a site without
 * devices 100, and counts a load that no device reports as 0; the empty lists beside those numbers tell.
 */
function measured(d: EnterpriseAnalytics): EnterpriseAnalytics {
  return {
    ...d,
    health_score: d.fleet.total > 0 ? d.health_score : null,
    fleet: {
      ...d.fleet,
      avg_cpu: d.top_devices_cpu.length > 0 ? d.fleet.avg_cpu : null,
      avg_memory: d.top_devices_memory.length > 0 ? d.fleet.avg_memory : null,
    },
    sites: d.sites.map((s) => (s.devices > 0 ? s : { ...s, health: null })),
  };
}

type SignalRating = 'excellent' | 'good' | 'fair' | 'weak' | 'poor';

/** The limits of the server's signal_distribution, so a tile and the chart beside it agree. */
function signalRating(dbm: number): SignalRating {
  if (dbm > -45) return 'excellent';
  if (dbm > -55) return 'good';
  if (dbm > -65) return 'fair';
  if (dbm > -75) return 'weak';
  return 'poor';
}

/** The tones of the chart: green, blue, cyan, amber, red. */
const SIGNAL_VARIANT = {
  excellent: 'success', good: 'primary', fair: 'info', weak: 'warning', poor: 'destructive',
} as const satisfies Record<SignalRating, StatItem['variant']>;
const SIGNAL_TEXT: Record<SignalRating, string> = {
  excellent: 'text-success', good: 'text-primary', fair: 'text-info', weak: 'text-warning', poor: 'text-destructive',
};
const SIGNAL_BADGE = {
  excellent: 'success', good: 'default', fair: 'default', weak: 'warning', poor: 'destructive',
} as const;

function getHealthColor(score: number): string {
  if (score >= 80) return COLORS.success;
  if (score >= 60) return COLORS.warning;
  return COLORS.danger;
}

function getHealthVariant(score: number | null): 'default' | 'success' | 'warning' | 'destructive' {
  if (score === null) return 'default';
  if (score >= 80) return 'success';
  if (score >= 60) return 'warning';
  return 'destructive';
}

function getResourceVariant(pct: number | null): 'success' | 'warning' | 'destructive' | 'default' {
  if (pct === null) return 'default';
  if (pct >= 85) return 'destructive';
  if (pct >= 70) return 'warning';
  if (pct > 0) return 'success';
  return 'default';
}

// ─── Reusable visual primitives ──────────────────────────────────────────────

function HealthGauge({
  score,
  label,
  size = 'md',
}: {
  /** null: nothing to rate, an empty ring with a dash. */
  score: number | null;
  label?: string;
  size?: 'sm' | 'md' | 'lg';
}) {
  const sizes = {
    sm: { width: 80, fontSize: 'text-lg' },
    md: { width: 120, fontSize: 'text-3xl' },
    lg: { width: 160, fontSize: 'text-4xl' },
  };
  const { width, fontSize } = sizes[size];
  const strokeWidth = size === 'sm' ? 6 : size === 'md' ? 8 : 10;
  const radius = (width - strokeWidth) / 2;
  const circumference = radius * 2 * Math.PI;
  const offset = circumference - ((score ?? 0) / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <div className="relative" style={{ width, height: width }}>
        <svg aria-hidden="true" className="transform -rotate-90" width={width} height={width}>
          <circle
            cx={width / 2}
            cy={width / 2}
            r={radius}
            stroke="currentColor"
            strokeWidth={strokeWidth}
            fill="none"
            className="text-muted/30"
          />
          {score !== null && (
            <circle
              cx={width / 2}
              cy={width / 2}
              r={radius}
              stroke={getHealthColor(score)}
              strokeWidth={strokeWidth}
              fill="none"
              strokeDasharray={circumference}
              strokeDashoffset={offset}
              strokeLinecap="round"
              className="transition-all duration-500"
            />
          )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={cn(fontSize, 'font-bold text-foreground tabular-nums')}>{score ?? '-'}</span>
        </div>
      </div>
      {label && <span className="text-sm text-muted-foreground mt-2">{label}</span>}
    </div>
  );
}

function MiniPie({
  data,
  total,
  label,
}: {
  data: Array<{ name: string; value: number; color: string }>;
  total: number;
  label: string;
}) {
  const { t } = useTranslation('analytics');
  const hasData = total > 0 && data.length > 0;
  const shownTotal = formatDecimal(total, 0);
  return (
    // The names go below the ring where the card is narrow: on a tablet they were cut to "W…" and "2…".
    <div className="flex flex-wrap items-center gap-4">
      <div className="relative h-24 w-24 shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          {/* The numbers stand beside it as text: for the keyboard the ring was two stops without a name. */}
          <PieChart accessibilityLayer={false}>
            <Pie
              rootTabIndex={-1}
              data={hasData ? data : [{ name: 'empty', value: 1, color: COLORS.muted }]}
              cx="50%"
              cy="50%"
              innerRadius={33}
              outerRadius={44}
              dataKey="value"
              isAnimationActive={false}
            >
              {(hasData ? data : [{ color: COLORS.muted }]).map((e, i) => (
                <Cell key={i} fill={e.color} />
              ))}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
          {/* Both have to fit in the hole, also a long number and a long word ("dispositivos"). */}
          <span className={cn(shownTotal.length > 5 ? 'text-xs' : 'text-lg', 'font-bold leading-tight tabular-nums text-foreground')}>{shownTotal}</span>
          <span className="text-[9px] leading-tight text-muted-foreground">{label}</span>
        </div>
      </div>
      <div className="flex-1 space-y-1.5 text-xs min-w-32">
        {hasData ? (
          data.map((item) => (
            <div key={item.name} className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 min-w-0">
                <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: item.color }} />
                <span title={item.name} className="text-muted-foreground truncate">{item.name}</span>
              </span>
              <span className="font-medium tabular-nums shrink-0">{formatDecimal(item.value, 0)}</span>
            </div>
          ))
        ) : (
          <span className="text-muted-foreground">{t('AnalyticsPage.common.noData')}</span>
        )}
      </div>
    </div>
  );
}

/** Time range segmented selector. Only the security and audit events and the clients seen have a period; the rest are
 * current values. */
function TimeRangeSelector({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useTranslation('analytics');
  const label = t('AnalyticsPage.timeRange');
  return (
    <div role="group" aria-label={label} title={label} className="inline-flex items-center rounded-lg border bg-card p-0.5">
      {TIME_RANGES.map((r) => (
        <button
          aria-pressed={value === r.value}
          key={r.value}
          type="button"
          onClick={() => onChange(r.value)}
          className={cn(
            'h-7 px-3 text-xs font-medium rounded-md transition-colors',
            value === r.value
              ? 'bg-primary text-primary-foreground shadow-sm'
              : 'text-muted-foreground hover:text-foreground hover:bg-muted',
          )}
        >
          {r.label}
        </button>
      ))}
    </div>
  );
}

/** Standardised chart card with title, optional description and empty-state fallback. */
function ChartCard({
  title,
  description,
  children,
  isEmpty,
  emptyText,
  className,
  action,
}: {
  title: string;
  description?: string;
  children: React.ReactNode;
  isEmpty?: boolean;
  emptyText?: string;
  className?: string;
  action?: React.ReactNode;
}) {
  const { t } = useTranslation('analytics');
  const resolvedEmptyText = emptyText ?? t('AnalyticsPage.common.noDataAvailable');
  return (
    <Card className={className}>
      <CardHeader className="pb-3">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <CardTitle className="text-base">{title}</CardTitle>
            {description && <CardDescription className="text-xs mt-0.5">{description}</CardDescription>}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      </CardHeader>
      <CardContent>
        {isEmpty ? (
          <EmptyState variant="compact" icon={BarChart3} title={resolvedEmptyText} />
        ) : (
          children
        )}
      </CardContent>
    </Card>
  );
}

// ─── OVERVIEW TAB ────────────────────────────────────────────────────────────

function OverviewTab({ d, siteSelected }: { d: EnterpriseAnalytics; siteSelected: boolean }) {
  const { t } = useTranslation('analytics');
  const fleet = d.fleet;

  const typeData = useMemo(
    () =>
      Object.entries(fleet.by_type)
        .map(([type, counts]) => ({ type: typeLabel(type), ...counts, other: Math.max(0, counts.total - counts.online - counts.offline) }))
        .sort((a, b) => b.total - a.total),
    [fleet.by_type],
  );

  const mfrData = useMemo(
    () =>
      makerCounts(fleet.by_manufacturer).map((m, i) => ({
        name: m.name,
        value: m.count,
        color: CHART_COLORS[i % CHART_COLORS.length],
      })),
    [fleet.by_manufacturer],
  );

  const siteData = useMemo(
    () => d.sites.map((s) => ({ name: s.name, health: s.health, devices: s.devices, online: s.online })),
    [d.sites],
  );
  // A site without devices has no bar; without a word it would look like 0%.
  const unratedSites = siteData.filter((s) => s.health === null).map((s) => s.name).join(', ');

  const activeIncidents = d.incidents.open + d.incidents.investigating + (d.incidents.mitigating ?? 0);

  const headlineStats: StatItem[] = [
    {
      title: t('AnalyticsPage.overview.stats.healthScore'),
      value: d.health_score ?? '-',
      icon: Activity,
      variant: getHealthVariant(d.health_score),
      description:
        d.health_score === null
          ? t('AnalyticsPage.common.noData')
          : d.health_score >= 80
            ? t('AnalyticsPage.overview.healthStatus.healthy')
            : d.health_score >= 60
              ? t('AnalyticsPage.overview.healthStatus.degraded')
              : t('AnalyticsPage.overview.healthStatus.critical'),
    },
    {
      title: t('AnalyticsPage.overview.stats.devices'),
      value: fleet.total,
      icon: Server,
      variant: 'primary',
      description: t('AnalyticsPage.overview.stats.devicesDesc', {
        online: fleet.online,
        offline: fleet.offline,
      }),
    },
    {
      title: t('AnalyticsPage.overview.stats.networkClients'),
      value: d.clients.total,
      icon: Users,
      variant: 'info',
      description: t('AnalyticsPage.overview.stats.networkClientsDesc', { online: d.clients.online }),
    },
    {
      title: t('AnalyticsPage.overview.stats.activeIncidents'),
      value: activeIncidents,
      icon: AlertTriangle,
      variant: activeIncidents > 0 ? 'warning' : 'success',
      // An older server, which names nothing here, counts incidents for the whole organization while a site is selected.
      description: siteSelected && (d.organization_wide?.some((name) => name.startsWith('incidents.')) ?? true)
        ? t('AnalyticsPage.allSitesShort')
        : t('AnalyticsPage.overview.stats.activeIncidentsDesc', { count: d.incidents.total, total: d.incidents.total }),
    },
  ];

  const resourceStats: StatItem[] = [
    {
      title: t('AnalyticsPage.overview.stats.avgCpu'),
      value: fleet.avg_cpu === null ? '-' : `${formatPercent(fleet.avg_cpu)}`,
      icon: Cpu,
      variant: getResourceVariant(fleet.avg_cpu),
      description: fleet.max_cpu != null ? t('AnalyticsPage.overview.peak', { value: formatPercent(fleet.max_cpu) }) : t('AnalyticsPage.overview.noTelemetry'),
    },
    {
      title: t('AnalyticsPage.overview.stats.avgMemory'),
      value: fleet.avg_memory === null ? '-' : `${formatPercent(fleet.avg_memory)}`,
      icon: MemoryStick,
      variant: getResourceVariant(fleet.avg_memory),
      description: fleet.max_memory != null ? t('AnalyticsPage.overview.peak', { value: formatPercent(fleet.max_memory) }) : t('AnalyticsPage.overview.noTelemetry'),
    },
    {
      title: t('AnalyticsPage.overview.stats.avgTemperature'),
      value: formatMeasure(fleet.avg_temp, '°C'),
      icon: Thermometer,
      variant: fleet.avg_temp != null ? getResourceVariant(fleet.avg_temp) : 'default',
      description:
        fleet.max_temp != null
          ? t('AnalyticsPage.overview.peak', { value: formatMeasure(fleet.max_temp, '°C') })
          : t('AnalyticsPage.overview.noTelemetry'),
    },
    {
      title: t('AnalyticsPage.overview.stats.portHealth'),
      value: `${d.ports.up}/${d.ports.total}`,
      icon: Cable,
      variant: d.ports.down > 0 ? 'warning' : 'success',
      description: d.ports.total_errors == null
        ? t('AnalyticsPage.overview.stats.portHealthDescNoCount', { down: d.ports.down })
        : t('AnalyticsPage.overview.stats.portHealthDesc', { count: d.ports.total_errors,
          down: d.ports.down,
          errors: d.ports.total_errors,
        }),
    },
  ];

  return (
    <div className="space-y-6">
      <StatsGrid columns={4} stats={headlineStats} />
      <StatsGrid columns={4} stats={resourceStats} />

      {/* Hero health gauge + sites summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card>
          <CardContent noOffset className="flex flex-col items-center justify-center py-8">
            <HealthGauge score={d.health_score} label={t('AnalyticsPage.overview.organizationHealth')} size="lg" />
            <p className="text-xs text-muted-foreground mt-3">
              {t('AnalyticsPage.overview.acrossSitesDevices', {
                siteCount: d.total_sites,
                sites:
                  d.total_sites === 1
                    ? t('AnalyticsPage.overview.unit.site')
                    : t('AnalyticsPage.overview.unit.sites'),
                deviceCount: fleet.total,
                devices:
                  fleet.total === 1
                    ? t('AnalyticsPage.overview.unit.device')
                    : t('AnalyticsPage.overview.unit.devices'),
              })}
            </p>
            {/* The score of the Network Health page counts something else: 48 here and 22 there, for the same devices. */}
            <p className="text-xs text-muted-foreground mt-2 text-center text-balance">{t('AnalyticsPage.overview.healthParts')}</p>
          </CardContent>
        </Card>

        <ChartCard
          title={t('AnalyticsPage.overview.siteHealth.title')}
          description={t('AnalyticsPage.overview.siteHealth.description')}
          isEmpty={siteData.every((s) => s.health === null)}
          emptyText={siteData.length === 0 ? t('AnalyticsPage.overview.siteHealth.empty') : undefined}
          className="lg:col-span-2"
        >
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={siteData}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" vertical={false} />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} tickLine={false} axisLine={false} />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(v) => `${formatPercent(v)}`}
                />
                <Tooltip contentStyle={tooltipStyle} formatter={(v) => [formatPercent(Number(v)), t('AnalyticsPage.overview.siteHealth.tooltip')]} />
                <Bar dataKey="health" name={t('AnalyticsPage.overview.siteHealth.barName')} radius={[4, 4, 0, 0]}>
                  {siteData.map((s, i) => (
                    <Cell key={i} fill={s.health === null ? COLORS.muted : getHealthColor(s.health)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          {unratedSites && (
            <p title={unratedSites} className="mt-2 line-clamp-2 text-xs text-muted-foreground">
              {t('AnalyticsPage.overview.siteHealth.noData', { sites: unratedSites })}
            </p>
          )}
        </ChartCard>
      </div>

      {/* Distribution row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard
          title={t('AnalyticsPage.overview.devicesByType.title')}
          description={t('AnalyticsPage.overview.devicesByType.description')}
          isEmpty={typeData.length === 0}
          emptyText={t('AnalyticsPage.overview.devicesByType.empty')}
        >
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={typeData} layout="vertical" margin={{ left: 80 }}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" horizontal={false} />
                <XAxis type="number" tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <YAxis
                  dataKey="type"
                  type="category"
                  tick={{ fontSize: 11 }}
                  tickLine={false}
                  axisLine={false}
                  width={75}
                />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="online" name={t('AnalyticsPage.overview.online')} stackId="a" fill={COLORS.success} />
                <Bar dataKey="offline" name={t('AnalyticsPage.overview.offline')} stackId="a" fill={COLORS.danger} />
                <Bar dataKey="other" name={t('AnalyticsPage.overview.otherStatus')} stackId="a" fill={COLORS.muted} />
                <Legend
                  wrapperStyle={{ fontSize: 11 }}
                  formatter={(value) => <span className="text-muted-foreground">{value}</span>}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.overview.devicesByManufacturer.title')}
          description={t('AnalyticsPage.overview.devicesByManufacturer.description')}
          isEmpty={mfrData.length === 0}
          emptyText={t('AnalyticsPage.overview.devicesByManufacturer.empty')}
        >
          <MiniPie data={mfrData} total={fleet.total} label={t('AnalyticsPage.overview.devicesLabel')} />
        </ChartCard>
      </div>

      {/* Controllers + Top devices */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard
          title={t('AnalyticsPage.overview.controllers.title')}
          description={t('AnalyticsPage.overview.controllers.description', { count: d.controllers.length })}
          isEmpty={d.controllers.length === 0}
          emptyText={t('AnalyticsPage.overview.controllers.empty')}
        >
          <div className="space-y-2">
            {d.controllers.map((c) => {
              // The colours of the controllers list. Nobody has asked an "unknown" one, a PBX for example: no warning.
              const dotColor =
                c.status === 'connected' || c.status === 'online'
                  ? 'bg-success'
                  : ['error', 'unreachable', 'disconnected', 'offline'].includes(c.status)
                    ? 'bg-destructive'
                    : c.status === 'syncing'
                      ? 'bg-info'
                      : 'bg-muted-foreground';
              return (
                <div
                  key={c.id}
                  className="flex items-center justify-between gap-3 p-3 rounded-lg border bg-muted/30 hover:bg-muted/50 transition-colors"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span title={statusText(t, c.status)} className={cn('h-2.5 w-2.5 rounded-full shrink-0', dotColor)} />
                    <span className="sr-only">{statusText(t, c.status)}</span>
                    <div className="min-w-0">
                      {/* Whole, also on a phone, where a title cannot be read. */}
                      <p className="text-sm font-medium wrap-anywhere">{c.name}</p>
                      <p className="text-xs text-muted-foreground wrap-anywhere font-mono">
                        {typeLabel(c.type)} · {c.host}
                      </p>
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <span className="text-sm font-semibold tabular-nums">{c.device_count}</span>
                    <span className="text-xs text-muted-foreground ml-1">{c.device_count === 1 ? t('AnalyticsPage.overview.unit.device') : t('AnalyticsPage.overview.devicesLabel')}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.overview.topCpu.title')}
          description={t('AnalyticsPage.overview.topCpu.description')}
          isEmpty={d.top_devices_cpu.length === 0}
          emptyText={t('AnalyticsPage.overview.topCpu.empty')}
        >
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={withoutId(d.top_devices_cpu)} layout="vertical" margin={{ left: 100 }}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" horizontal={false} />
                <XAxis
                  type="number"
                  domain={[0, 100]}
                  tick={{ fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(v) => `${formatPercent(v)}`}
                />
                <YAxis
                  dataKey="name"
                  type="category"
                  tick={{ fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  width={95}
                />
                <Tooltip contentStyle={tooltipStyle} formatter={(v) => [formatPercent(Number(v)), t('AnalyticsPage.overview.cpuLabel')]} />
                <Bar dataKey="cpu" name={t('AnalyticsPage.overview.cpuBarName')} radius={[0, 4, 4, 0]}>
                  {d.top_devices_cpu.map((dev, i) => (
                    <Cell
                      key={i}
                      fill={dev.cpu > 80 ? COLORS.danger : dev.cpu > 60 ? COLORS.warning : COLORS.primary}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>

      {/* Top memory */}
      <ChartCard
        title={t('AnalyticsPage.overview.topMemory.title')}
        description={t('AnalyticsPage.overview.topMemory.description')}
        isEmpty={d.top_devices_memory.length === 0}
        emptyText={t('AnalyticsPage.overview.topMemory.empty')}
      >
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={withoutId(d.top_devices_memory)} layout="vertical" margin={{ left: 100 }}>
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" horizontal={false} />
              <XAxis
                type="number"
                domain={[0, 100]}
                tick={{ fontSize: 10 }}
                tickLine={false}
                axisLine={false}
                tickFormatter={(v) => `${formatPercent(v)}`}
              />
              <YAxis
                dataKey="name"
                type="category"
                tick={{ fontSize: 10 }}
                tickLine={false}
                axisLine={false}
                width={95}
              />
              <Tooltip contentStyle={tooltipStyle} formatter={(v) => [formatPercent(Number(v)), t('AnalyticsPage.overview.memoryLabel')]} />
              <Bar dataKey="memory" name={t('AnalyticsPage.overview.memoryBarName')} radius={[0, 4, 4, 0]}>
                {d.top_devices_memory.map((dev, i) => (
                  <Cell
                    key={i}
                    fill={dev.memory > 80 ? COLORS.danger : dev.memory > 60 ? COLORS.warning : COLORS.secondary}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </ChartCard>
    </div>
  );
}

// ─── INSIGHTS TAB ────────────────────────────────────────────────────────────

function InsightsTab({ d, siteSelected }: { d: EnterpriseAnalytics; siteSelected: boolean }) {
  const { t } = useTranslation('analytics');
  // The server keeps failed sign-ins and IP blocks from everyone but platform admins and sends 0 or null for them.
  const seesPlatform = useAuthStore((s) => s.user?.is_superuser === true);
  const failedLogins = seesPlatform ? d.security.failed_logins_window : null;
  const ipBlocks = seesPlatform ? d.security.active_ip_blocks : null;
  const withheld = seesPlatform ? undefined : t('AnalyticsPage.insights.security.platformOnly');
  // The clients' bytes pass through these ports: adding them would count them twice.
  const totalTraffic = d.ports.total_tx_bytes + d.ports.total_rx_bytes;

  // The server fills `by_level` with the result of each event: success, failure.
  const auditResultData = useMemo(
    () =>
      Object.entries(d.audit.by_level).map(([result, count], i) => ({
        name: statusText(t, result),
        value: count,
        color: /^(success|ok)/i.test(result)
          ? COLORS.success
          : /fail|error|denied/i.test(result) ? COLORS.danger : CHART_COLORS[i % CHART_COLORS.length],
      })),
    [d.audit.by_level, t],
  );

  const auditSourceData = useMemo(
    () =>
      Object.entries(d.audit.by_source)
        .map(([source, count]) => ({ source: resourceTypeText(t, source), count }))
        .sort((a, b) => b.count - a.count),
    [d.audit.by_source, t],
  );

  const incidentData = useMemo(() => {
    const items: Array<{ name: string; value: number; color: string }> = [];
    if (d.incidents.open)
      items.push({ name: t('AnalyticsPage.insights.incidentStatus.open'), value: d.incidents.open, color: COLORS.danger });
    if (d.incidents.investigating)
      items.push({ name: t('AnalyticsPage.insights.incidentStatus.investigating'), value: d.incidents.investigating, color: COLORS.warning });
    const mitigating = d.incidents.mitigating ?? 0;
    if (mitigating)
      items.push({ name: t('AnalyticsPage.insights.incidentStatus.mitigating'), value: mitigating, color: COLORS.info });
    if (d.incidents.resolved)
      items.push({ name: t('AnalyticsPage.insights.incidentStatus.resolved'), value: d.incidents.resolved, color: COLORS.success });
    const other = d.incidents.total - d.incidents.open - d.incidents.investigating - mitigating - d.incidents.resolved;
    if (other > 0) items.push({ name: t('AnalyticsPage.insights.incidentStatus.other'), value: other, color: COLORS.muted });
    return items;
  }, [d.incidents, t]);

  const headlineStats: StatItem[] = [
    {
      title: t('AnalyticsPage.insights.stats.healthScore'),
      value: d.health_score ?? '-',
      icon: Activity,
      variant: getHealthVariant(d.health_score),
    },
    {
      title: t('AnalyticsPage.insights.stats.totalTraffic'),
      value: formatBytes(totalTraffic),
      icon: TrendingUp,
      variant: 'info',
      description: t('AnalyticsPage.insights.stats.totalTrafficDesc', {
        tx: formatBytes(d.ports.total_tx_bytes),
        rx: formatBytes(d.ports.total_rx_bytes),
      }),
    },
    {
      title: t('AnalyticsPage.insights.stats.devicesOnline'),
      value: d.fleet.online,
      icon: Server,
      variant: 'success',
      description: t('AnalyticsPage.insights.stats.devicesOnlineDesc', {
        degraded: d.fleet.degraded,
        offline: d.fleet.offline,
      }),
    },
    {
      title: t('AnalyticsPage.insights.stats.avgClientSignal'),
      value: formatMeasure(d.clients.avg_signal_dbm, 'dBm'),
      icon: Signal,
      variant: d.clients.avg_signal_dbm == null ? 'default' : SIGNAL_VARIANT[signalRating(d.clients.avg_signal_dbm)],
    },
  ];

  const securityStats: StatItem[] = [
    {
      title: t('AnalyticsPage.insights.security.failedLogins'),
      value: failedLogins ?? '-',
      icon: Lock,
      variant: failedLogins === null ? 'default' : failedLogins > 10 ? 'destructive' : 'success',
      description: withheld ?? t('AnalyticsPage.insights.security.lastHours', { hours: d.hours }),
    },
    {
      title: t('AnalyticsPage.insights.security.activeIpBlocks'),
      value: ipBlocks ?? '-',
      icon: ShieldAlert,
      variant: ipBlocks === null ? 'default' : ipBlocks > 0 ? 'warning' : 'success',
      description: withheld,
    },
    {
      title: t('AnalyticsPage.insights.security.unresolvedAnomalies'),
      value: d.security.unresolved_anomalies ?? '-',
      icon: Eye,
      variant: d.security.unresolved_anomalies == null ? 'default' : d.security.unresolved_anomalies > 0 ? 'destructive' : 'success',
    },
    {
      title: t('AnalyticsPage.insights.security.securityEvents'),
      value: d.security.total_security_events ?? '-',
      icon: Shield,
      variant: d.security.total_security_events == null ? 'default' : 'info',
      description: t('AnalyticsPage.insights.security.lastHours', { hours: d.hours }),
    },
  ];

  return (
    <div className="space-y-6">
      <StatsGrid columns={4} stats={headlineStats} />

      <div>
        <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider mb-3">
          {t('AnalyticsPage.insights.securityPosture')}
        </h2>
        <StatsGrid columns={4} stats={securityStats} />
        {siteSelected && d.organization_wide?.length !== 0 && (
          <p className="mt-3 text-sm text-muted-foreground">
            {t(d.organization_wide ? 'AnalyticsPage.insights.allSitesSecurity' : 'AnalyticsPage.insights.allSites')}
          </p>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <ChartCard
          title={t('AnalyticsPage.insights.auditByResult.title')}
          description={t('AnalyticsPage.insights.auditByResult.description', { count: d.audit.total_events, hours: d.hours })}
          isEmpty={auditResultData.length === 0}
          emptyText={t('AnalyticsPage.insights.auditByResult.empty')}
        >
          <MiniPie data={auditResultData} total={d.audit.total_events} label={t('AnalyticsPage.insights.eventsLabel')} />
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.insights.auditBySource.title')}
          description={t('AnalyticsPage.insights.auditBySource.description')}
          isEmpty={auditSourceData.length === 0}
          emptyText={t('AnalyticsPage.insights.auditBySource.empty')}
          className="lg:col-span-2"
        >
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={auditSourceData} layout="vertical" margin={{ left: 80 }}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" horizontal={false} />
                <XAxis type="number" tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <YAxis
                  dataKey="source"
                  type="category"
                  tick={{ fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  width={75}
                />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="count" name={t('AnalyticsPage.insights.eventsLabel')} fill={COLORS.primary} radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>

      <ChartCard
        title={t('AnalyticsPage.insights.incidents.title')}
        description={t('AnalyticsPage.insights.incidents.description', {
          total: d.incidents.total,
          open: d.incidents.open,
        })}
        isEmpty={d.incidents.total === 0}
        emptyText={t('AnalyticsPage.insights.incidents.empty')}
      >
        <MiniPie data={incidentData} total={d.incidents.total} label={t('AnalyticsPage.insights.totalLabel')} />
      </ChartCard>
    </div>
  );
}

// ─── WI-FI TAB ───────────────────────────────────────────────────────────────

function WifiTab({ d }: { d: EnterpriseAnalytics }) {
  const { t } = useTranslation('analytics');
  const c = d.clients;
  const { wireless, wired, bandUnknown } = clientsOnlineBy(c);

  const bandData = useMemo(() => {
    const items: Array<{ name: string; value: number; color: string }> = [];
    if (c.band_2g) items.push({ name: '2.4 GHz', value: c.band_2g, color: COLORS.warning });
    if (c.band_5g) items.push({ name: '5 GHz', value: c.band_5g, color: COLORS.primary });
    if (c.band_6g) items.push({ name: '6 GHz', value: c.band_6g, color: COLORS.accent });
    if (bandUnknown) items.push({ name: t('AnalyticsPage.common.bandUnknown'), value: bandUnknown, color: COLORS.secondary });
    if (wired > 0) items.push({ name: t('AnalyticsPage.common.wired'), value: wired, color: COLORS.muted });
    return items;
  }, [c, wired, bandUnknown, t]);

  const signalData = useMemo(() => {
    const order = ['excellent', 'good', 'fair', 'weak', 'poor'];
    const labels: Record<string, string> = {
      // Without the unit, which the card names: on a phone the first label had no room and was left out.
      excellent: '> -45',
      good: '-45 ~ -55',
      fair: '-55 ~ -65',
      weak: '-65 ~ -75',
      poor: '< -75',
    };
    const colors: Record<string, string> = {
      excellent: COLORS.success,
      good: COLORS.primary,
      fair: COLORS.info,
      weak: COLORS.warning,
      poor: COLORS.danger,
    };
    return order.map((q) => ({
      quality: labels[q] || q,
      count: c.signal_distribution[q] || 0,
      fill: colors[q] || COLORS.muted,
    }));
  }, [c.signal_distribution]);

  const ssidData = useMemo(
    () => (c.top_ssids || []).map((s, i) => ({ ...s, fill: CHART_COLORS[i % CHART_COLORS.length] })),
    [c.top_ssids],
  );

  const wifiRadar = useMemo(() => {
    // Without a wireless client or a signal reading there is nothing to score.
    if (wireless === 0 || c.avg_signal_dbm == null) return [];
    const sigScore = Math.max(0, Math.min(100, (c.avg_signal_dbm + 90) * 2));
    const excellentGood =
      (c.signal_distribution['excellent'] || 0) + (c.signal_distribution['good'] || 0);
    const qualityScore = Math.round((excellentGood / wireless) * 100);
    const bandDiversityScore = Math.round(((c.band_5g + c.band_6g) / wireless) * 100);
    return [
      { subject: t('AnalyticsPage.wifi.radar.signalStrength'), A: Math.round(sigScore) },
      { subject: t('AnalyticsPage.wifi.radar.signalQuality'), A: qualityScore },
      { subject: t('AnalyticsPage.wifi.radar.bandDiversity'), A: bandDiversityScore },
    ];
  }, [c, wireless, t]);

  const stats: StatItem[] = [
    {
      title: t('AnalyticsPage.wifi.stats.wirelessClients'),
      value: wireless,
      icon: Wifi,
      variant: 'primary',
      description: t('AnalyticsPage.wifi.stats.ofTotal', { total: c.online }),
    },
    {
      title: t('AnalyticsPage.wifi.stats.avgSignal'),
      value: formatMeasure(c.avg_signal_dbm, 'dBm'),
      icon: Signal,
      variant: c.avg_signal_dbm == null ? 'default' : SIGNAL_VARIANT[signalRating(c.avg_signal_dbm)],
    },
    {
      title: t('AnalyticsPage.wifi.stats.clientUpload'),
      value: formatBytes(c.total_tx_bytes),
      icon: ArrowUpRight,
      variant: 'info',
    },
    {
      title: t('AnalyticsPage.wifi.stats.clientDownload'),
      value: formatBytes(c.total_rx_bytes),
      icon: ArrowDownRight,
      variant: 'info',
    },
  ];

  return (
    <div className="space-y-6">
      <StatsGrid columns={4} stats={stats} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard
          title={t('AnalyticsPage.wifi.bandDistribution.title')}
          description={t('AnalyticsPage.wifi.bandDistribution.description')}
          isEmpty={c.online === 0}
        >
          <MiniPie data={bandData} total={c.online} label={t('AnalyticsPage.common.clients')} />
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.wifi.signalQuality.title')}
          description={t('AnalyticsPage.wifi.signalQuality.description')}
          isEmpty={!signalData.some((s) => s.count > 0)}
          emptyText={t('AnalyticsPage.wifi.signalQuality.empty')}
        >
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={signalData}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" vertical={false} />
                <XAxis dataKey="quality" interval={0} tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <YAxis tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="count" name={t('AnalyticsPage.common.clients')} radius={[4, 4, 0, 0]}>
                  {signalData.map((e, i) => (
                    <Cell key={i} fill={e.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard
          title={t('AnalyticsPage.wifi.topSsids.title')}
          description={t('AnalyticsPage.wifi.topSsids.description')}
          isEmpty={ssidData.length === 0}
          emptyText={t('AnalyticsPage.wifi.topSsids.empty')}
        >
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={ssidData}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" vertical={false} />
                <XAxis dataKey="ssid" tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <YAxis tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="clients" name={t('AnalyticsPage.common.clients')} radius={[4, 4, 0, 0]}>
                  {ssidData.map((e, i) => (
                    <Cell key={i} fill={e.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.wifi.healthProfile.title')}
          description={t('AnalyticsPage.wifi.healthProfile.description')}
          isEmpty={wifiRadar.length === 0}
          emptyText={t('AnalyticsPage.wifi.healthProfile.empty')}
        >
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              {/* Room for the words at the corners: on a phone "Diversidad de bandas" lost its first letters. */}
              <RadarChart data={wifiRadar} outerRadius="60%">
                <PolarGrid stroke="hsl(var(--border))" />
                <PolarAngleAxis dataKey="subject" tick={{ fontSize: 10 }} />
                <PolarRadiusAxis angle={90} domain={[0, 100]} tick={false} axisLine={false} />
                <Radar
                  name={t('AnalyticsPage.wifi.healthProfile.radarName')}
                  dataKey="A"
                  stroke={COLORS.primary}
                  fill={COLORS.primary}
                  fillOpacity={0.3}
                />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>
    </div>
  );
}

// ─── CLIENTS TAB ─────────────────────────────────────────────────────────────

function ClientsTab({ d }: { d: EnterpriseAnalytics }) {
  const { t } = useTranslation('analytics');
  const c = d.clients;
  const { wireless, wired, bandUnknown } = clientsOnlineBy(c);

  const connData = useMemo(
    () => [
      { name: t('AnalyticsPage.common.wireless'), value: wireless, color: COLORS.secondary },
      { name: t('AnalyticsPage.common.wired'), value: wired, color: COLORS.primary },
    ],
    [wireless, wired, t],
  );

  const bandData = useMemo(() => {
    const items: Array<{ name: string; value: number; color: string }> = [];
    if (c.band_2g) items.push({ name: '2.4 GHz', value: c.band_2g, color: COLORS.warning });
    if (c.band_5g) items.push({ name: '5 GHz', value: c.band_5g, color: COLORS.primary });
    if (c.band_6g) items.push({ name: '6 GHz', value: c.band_6g, color: COLORS.accent });
    if (bandUnknown) items.push({ name: t('AnalyticsPage.common.bandUnknown'), value: bandUnknown, color: COLORS.muted });
    return items;
  }, [c, bandUnknown, t]);

  const ssidPieData = useMemo(
    () =>
      (c.top_ssids || []).map((s, i) => ({
        name: s.ssid,
        value: s.clients,
        color: CHART_COLORS[i % CHART_COLORS.length],
      })),
    [c.top_ssids],
  );

  const signalData = useMemo(() => {
    const order = ['excellent', 'good', 'fair', 'weak', 'poor'];
    const labels: Record<string, string> = {
      excellent: `${t('AnalyticsPage.clients.signalRating.excellent')} (> -45)`,
      good: `${t('AnalyticsPage.clients.signalRating.good')} (-45~-55)`,
      fair: `${t('AnalyticsPage.clients.signalRating.fair')} (-55~-65)`,
      weak: `${t('AnalyticsPage.clients.signalRating.weak')} (-65~-75)`,
      poor: `${t('AnalyticsPage.clients.signalRating.poor')} (< -75)`,
    };
    const colors: Record<string, string> = {
      excellent: COLORS.success,
      good: COLORS.primary,
      fair: COLORS.info,
      weak: COLORS.warning,
      poor: COLORS.danger,
    };
    return order
      .filter((q) => (c.signal_distribution[q] || 0) > 0)
      .map((q) => ({ quality: labels[q], count: c.signal_distribution[q], fill: colors[q] }));
  }, [c.signal_distribution, t]);

  const stats: StatItem[] = [
    { title: t('AnalyticsPage.clients.stats.totalClients'), value: c.total, icon: Users, variant: 'primary', description: t('AnalyticsPage.clients.stats.inPeriod') },
    {
      title: t('AnalyticsPage.clients.stats.online'),
      value: c.online,
      icon: CheckCircle,
      variant: 'success',
      description:
        c.total > 0
          ? t('AnalyticsPage.clients.stats.reachable', { pct: Math.round((c.online / c.total) * 100) })
          : '-',
    },
    { title: t('AnalyticsPage.common.wired'), value: wired, icon: Cable, variant: 'info' },
    { title: t('AnalyticsPage.common.wireless'), value: wireless, icon: Wifi, variant: 'info' },
  ];

  const rating = c.avg_signal_dbm == null ? null : signalRating(c.avg_signal_dbm);

  return (
    <div className="space-y-6">
      <StatsGrid columns={4} stats={stats} />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <ChartCard title={t('AnalyticsPage.clients.connectionType.title')} description={t('AnalyticsPage.clients.connectionType.description')}>
          <MiniPie data={connData} total={c.online} label={t('AnalyticsPage.common.clients')} />
        </ChartCard>
        <ChartCard
          title={t('AnalyticsPage.clients.bandDistribution.title')}
          description={t('AnalyticsPage.clients.bandDistribution.description')}
          isEmpty={bandData.length === 0}
          emptyText={t('AnalyticsPage.clients.bandDistribution.empty')}
        >
          <MiniPie data={bandData} total={wireless} label={t('AnalyticsPage.common.wireless')} />
        </ChartCard>
        <ChartCard
          title={t('AnalyticsPage.clients.ssidDistribution.title')}
          description={t('AnalyticsPage.clients.ssidDistribution.description')}
          isEmpty={ssidPieData.length === 0}
          emptyText={t('AnalyticsPage.clients.ssidDistribution.empty')}
        >
          <MiniPie data={ssidPieData} total={wireless} label={t('AnalyticsPage.common.wireless')} />
        </ChartCard>
      </div>

      <ChartCard
        title={t('AnalyticsPage.clients.signalQuality.title')}
        description={t('AnalyticsPage.clients.signalQuality.description')}
        isEmpty={signalData.length === 0}
        emptyText={t('AnalyticsPage.clients.signalQuality.empty')}
      >
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={signalData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" horizontal={false} />
              <XAxis type="number" tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
              <YAxis
                dataKey="quality"
                type="category"
                tick={{ fontSize: 11 }}
                tickLine={false}
                axisLine={false}
                width={135}
              />
              <Tooltip contentStyle={tooltipStyle} />
              <Bar dataKey="count" name={t('AnalyticsPage.common.clients')} radius={[0, 4, 4, 0]}>
                {signalData.map((e, i) => (
                  <Cell key={i} fill={e.fill} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </ChartCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard title={t('AnalyticsPage.clients.clientTraffic.title')} description={t('AnalyticsPage.clients.clientTraffic.totalDesc', { total: formatBytes(c.total_tx_bytes + c.total_rx_bytes) })}>
          <div className="space-y-3">
            <div className="flex items-center justify-between rounded-lg border bg-muted/30 px-4 py-3">
              <span className="flex items-center gap-2 text-sm text-muted-foreground">
                <ArrowUpRight className="h-4 w-4" /> {t('AnalyticsPage.clients.clientTraffic.uploadTx')}
              </span>
              <span className="text-base font-bold tabular-nums">{formatBytes(c.total_tx_bytes)}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border bg-muted/30 px-4 py-3">
              <span className="flex items-center gap-2 text-sm text-muted-foreground">
                <ArrowDownRight className="h-4 w-4" /> {t('AnalyticsPage.clients.clientTraffic.downloadRx')}
              </span>
              <span className="text-base font-bold tabular-nums">{formatBytes(c.total_rx_bytes)}</span>
            </div>
            <div className="flex items-center justify-between rounded-lg border-2 border-primary/40 bg-primary/5 px-4 py-3">
              <span className="text-sm font-semibold">{t('AnalyticsPage.common.total')}</span>
              <span className="text-lg font-bold tabular-nums text-primary">
                {formatBytes(c.total_tx_bytes + c.total_rx_bytes)}
              </span>
            </div>
          </div>
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.clients.avgSignalStrength.title')}
          description={t('AnalyticsPage.clients.avgSignalStrength.description')}
          isEmpty={c.avg_signal_dbm == null}
          emptyText={t('AnalyticsPage.clients.avgSignalStrength.empty')}
        >
          <div className="flex flex-col items-center py-4">
            <Signal className={cn('h-16 w-16 mb-3', rating && SIGNAL_TEXT[rating])} />
            <span className="text-4xl font-bold tabular-nums">{c.avg_signal_dbm != null && num(c.avg_signal_dbm)}</span>
            <span className="text-sm text-muted-foreground mt-1">{t('AnalyticsPage.clients.avgSignalStrength.dbmAverage')}</span>
            {rating && (
              <Badge variant={SIGNAL_BADGE[rating]} className="mt-2">
                {t(`AnalyticsPage.clients.signalRating.${rating}`)}
              </Badge>
            )}
          </div>
        </ChartCard>
      </div>
    </div>
  );
}

// ─── TRAFFIC TAB ─────────────────────────────────────────────────────────────

interface SiteRow {
  id: string;
  name: string;
  devices: number;
  online: number;
  offline: number;
  health: number | null;
}

function TrafficTab({ d }: { d: EnterpriseAnalytics }) {
  const { t } = useTranslation('analytics');
  const p = d.ports;

  const portStatusData = useMemo(() => {
    const items: Array<{ name: string; value: number; color: string }> = [];
    if (p.up) items.push({ name: t('AnalyticsPage.traffic.portStatusLabel.up'), value: p.up, color: COLORS.success });
    if (p.down) items.push({ name: t('AnalyticsPage.traffic.portStatusLabel.down'), value: p.down, color: COLORS.danger });
    const other = p.total - p.up - p.down;
    if (other > 0) items.push({ name: t('AnalyticsPage.traffic.portStatusLabel.other'), value: other, color: COLORS.muted });
    return items;
  }, [p, t]);

  const trafficCompare = useMemo(
    () => [
      { name: t('AnalyticsPage.traffic.trafficCompare.portTx'), bytes: p.total_tx_bytes },
      { name: t('AnalyticsPage.traffic.trafficCompare.portRx'), bytes: p.total_rx_bytes },
      { name: t('AnalyticsPage.traffic.trafficCompare.clientTx'), bytes: d.clients.total_tx_bytes },
      { name: t('AnalyticsPage.traffic.trafficCompare.clientRx'), bytes: d.clients.total_rx_bytes },
    ],
    [p, d.clients, t],
  );

  const stats: StatItem[] = [
    {
      title: t('AnalyticsPage.traffic.stats.totalPorts'),
      value: p.total,
      icon: Cable,
      variant: 'primary',
      description: t('AnalyticsPage.traffic.stats.totalPortsDesc', { up: p.up, down: p.down }),
    },
    {
      title: t('AnalyticsPage.traffic.stats.portUpload'),
      value: formatBytes(p.total_tx_bytes),
      icon: ArrowUpRight,
      variant: 'info',
    },
    {
      title: t('AnalyticsPage.traffic.stats.portDownload'),
      value: formatBytes(p.total_rx_bytes),
      icon: ArrowDownRight,
      variant: 'info',
    },
    {
      title: t('AnalyticsPage.traffic.stats.poePower'),
      value: formatMeasure(p.total_poe_watts, 'W'),
      icon: Zap,
      variant: p.total_poe_watts > 0 ? 'warning' : 'default',
      description: t('AnalyticsPage.traffic.stats.poePortsCount', { count: p.poe_ports }),
    },
  ];

  // DataTable for site overview
  const siteColumns: DataTableColumn<SiteRow>[] = [
    {
      id: 'name',
      header: t('AnalyticsPage.traffic.siteColumns.site'),
      cell: (s) => (
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-muted-foreground shrink-0" />
          <span className="font-medium">{s.name}</span>
        </div>
      ),
    },
    {
      id: 'devices',
      header: t('AnalyticsPage.traffic.siteColumns.devices'),
      cell: (s) => <span className="tabular-nums">{s.devices}</span>,
    },
    {
      id: 'online',
      header: t('AnalyticsPage.traffic.siteColumns.online'),
      cell: (s) => (
        <span className="text-success font-medium tabular-nums">{s.online}</span>
      ),
    },
    {
      id: 'offline',
      header: t('AnalyticsPage.traffic.siteColumns.offline'),
      cell: (s) => (
        <span className={cn('tabular-nums', s.offline > 0 ? 'text-destructive font-medium' : 'text-muted-foreground')}>
          {s.offline}
        </span>
      ),
    },
    {
      id: 'health',
      header: t('AnalyticsPage.traffic.siteColumns.health'),
      cell: (s) => (s.health === null ? (
        <span className="text-muted-foreground">-</span>
      ) : (
        <Badge
          variant={s.health >= 80 ? 'success' : s.health >= 60 ? 'warning' : 'destructive'}
          className="font-mono tabular-nums"
        >
          {formatPercent(s.health)}
        </Badge>
      )),
    },
  ];

  return (
    <div className="space-y-6">
      <StatsGrid columns={4} stats={stats} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard
          title={t('AnalyticsPage.traffic.portStatus.title')}
          description={t('AnalyticsPage.traffic.portStatus.description', { count: p.total })}
          isEmpty={p.total === 0}
          emptyText={t('AnalyticsPage.traffic.portStatus.empty')}
        >
          <MiniPie data={portStatusData} total={p.total} label={t('AnalyticsPage.traffic.portsLabel')} />
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.traffic.trafficBreakdown.title')}
          description={t('AnalyticsPage.traffic.trafficBreakdown.description')}
          isEmpty={trafficCompare.every((tc) => tc.bytes === 0)}
          emptyText={t('AnalyticsPage.traffic.trafficBreakdown.empty')}
        >
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={trafficCompare}>
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" vertical={false} />
                <XAxis dataKey="name" interval={0} tick={{ fontSize: 10 }} tickLine={false} axisLine={false} />
                <YAxis
                  tick={{ fontSize: 10 }}
                  tickLine={false}
                  axisLine={false}
                  tickFormatter={(v) => formatBytes(v)}
                />
                <Tooltip
                  contentStyle={tooltipStyle}
                  formatter={(v) => [formatBytes(Number(v)), t('AnalyticsPage.traffic.bytesLabel')]}
                />
                <Bar dataKey="bytes" name={t('AnalyticsPage.traffic.trafficLabel')} radius={[4, 4, 0, 0]}>
                  {trafficCompare.map((_, i) => (
                    <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ChartCard
          title={t('AnalyticsPage.traffic.poeBudget.title')}
          description={t('AnalyticsPage.traffic.poeBudget.description', { count: p.poe_ports })}
        >
          <div className="flex flex-col items-center py-4">
            <Zap
              className={cn(
                'h-16 w-16 mb-3',
                p.total_poe_watts > 0 ? 'text-warning' : 'text-muted-foreground/30',
              )}
            />
            <span className="text-4xl font-bold tabular-nums">{num(p.total_poe_watts)}</span>
            <span className="text-sm text-muted-foreground mt-1">{t('AnalyticsPage.traffic.poeBudget.wattsConsumed')}</span>
          </div>
        </ChartCard>

        <ChartCard
          title={t('AnalyticsPage.traffic.portErrors.title')}
          description={p.total_errors == null ? undefined : p.total_errors > 0 ? t('AnalyticsPage.traffic.portErrors.recentDetected') : t('AnalyticsPage.traffic.portErrors.healthy')}
        >
          <div className="flex flex-col items-center py-4">
            {p.total_errors == null ? (
              // No port counts them, which is not "no errors".
              <span className="py-10 text-center text-sm text-muted-foreground">{t('AnalyticsPage.traffic.portErrors.noCount')}</span>
            ) : p.total_errors > 0 ? (
              <>
                <AlertTriangle className="h-16 w-16 mb-3 text-destructive/70" />
                <span className="text-4xl font-bold text-destructive tabular-nums">{num(p.total_errors)}</span>
                <span className="text-sm text-muted-foreground mt-1">{t('AnalyticsPage.traffic.portErrors.totalErrors')}</span>
              </>
            ) : (
              <>
                <CheckCircle className="h-16 w-16 mb-3 text-success/40" />
                <span className="text-sm text-muted-foreground">{t('AnalyticsPage.traffic.portErrors.noErrorsDetected')}</span>
              </>
            )}
          </div>
        </ChartCard>
      </div>

      {/* Site overview · DataTable in embedded mode so it lives inside our outer Card */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t('AnalyticsPage.traffic.siteOverview.title')}</CardTitle>
          <CardDescription className="text-xs">
            {t('AnalyticsPage.traffic.siteOverview.description')}
          </CardDescription>
        </CardHeader>
        <CardContent noOffset className="pt-0">
          <DataTable
            data={d.sites as SiteRow[]}
            columns={siteColumns}
            isLoading={false}
            searchable={false}
            embedded
            itemName={t('AnalyticsPage.traffic.siteOverview.itemName')}
            getRowId={(row) => row.id}
          />
        </CardContent>
      </Card>
    </div>
  );
}

// ─── Skeleton ─────────────────────────────────────────────────────────────────

function AnalyticsSkeleton() {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-24 rounded-xl" />
        ))}
      </div>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-24 rounded-xl" />
        ))}
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Skeleton className="h-72 rounded-xl" />
        <Skeleton className="h-72 rounded-xl lg:col-span-2" />
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Skeleton className="h-72 rounded-xl" />
        <Skeleton className="h-72 rounded-xl" />
      </div>
    </div>
  );
}

// ─── MAIN PAGE ───────────────────────────────────────────────────────────────

export default function AnalyticsPage() {
  const { t } = useTranslation('analytics');
  const [timeRange, setTimeRange] = useRememberedState<string>('timeRange', '1D');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const hours = TIME_RANGES.find((r) => r.value === timeRange)?.hours ?? 24;

  const { data, dataUpdatedAt, isLoading, isError, error: readFailure, refetch, isFetching } = useQuery({
    queryKey: ['enterprise-analytics', hours, { siteId: selectedSiteId }],
    queryFn: async () => {
      // Pass siteId so the global site filter actually scopes the response
      const r = await analyticsApi.getEnterpriseAnalytics(hours, selectedSiteId || undefined);
      return measured(r.data as EnterpriseAnalytics);
    },
    refetchInterval: 60000,
    staleTime: 30000,
  });

  const subtitle = data
    ? t('AnalyticsPage.subtitle.updated', {
        timestamp: formatDateTime(new Date(data.timestamp), 'dayTime'),
      })
    : t('AnalyticsPage.subtitle.default');

  // Tabs are URL-deep-linked via the `/analytics/:tab` route registered in App.tsx
  const tabs: PageTab[] = [
    {
      value: 'overview',
      label: (
        <span className="inline-flex items-center gap-1.5">
          <BarChart3 className="h-3.5 w-3.5" /> {t('AnalyticsPage.tabs.overview')}
        </span>
      ),
      content: data ? <OverviewTab d={data} siteSelected={selectedSiteId !== null} /> : <AnalyticsSkeleton />,
    },
    {
      value: 'insights',
      label: (
        <span className="inline-flex items-center gap-1.5">
          <TrendingUp className="h-3.5 w-3.5" /> {t('AnalyticsPage.tabs.insights')}
        </span>
      ),
      content: data ? <InsightsTab d={data} siteSelected={selectedSiteId !== null} /> : <AnalyticsSkeleton />,
    },
    {
      value: 'wifi',
      label: (
        <span className="inline-flex items-center gap-1.5">
          <Wifi className="h-3.5 w-3.5" /> {t('AnalyticsPage.tabs.wifi')}
        </span>
      ),
      content: data ? <WifiTab d={data} /> : <AnalyticsSkeleton />,
    },
    {
      value: 'clients',
      label: (
        <span className="inline-flex items-center gap-1.5">
          <Users className="h-3.5 w-3.5" /> {t('AnalyticsPage.tabs.clients')}
        </span>
      ),
      content: data ? <ClientsTab d={data} /> : <AnalyticsSkeleton />,
    },
    {
      value: 'traffic',
      label: (
        <span className="inline-flex items-center gap-1.5">
          <Activity className="h-3.5 w-3.5" /> {t('AnalyticsPage.tabs.traffic')}
        </span>
      ),
      content: data ? <TrafficTab d={data} /> : <AnalyticsSkeleton />,
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={BarChart3}
        title={t('AnalyticsPage.title')}
        description={subtitle}
        onRefresh={() => refetch()}
        refreshing={isFetching}
        actions={<TimeRangeSelector value={timeRange} onChange={setTimeRange} />}
      />

      {isError && !data && (
        <ErrorState error={readFailure} message={t('AnalyticsPage.errors.loadFailed')} onRetry={() => refetch()} />
      )}

      <StaleReadBanner show={isError && !!data} updatedAt={dataUpdatedAt} onRetry={() => refetch()} />

      {!isError && isLoading && !data && <AnalyticsSkeleton />}

      {(data || (!isError && !isLoading)) && (
        <PageTabs basePath="/analytics" tabs={tabs} />
      )}
    </div>
  );
}
