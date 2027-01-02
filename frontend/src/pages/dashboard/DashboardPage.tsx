// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Enterprise Dashboard Page
 *
 * Comprehensive overview with widgets, metrics, and real-time updates.
 * All data is fetched from backend APIs; no hardcoded sample data.
 */

import { useCallback, useEffect, useMemo, useRef, useState, type ComponentProps } from 'react';
import { flushSync } from 'react-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { alertTypeText, statusText } from '@/lib/statusText';
import { buildNetworkHealth, buildTrafficChartData, formatMebibytes } from './dashboardMetrics';
import type { TFunction } from 'i18next';
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  closestCenter,
  useSensor,
  useSensors,
  type DragEndEvent,
} from '@dnd-kit/core';
import {
  SortableContext,
  rectSortingStrategy,
  sortableKeyboardCoordinates,
} from '@dnd-kit/sortable';
import {
  MapPin,
  Server,
  Wifi,
  Camera,
  BarChart3,
  LayoutDashboard,
  ArrowRight,
  Plus,
  RotateCcw,
  Settings2,
  Check,
  ArrowDownToLine,
  ArrowUpFromLine,
} from 'lucide-react';
import {
  analyticsApi,
  systemApi,
  camerasApi,
  type DashboardSummary,
  type AnalyticsAlert,
  type HealthCheck,
} from '@/lib/api';
import { everySite } from '@/lib/api/everyRow';
import type { Site } from '@/lib/api/types';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { InlineErrorBanner } from '@/components/ui/empty-state';
import { Skeleton } from '@/components/ui/skeleton';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { PageHeader } from '@/components/layout';
import { DemoStartCard } from '@/demo/DemoStartCard';
import { cn } from '@/lib/utils';
import { formatCount } from '@/lib/formatLocale';
import { deviceCounts } from '@/lib/deviceCounts';
import { useSiteStore } from '@/stores/siteStore';
import { useDashboardLayoutStore } from '@/stores/dashboardLayoutStore';
import {
  DASHBOARD_WIDGETS,
  DASHBOARD_DEFAULT_ENABLED,
  groupWidgetsByCategory,
} from './widgets';
import { DashboardWidgetCard } from './DashboardWidgetCard';
import {
  TopCpuWidget,
  TopMemoryWidget,
  ManufacturerMixWidget,
  WifiBandsWidget,
  TopSsidsWidget,
  PoeBudgetWidget,
  SecurityPostureWidget,
  AuditActivityWidget,
  IncidentOverviewWidget,
  PortStatusWidget,
  SiteHealthWidget,
  WidgetLoadFailed,
  AllSitesNote,
} from './extra-widgets';
import { alertRulesApi, enterpriseApi } from '@/lib/api';
import {
  StatCard,
  GreetingCard,
  ActivityFeed,
  DeviceStatusWidget,
  NetworkHealthWidget,
  QuickActions,
  CameraPreviewWidget,
  AlertsWidget,
  SystemStatusWidget,
  UsageChart,
  type ActivityEvent,
  type Alert,
} from '@/components/dashboard';
import { useMayRead, useMayWrite } from '@/components/auth/writeAccess';
import { useAuthStore } from '@/stores/authStore';
import { useModuleOff } from '@/hooks/useModules';
import { useSyncAllControllers } from '@/hooks/useSyncAllControllers';
import { parseApiError } from '@/lib/api/errors';

/**
 * Map AnalyticsAlert records from the API into the Alert shape
 * expected by the AlertsWidget component.
 */
function mapAnalyticsAlerts(apiAlerts: AnalyticsAlert[], t: TFunction): Alert[] {
  return apiAlerts.map((a) => ({
    id: a.id,
    severity: (['critical', 'warning', 'info', 'success'].includes(a.severity)
      ? a.severity
      : 'info') as Alert['severity'],
    title: a.title,
    message: a.message ?? '',
    timestamp: a.triggered_at,
    source: a.alert_type ? alertTypeText(t, a.alert_type) : undefined,
    acknowledged: a.status === 'acknowledged' || a.status === 'resolved',
  }));
}

/** A firing alert-rule alert (GET /alert-rules/alerts) in the AlertsWidget shape. */
interface RuleAlert { id: string; severity: string; title: string; message?: string; fired_at: string; status: string }

function mapRuleAlerts(items: RuleAlert[], t: TFunction): Alert[] {
  return items.map((a) => ({
    id: `rule-${a.id}`,
    severity: (a.severity === 'critical' ? 'critical' : a.severity === 'warning' ? 'warning' : 'info') as Alert['severity'],
    title: a.title,
    message: a.message ?? '',
    timestamp: a.fired_at,
    source: t('common:AlertsWidget.ruleSource'),
    acknowledged: a.status === 'acknowledged',
  }));
}

/**
 * Map the `recent_alerts` array returned by DashboardSummary into
 * ActivityEvent records for the activity feed widget.
 */
function mapRecentAlertsToEvents(
  recentAlerts: DashboardSummary['recent_alerts'],
  t: TFunction,
): ActivityEvent[] {
  return recentAlerts.map((a, idx) => ({
    id: a.id ?? String(idx),
    type: 'alert' as const,
    title: a.title,
    description: t('DashboardPage.activity.severityStatus', {
      severity: statusText(t, a.severity),
      status: statusText(t, a.status),
    }),
    timestamp: a.triggered_at,
    severity: (['warning', 'error', 'info', 'success'].includes(a.severity)
      ? a.severity
      : 'info') as ActivityEvent['severity'],
  }));
}

/**
 * Derive service rows for SystemStatusWidget from the HealthCheck response.
 */
function buildServicesFromHealth(health: HealthCheck, t: TFunction) {
  const mapStatus = (s: string): 'healthy' | 'degraded' | 'down' => {
    if (s === 'ok' || s === 'healthy' || s === 'connected') return 'healthy';
    if (s === 'degraded') return 'degraded';
    return 'down';
  };

  // Backend returns ``components.{database,redis,celery}.status``;
  // the legacy code read ``checks.{...}: string`` which always
  // resolved to ``undefined`` → mapStatus("unknown") → "down".
  // Read ``components`` first; fall back to the legacy field only
  // for backward compat with older API versions.
  const dbStatus =
    health.components?.database?.status
    ?? health.checks?.database
    ?? 'unknown';
  const redisStatus =
    health.components?.redis?.status
    ?? health.checks?.redis
    ?? 'unknown';

  return [
    {
      id: 'api',
      name: t('DashboardPage.services.apiServer'),
      status: mapStatus(health.status),
    },
    {
      id: 'database',
      name: t('DashboardPage.services.database'),
      status: mapStatus(dbStatus),
    },
    {
      id: 'redis',
      name: t('DashboardPage.services.redisCache'),
      status: mapStatus(redisStatus),
    },
  ];
}

const rounded = (value: number | null | undefined) => (value == null ? null : Math.round(value));

/** The first two keys of every query on this page, joined; Refresh reloads them all. */
const DASHBOARD_QUERIES = /^(dashboard-|system-health$|system-info$|cameras\/dashboard|sites\/selector)/;

/** Current cumulative traffic counters, shown as totals rather than a chart. */
function TrafficSnapshot({ download, upload }: { download: number; upload: number }) {
  const { t, i18n } = useTranslation('dashboard');
  const items = [
    { key: 'download', label: t('DashboardPage.traffic.download'), value: download, icon: ArrowDownToLine, tone: 'text-success bg-success/10' },
    { key: 'upload', label: t('DashboardPage.traffic.upload'), value: upload, icon: ArrowUpFromLine, tone: 'text-info bg-info/10' },
  ];
  return (
    <div className="flex min-h-[200px] flex-1 flex-col justify-center gap-6">
      <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {items.map(({ key, label, value, icon: Icon, tone }) => (
          <div key={key} className="flex items-center gap-4 rounded-lg border border-border/60 p-4">
            <div className={cn('flex h-10 w-10 shrink-0 items-center justify-center rounded-lg', tone)}>
              <Icon className="h-5 w-5" aria-hidden />
            </div>
            <div className="min-w-0">
              <dt className="text-sm text-muted-foreground">{label}</dt>
              <dd className="text-2xl font-semibold tabular-nums tracking-tight">
                {formatMebibytes(value, i18n.language)}
              </dd>
            </div>
          </div>
        ))}
      </dl>
      <p className="text-xs text-muted-foreground">{t('DashboardPage.traffic.counterSnapshot')}</p>
    </div>
  );
}

export default function DashboardPage() {
  const { t } = useTranslation('dashboard');
  // The registry's English label is the fallback; the card title and picker read the translated one.
  const widgetLabel = (w: { id: string; label: string }) =>
    t(`DashboardPage.widgetCatalog.${w.id}.label`, { defaultValue: w.label });
  const spokenWidget = (id: string | number) => {
    const widget = DASHBOARD_WIDGETS.find((w) => w.id === id);
    return widget ? widgetLabel(widget) : '';
  };
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const currentSite = useSiteStore((s) => s.getCurrentSite());
  const isGlobal = selectedSiteId === null;
  const user = useAuthStore((s) => s.user);
  // What the server asks for each quick action: discovery.py, controllers.py, and backups.py (organization admins).
  const mayScan = useMayWrite('discovery:run');
  const maySync = useMayWrite('controller:update');
  const mayBackUp = !user || user.is_org_admin || user.is_superuser;

  // ── Primary dashboard summary (stats cards, recent alerts) ───────
  const { data: summary, isLoading: summaryLoading, error: summaryFailure } = useQuery({
    queryKey: ['dashboard-summary', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await analyticsApi.getDashboardSummary(selectedSiteId ?? undefined);
      return res.data;
    },
    refetchInterval: 30000,
  });

  // ── Enterprise analytics (fleet, traffic, network health) ────────
  const { data: analytics, isLoading: analyticsLoading, isError: analyticsError, error: analyticsFailure } = useQuery({
    queryKey: ['dashboard-enterprise-analytics', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await analyticsApi.getEnterpriseAnalytics(24, selectedSiteId ?? undefined);
      return res.data;
    },
    refetchInterval: 60000,
  });

  // ── Active alerts ────────────────────────────────────────────────
  const { data: alertsData, isLoading: alertsLoading, isError: alertsError, error: alertsFailure } = useQuery({
    queryKey: ['dashboard-alerts', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await analyticsApi.getAlerts({
        status: 'active',
        limit: 10,
        site_id: selectedSiteId ?? undefined,
      });
      return res.data;
    },
    refetchInterval: 30000,
  });

  // Firing alert-rule alerts live apart from analytics alerts (alert_rules.Alert): the card read only the latter and
  // said "All clear" on the lab with 6 rules firing (SORT E89, 2026-12-19).
  const { data: ruleAlertsData, isLoading: ruleAlertsLoading, isError: ruleAlertsError, error: ruleAlertsFailure } = useQuery({
    queryKey: ['dashboard-rule-alerts', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await alertRulesApi.listAlerts({ status: 'firing', limit: 10, site_id: selectedSiteId ?? undefined });
      return res.data;
    },
    refetchInterval: 30000,
  });

  // ── System health & info ─────────────────────────────────────────
  const { data: healthData, error: healthFailure } = useQuery({
    queryKey: ['system-health'],
    queryFn: async () => {
      const res = await systemApi.getHealth();
      return res.data;
    },
    refetchInterval: 60000,
  });

  // Only the version line reads it, and the server gives it to administrators (settings:read).
  const mayReadSystem = useMayRead('settings:read');
  const { data: sysInfo, error: sysInfoFailure } = useQuery({
    queryKey: ['system-info'],
    queryFn: async () => {
      const res = await systemApi.getInfo();
      return res.data;
    },
    enabled: mayReadSystem,
    staleTime: 5 * 60000,
  });

  // ── Camera list ──────────────────────────────────────────────────
  // The camera module is off after a setup that did not choose it. Then nothing is asked, and nothing of it is shown:
  // the first page of a new install said "Some data failed to load" (SORT E1002).
  const camerasOff = useModuleOff('cameras');
  const { data: camerasData, isLoading: camerasLoading, isError: camerasFailed, error: camerasFailure } = useQuery({
    // Under 'cameras': adding, removing or losing a camera refreshes it like every other camera list.
    queryKey: ['cameras', 'dashboard', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await camerasApi.getAll({ limit: 4, site_id: selectedSiteId ?? undefined });
      return res.data;
    },
    enabled: !camerasOff,
    refetchInterval: 60000,
  });
  // Refused is not failed: the module is off and the page did not know yet, or the role has no right to see cameras.
  const camerasClosed = camerasOff || (camerasFailed && parseApiError(camerasFailure).status === 403);
  const camerasError = camerasFailed && !camerasClosed;

  // The preview above holds at most 4 cameras, so the stat card counts come
  // from the list `total`s (a one-row query for the online count), never
  // from the preview sample.
  const { data: onlineData } = useQuery({
    queryKey: ['cameras', 'dashboard-online', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await camerasApi.getAll({ limit: 1, status: 'online', site_id: selectedSiteId ?? undefined });
      return res.data;
    },
    enabled: !camerasClosed,
    refetchInterval: 60000,
  });
  const cameraTotal = listTotal(camerasData);
  const onlineTotal = listTotal(onlineData);

  // ── Sites list (for global view site health grid) ────────────────
  const { data: allSitesData, error: sitesFailure } = useQuery({
    queryKey: ['sites', 'selector'],
    queryFn: everySite,
    enabled: isGlobal,
    staleTime: 30_000,
    refetchInterval: 60_000,
  });
  const allSites: Site[] = allSitesData?.items ?? [];

  // ── Org health summary (powers Site Health Map widget) ──────────
  const { data: orgHealth, error: orgHealthFailure } = useQuery({
    queryKey: ['dashboard-org-health', { siteId: selectedSiteId }],
    queryFn: async () => {
      const res = await enterpriseApi.getOrgHealth(
        selectedSiteId ? { site_id: selectedSiteId } : undefined,
      );
      return res.data;
    },
    refetchInterval: 60_000,
    staleTime: 30_000,
  });

  // ── Derived values ───────────────────────────────────────────────
  // A refused read is no failure to load: every operator and viewer had this note on every visit, for the version above.
  const hasQueryError = camerasError || [
    summaryFailure, analyticsFailure, alertsFailure, ruleAlertsFailure, healthFailure, sysInfoFailure, sitesFailure, orgHealthFailure,
  ].some((failure) => !!failure && parseApiError(failure).status !== 403);
  const isLoading = summaryLoading;

  // Activity events from recent alerts in summary (memoized, array identity
  // matters for the widgetMap useMemo deps below)
  const events: ActivityEvent[] = useMemo(
    () => (summary?.recent_alerts ? mapRecentAlertsToEvents(summary.recent_alerts, t) : []),
    [summary?.recent_alerts, t],
  );

  // Alerts mapped from API
  const alerts: Alert[] = useMemo(
    () => {
      const ruleItems = Array.isArray(ruleAlertsData?.alerts) ? (ruleAlertsData.alerts as unknown as RuleAlert[]) : [];
      const analytics = alertsData ? mapAnalyticsAlerts(Array.isArray(alertsData) ? alertsData : [], t) : [];
      // Newest first across both sources.
      return [...mapRuleAlerts(ruleItems, t), ...analytics].sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
      );
    },
    [alertsData, ruleAlertsData, t],
  );

  // Traffic chart data derived from enterprise analytics
  const trafficData = useMemo(() => buildTrafficChartData(analytics, t), [analytics, t]);
  const trafficSeries = useMemo(
    () => [
      { key: 'download', label: t('DashboardPage.traffic.downloadMiB'), color: 'hsl(var(--success))' },
      { key: 'upload', label: t('DashboardPage.traffic.uploadMiB'), color: 'hsl(var(--primary))' },
    ],
    [t],
  );

  // System services from health check
  const services = useMemo(
    () => (healthData ? buildServicesFromHealth(healthData, t) : []),
    [healthData, t],
  );

  const controllers = analytics?.controllers ?? [];

  // Camera previews from API
  const cameras = useMemo(() => buildCameraList(camerasData, t), [camerasData, t]);

  // Network health from enterprise analytics
  const networkHealth = useMemo(() => buildNetworkHealth(analytics, t), [analytics, t]);

  // Average load of the devices. When no device reports its load the API sends null, older servers 0 beside empty lists.
  const averages = useMemo(
    () => (analytics
      ? {
          cpu: analytics.top_devices_cpu?.length ? rounded(analytics.fleet?.avg_cpu) : null,
          memory: analytics.top_devices_memory?.length ? rounded(analytics.fleet?.avg_memory) : null,
        }
      : undefined),
    [analytics],
  );

  // ─── Customisable widget layout ─────────────────────────────────────
  const storedWidgets = useDashboardLayoutStore((s) => s.enabledWidgets);
  const enabledWidgets = storedWidgets ?? DASHBOARD_DEFAULT_ENABLED;
  const isCustomizing = useDashboardLayoutStore((s) => s.isCustomizing);
  const setEnabledWidgets = useDashboardLayoutStore((s) => s.setEnabledWidgets);
  const addWidget = useDashboardLayoutStore((s) => s.addWidget);
  const removeWidget = useDashboardLayoutStore((s) => s.removeWidget);
  const reorderWidgets = useDashboardLayoutStore((s) => s.reorderWidgets);
  const resetLayout = useDashboardLayoutStore((s) => s.resetLayout);
  const toggleCustomizing = useDashboardLayoutStore((s) => s.toggleCustomizing);
  // What the last click on "Add widget" or a widget's X did: the new widget lands below, out of sight.
  const [layoutNote, setLayoutNote] = useState('');
  const widgetGrid = useRef<HTMLDivElement>(null);
  const restoreButton = useRef<HTMLButtonElement>(null);

  // dnd-kit sensors · pointer (mouse/touch) + keyboard for a11y
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );

  const handleDragEnd = (event: DragEndEvent) => {
    const { active, over } = event;
    if (!over || active.id === over.id) return;
    reorderWidgets(String(active.id), String(over.id));
  };

  // What a screen reader hears while a widget is moved; the library's own texts are English and read internal ids.
  const dragSpeech: ComponentProps<typeof DndContext>['accessibility'] = {
    screenReaderInstructions: { draggable: t('DashboardPage.drag.instructions') },
    announcements: {
      onDragStart: ({ active }) => t('DashboardPage.drag.start', { widget: spokenWidget(active.id) }),
      onDragOver: ({ active, over }) => (over
        ? t('DashboardPage.drag.over', { widget: spokenWidget(active.id), target: spokenWidget(over.id) })
        : undefined),
      onDragEnd: ({ active, over }) => t(over && over.id !== active.id ? 'DashboardPage.drag.end' : 'DashboardPage.drag.back', {
        widget: spokenWidget(active.id), target: over ? spokenWidget(over.id) : '',
      }),
      onDragCancel: ({ active }) => t('DashboardPage.drag.back', { widget: spokenWidget(active.id) }),
    },
  };

  // ── Quick Actions · "Sync All" ──────────────────────────────────
  const syncAllControllers = useSyncAllControllers();
  const handleSyncAll = useCallback(async () => {
    const asked = await syncAllControllers(selectedSiteId ?? undefined);
    if (asked === 0) navigate('/controllers');
    if (!asked) return;
    // Refresh the dashboard so freshly-synced counts surface.
    queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
    queryClient.invalidateQueries({ queryKey: ['dashboard-enterprise-analytics'] });
  }, [navigate, queryClient, selectedSiteId, syncAllControllers]);

  const readAgain = () =>
    queryClient.refetchQueries({ type: 'active', predicate: (q) => DASHBOARD_QUERIES.test(q.queryKey.slice(0, 2).join('/')) });

  // Seed defaults the first time the user lands on the dashboard. An emptied dashboard is a choice and stays.
  useEffect(() => {
    if (storedWidgets === null) setEnabledWidgets(DASHBOARD_DEFAULT_ENABLED);
  }, [storedWidgets, setEnabledWidgets]);

  // Widget id → render fn (data binding lives in this scope)
  // Each entry is invoked from the registry-driven map below.
  const widgetRenderers: Record<string, () => React.ReactNode> = useMemo(() => {
    // These read the analytics reply: a skeleton while it loads, one honest line when it could not be read.
    const fromAnalytics = (widget: React.ReactNode) => (analyticsError && !analytics ? <WidgetLoadFailed error={analyticsFailure} /> : widget);
    // The server names what it counts for the whole organization, whichever site is selected. An older one names
    // nothing and does so for all three.
    const allSitesNote = (section: 'security' | 'audit' | 'incidents') =>
      selectedSiteId && analytics && (analytics.organization_wide?.some((name) => name.startsWith(`${section}.`)) ?? true)
        ? <AllSitesNote /> : null;
    return ({
    'traffic': () =>
      analyticsLoading ? (
        <Skeleton className="h-[280px] w-full rounded-lg" />
      ) : trafficData.length === 1 ? (
        // The analytics API returns one counter snapshot, not a time series.
        // It used to be drawn as a one-dot area chart under a 1H/6H/24H/7D/30D
        // selector that changed nothing; show the two totals for what they are.
        <TrafficSnapshot download={trafficData[0].download} upload={trafficData[0].upload} />
      ) : trafficData.length > 1 ? (
        <UsageChart data={trafficData} series={trafficSeries} height={280} />
      ) : (
        <div className="flex flex-col items-center justify-center h-[280px] text-muted-foreground" role={analyticsError ? 'alert' : undefined}>
          <BarChart3 className="h-12 w-12 opacity-30" />
          {/* A failed read is not an empty one: the server never said there was no traffic. */}
          <p className="mt-4 text-sm">{t(analyticsError ? 'DashboardPage.traffic.loadFailed' : 'DashboardPage.traffic.noData')}</p>
        </div>
      ),
    'device-status': () =>
      isLoading ? (
        <Skeleton className="h-[120px] w-full rounded-lg" />
      ) : !summary ? (
        <WidgetLoadFailed error={summaryFailure} />
      ) : (
        <DeviceStatusWidget
          data={{
            online: summary.devices_online ?? 0,
            offline: summary.devices_offline ?? 0,
            warning: summary.devices_warning ?? 0,
            // The server counts these in the total only: nobody has looked at the device for a while.
            unknown: Math.max(
              0,
              (summary.total_devices ?? 0) - (summary.devices_online ?? 0) - (summary.devices_offline ?? 0) - (summary.devices_warning ?? 0),
            ),
          }}
        />
      ),
    'network-health': () =>
      analyticsLoading ? (
        <Skeleton className="h-[200px] w-full rounded-lg" />
      ) : (
        <NetworkHealthWidget
          latency={networkHealth.latency}
          throughput={networkHealth.throughput}
          packetLoss={networkHealth.packetLoss}
          uptime={networkHealth.uptime}
        />
      ),
    'camera-preview': () => (
      <CameraPreviewWidget
        cameras={cameras}
        isLoading={camerasLoading}
        isError={camerasError}
        onViewCamera={(id) => navigate(`/cameras/${id}`)}
        onViewAll={() => navigate('/cameras')}
      />
    ),
    'quick-actions': () => (
      <QuickActions
        onAddDevice={mayScan ? () => navigate('/devices/new') : undefined}
        onDiscovery={mayScan ? () => navigate('/discovery') : undefined}
        onSync={maySync ? handleSyncAll : undefined}
        onBackup={mayBackUp ? () => navigate('/backups') : undefined}
      />
    ),
    'alerts': () =>
      alertsLoading || ruleAlertsLoading ? (
        <Skeleton className="h-[120px] w-full rounded-lg" />
      ) : (
        <AlertsWidget
          alerts={alerts}
          // The two lists stop at ten each; the summary counts them all.
          total={summary?.active_alerts}
          critical={summary?.critical_alerts}
          unreadable={alertsError || ruleAlertsError}
          onViewAll={() => navigate('/alerts')}
        />
      ),
    'activity': () =>
      summaryLoading ? (
        <Skeleton className="h-[200px] w-full rounded-lg" />
      ) : !summary ? (
        <WidgetLoadFailed error={summaryFailure} />
      ) : (
        <ActivityFeed events={events} maxHeight={320} />
      ),
    'system-status': () =>
      healthData ? (
        <SystemStatusWidget services={services} averages={averages} version={sysInfo?.app_version} />
      ) : healthFailure ? (
        <WidgetLoadFailed error={healthFailure} />
      ) : (
        <Skeleton className="h-[200px] w-full rounded-lg" />
      ),
    // ── New rich widgets driven off the existing analytics payload ────
    'top-cpu': () => fromAnalytics(<TopCpuWidget analytics={analytics} />),
    'top-memory': () => fromAnalytics(<TopMemoryWidget analytics={analytics} />),
    'manufacturer-mix': () => fromAnalytics(<ManufacturerMixWidget analytics={analytics} />),
    'wifi-bands': () => fromAnalytics(<WifiBandsWidget analytics={analytics} />),
    'top-ssids': () => fromAnalytics(<TopSsidsWidget analytics={analytics} />),
    'poe-budget': () => fromAnalytics(<PoeBudgetWidget analytics={analytics} />),
    'security-posture': () => fromAnalytics(<><SecurityPostureWidget analytics={analytics} />{allSitesNote('security')}</>),
    'audit-activity': () => fromAnalytics(<><AuditActivityWidget analytics={analytics} />{allSitesNote('audit')}</>),
    'incidents': () => fromAnalytics(<><IncidentOverviewWidget analytics={analytics} />{allSitesNote('incidents')}</>),
    'port-status': () => fromAnalytics(<PortStatusWidget analytics={analytics} />),
    'site-health': () => (orgHealthFailure && !orgHealth ? <WidgetLoadFailed error={orgHealthFailure} /> : <SiteHealthWidget sites={orgHealth?.sites} />),
    });
  }, [
    analyticsLoading, isLoading, alertsLoading, alertsError, ruleAlertsLoading, ruleAlertsError, summaryLoading, summaryFailure, camerasLoading, analyticsError, analyticsFailure, camerasError,
    trafficData, trafficSeries, summary, networkHealth, cameras,
    alerts, events, healthData, healthFailure, services, averages, sysInfo,
    analytics, orgHealth, orgHealthFailure, selectedSiteId, navigate, t, handleSyncAll,
  ]);

  // User's `enabledWidgets` array IS the render order (post-dnd reorder).
  // Filter through the registry to drop any stale ids and pick up metadata.
  // A widget of a module that is closed stays in the array, so it is back in its place once the module is on.
  const offeredWidgets = DASHBOARD_WIDGETS.filter((w) => !(w.module === 'cameras' && camerasClosed));
  const visibleWidgets = enabledWidgets
    .map((id) => offeredWidgets.find((w) => w.id === id))
    .filter((w): w is (typeof DASHBOARD_WIDGETS)[number] => Boolean(w));
  const hiddenWidgets = offeredWidgets.filter(
    (w) => !enabledWidgets.includes(w.id),
  );
  // The button that removed a widget goes with it: the keyboard moves on to the next widget's.
  const handleRemove = (id: string) => {
    const at = visibleWidgets.findIndex((w) => w.id === id);
    flushSync(() => {
      removeWidget(id);
      setLayoutNote(t('DashboardPage.customize.removed', { widget: spokenWidget(id) }));
    });
    const buttons = widgetGrid.current?.querySelectorAll<HTMLElement>('[data-remove-widget]') ?? [];
    (buttons[Math.min(at, buttons.length - 1)] ?? restoreButton.current)?.focus();
  };
  const colSpanClass: Record<number, string> = {
    1: 'lg:col-span-1',
    2: 'lg:col-span-2 md:col-span-2',
    3: 'lg:col-span-3 md:col-span-2',
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={LayoutDashboard}
        title={t('DashboardPage.title')}
        subtitle={
          isGlobal
            ? t('DashboardPage.subtitle.global')
            : summary
              ? t('DashboardPage.subtitle.site', {
                  site: currentSite?.name ?? t('DashboardPage.subtitle.defaultSite'),
                  count: summary.devices_online ?? 0,
                })
              : (currentSite?.name ?? t('DashboardPage.subtitle.defaultSite'))
        }
        onRefresh={readAgain}
        refreshing={isLoading}
        actions={
          <>
            {isCustomizing && (<>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline">
                    <Plus className="h-4 w-4 mr-2" />
                    {t('DashboardPage.actions.addWidget')}
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-80 max-h-[480px] overflow-y-auto">
                  {hiddenWidgets.length === 0 ? (
                    <div className="px-2 py-4 text-center text-xs text-muted-foreground">
                      {t('DashboardPage.customize.allWidgetsAdded')}
                    </div>
                  ) : (
                    Object.entries(groupWidgetsByCategory(hiddenWidgets)).map(([cat, items]) => {
                      if (items.length === 0) return null;
                      return (
                        <div key={cat}>
                          <DropdownMenuLabel className="text-[10px] uppercase tracking-wide text-muted-foreground">
                            {t(`DashboardPage.widgetCategories.${cat}`, { defaultValue: cat })}
                          </DropdownMenuLabel>
                          {items.map((w) => {
                            const Icon = w.icon;
                            return (
                              <DropdownMenuItem
                                key={w.id}
                                onClick={() => {
                                  addWidget(w.id);
                                  setLayoutNote(t('DashboardPage.customize.added', { widget: widgetLabel(w) }));
                                }}
                                className="flex items-start gap-3 py-2.5"
                              >
                                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
                                  <Icon className="h-4 w-4" />
                                </div>
                                <div className="min-w-0 flex-1">
                                  <div className="text-sm font-medium">{widgetLabel(w)}</div>
                                  <div className="text-xs text-muted-foreground line-clamp-2">
                                    {t(`DashboardPage.widgetCatalog.${w.id}.description`, { defaultValue: w.description })}
                                  </div>
                                </div>
                              </DropdownMenuItem>
                            );
                          })}
                          <DropdownMenuSeparator />
                        </div>
                      );
                    })
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
              <Button
                variant="ghost"
                onClick={() => {
                  setLayoutNote('');
                  resetLayout(DASHBOARD_DEFAULT_ENABLED);
                }}
                title={t('DashboardPage.actions.resetTooltip')}
              >
                <RotateCcw className="h-4 w-4 mr-2" />
                {t('DashboardPage.actions.reset')}
              </Button>
            </>)}
            {/* One button for both, so the keyboard stays on it. */}
            <Button
              variant={isCustomizing ? 'default' : 'outline'}
              onClick={() => {
                setLayoutNote('');
                toggleCustomizing();
              }}
              title={isCustomizing ? undefined : t('DashboardPage.actions.customizeTooltip')}
            >
              {isCustomizing ? <Check className="h-4 w-4 mr-2" /> : <Settings2 className="h-4 w-4 mr-2" />}
              {t(isCustomizing ? 'DashboardPage.actions.done' : 'DashboardPage.actions.customize')}
            </Button>
          </>
        }
      />
      {isCustomizing && <p role="status" className="text-sm text-muted-foreground empty:sr-only">{layoutNote}</p>}

      <DemoStartCard />

      {hasQueryError && (
        <InlineErrorBanner onRetry={() => void readAgain()}>{t('DashboardPage.error.partialLoad')}</InlineErrorBanner>
      )}

      {/* Stats Grid · greeting card always first, then mode-specific stats.
            Site mode = 4 cards (Greeting + 3 stats), Global = 5 (Greeting + 4 stats); one less without cameras. */}
      <div
        className={cn(
          'grid gap-4 sm:grid-cols-2',
          !isGlobal && camerasClosed ? 'lg:grid-cols-3' : 'lg:grid-cols-4',
          // The greeting gets a wider share so its heading and date do not wrap
          // word by word at 1440 px; the stat cards stay readable at ~200 px.
          isGlobal && (camerasClosed ? 'xl:grid-cols-[1.5fr_repeat(3,minmax(0,1fr))]' : 'xl:grid-cols-[1.5fr_repeat(4,minmax(0,1fr))]'),
        )}
      >
        {/* Greeting always visible · doesn't wait on data, gives the page identity */}
        <GreetingCard name={user?.first_name} />

        {isLoading ? (
          Array.from({ length: (isGlobal ? 4 : 3) - (camerasClosed ? 1 : 0) }).map((_, i) => (
            <Skeleton key={i} className="h-32 rounded-xl" />
          ))
        ) : (
          <>
            {isGlobal && (
              <StatCard
                title={t('DashboardPage.stats.sites.title')}
                value={summary ? (summary.total_sites ?? 0) : '-'}
                subtitle={t('DashboardPage.stats.sites.subtitle')}
                icon={MapPin}
                color="blue"
                onClick={() => navigate('/sites')}
              />
            )}
            {analyticsLoading ? (
              <Skeleton className="h-32 rounded-xl" />
            ) : (
              <StatCard
                title={t('DashboardPage.stats.controllers.title')}
                value={analytics ? `${controllers.filter((c) => c.status === 'connected').length}/${controllers.length}` : '-'}
                subtitle={t('DashboardPage.stats.controllers.subtitle')}
                icon={Server}
                color="purple"
                onClick={() => navigate('/controllers')}
              />
            )}
            <StatCard
              title={t('DashboardPage.stats.devices.title')}
              value={summary ? `${formatCount(summary.devices_online ?? 0)}/${formatCount(summary.total_devices ?? 0)}` : '-'}
              subtitle={t('DashboardPage.stats.devices.subtitle')}
              icon={Wifi}
              color="green"
              onClick={() => navigate('/devices')}
            />
            {camerasClosed ? null : camerasLoading ? (
              <Skeleton className="h-32 rounded-xl" />
            ) : (
              <StatCard
                title={t('DashboardPage.stats.cameras.title')}
                value={cameraTotal ?? (camerasData ? cameras.length : '-')}
                subtitle={onlineTotal == null ? undefined : t('DashboardPage.stats.cameras.subtitle', { count: onlineTotal })}
                icon={Camera}
                color="cyan"
                onClick={() => navigate('/cameras')}
              />
            )}
          </>
        )}
      </div>

      {/* Global: Site Health Grid */}
      {isGlobal && allSites.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base font-medium flex items-center gap-2">
              <MapPin className="h-4 w-4 text-muted-foreground" />
              {t('DashboardPage.siteHealth.title')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              {allSites.map((site) => {
                // `online_device_count` can be absent. Dividing by it yields NaN,
                // and NaN fails BOTH `>= 1` and `>= 0.5`, so the old chain fell
                // through to 'critical' -- a site with no reported count was
                // painted red as if every device were down. Unknown is not
                // critical; say unknown.
                const onlineCount = site.online_device_count;
                const hasCount = typeof onlineCount === 'number' && Number.isFinite(onlineCount);
                const { health, known, unknown } = deviceCounts(site);
                const onlineRatio = hasCount && health !== null ? health : NaN;
                const status =
                  known === 0 || !hasCount
                    ? 'unknown'
                    : onlineRatio >= 1
                      ? 'healthy'
                      : onlineRatio >= 0.5
                        ? 'degraded'
                        : 'critical';
                const dotColor =
                  status === 'healthy'
                    ? 'bg-success'
                    : status === 'degraded'
                      ? 'bg-warning'
                      : status === 'critical'
                        ? 'bg-destructive'
                        : 'bg-muted-foreground';

                return (
                  <button
                    key={site.id}
                    onClick={() => {
                      useSiteStore.getState().selectSite(site.id);
                    }}
                    className="min-w-0 text-left p-4 rounded-lg border border-border hover:border-primary/30 hover:bg-muted/30 transition-all group"
                  >
                    <div className="flex items-center justify-between gap-2 mb-2">
                      <div className="flex min-w-0 items-center gap-2">
                        {/* The dot's colour is the site's health; say it for screen readers and on hover. */}
                        <span
                          className={cn('w-2.5 h-2.5 shrink-0 rounded-full', dotColor)}
                          title={t(`statusValues.${status}`, { ns: 'common' })}
                        />
                        <span className="sr-only">{t(`statusValues.${status}`, { ns: 'common' })}</span>
                        <span title={site.name} className="text-sm font-semibold truncate">
                          {site.name}
                        </span>
                      </div>
                      <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity" />
                    </div>
                    <div className="space-y-1 text-[12px] text-muted-foreground">
                      <div>
                        {t('DashboardPage.siteHealth.devicesOnline', { count: site.device_count,
                          online: site.online_device_count,
                          total: site.device_count,
                        })}
                        {unknown > 0 && ` · ${t('DashboardPage.siteHealth.devicesUnknown', { count: unknown })}`}
                      </div>
                      <div>
                        {site.controller_count === 1
                          ? t('DashboardPage.siteHealth.controllerCount', {
                              count: site.controller_count,
                            })
                          : t('DashboardPage.siteHealth.controllerCount_plural', {
                              count: site.controller_count,
                            })}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Customisable widget grid · registry-driven, drag-and-drop in customize mode */}
      {visibleWidgets.length > 0 ? (
        <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd} accessibility={dragSpeech}>
          <SortableContext
            items={visibleWidgets.map((w) => w.id)}
            strategy={rectSortingStrategy}
          >
            <div ref={widgetGrid} className="grid gap-6 md:grid-cols-2 lg:grid-cols-3">
              {visibleWidgets.map((w) => {
                const renderer = widgetRenderers[w.id];
                if (!renderer) return null;
                return (
                  <DashboardWidgetCard
                    key={w.id}
                    id={w.id}
                    title={widgetLabel(w)}
                    icon={w.icon}
                    colSpanClass={colSpanClass[w.colSpan]}
                    editing={isCustomizing}
                    onRemove={handleRemove}
                  >
                    {renderer()}
                  </DashboardWidgetCard>
                );
              })}
            </div>
          </SortableContext>
        </DndContext>
      ) : (
        <Card>
          <CardContent noOffset className="flex flex-col items-center justify-center py-16 text-center">
            <LayoutDashboard className="h-12 w-12 text-muted-foreground/40 mb-4" />
            <h3 className="text-lg font-semibold">{t('DashboardPage.empty.title')}</h3>
            <p className="text-sm text-muted-foreground mt-1 mb-6 max-w-sm">
              {t(isCustomizing ? 'DashboardPage.empty.descriptionEditing' : 'DashboardPage.empty.description')}
            </p>
            <Button ref={restoreButton} onClick={() => resetLayout(DASHBOARD_DEFAULT_ENABLED)}>
              <RotateCcw className="h-4 w-4 mr-2" />
              {t('DashboardPage.empty.restoreButton')}
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

/** `total` of a paginated list response, or undefined for a plain array / no data. */
function listTotal(data: unknown): number | undefined {
  const total = (data as { total?: unknown } | null | undefined)?.total;
  return typeof total === 'number' ? total : undefined;
}

// ── Helper: build camera preview list ───────────────────────────────

function buildCameraList(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  camerasData: any,
  t: TFunction,
): { id: string; name: string; status: 'online' | 'offline' | 'recording' | 'error' | 'unknown'; location?: string; nvr?: { reports_camera_status?: boolean | null } | null }[] {
  if (!camerasData) return [];

  // camerasApi.getAll may return { items: [...] } or a plain array
  const items = Array.isArray(camerasData)
    ? camerasData
    : Array.isArray(camerasData.items)
      ? camerasData.items
      : [];

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return items.map((cam: any) => {
    let status: 'online' | 'offline' | 'recording' | 'error' | 'unknown' = 'offline';
    const rawStatus = (cam.status ?? '').toLowerCase();
    if (rawStatus === 'recording') status = 'recording';
    else if (rawStatus === 'online' || rawStatus === 'connected') status = 'online';
    else if (rawStatus === 'error') status = 'error';
    // Added and not asked yet: the server does not know that it is offline.
    else if (rawStatus === 'unknown') status = 'unknown';

    return {
      id: cam.id,
      name: cam.name ?? cam.camera_name ?? t('DashboardPage.camera.unknown'),
      status,
      location: cam.location ?? cam.site_name,
      nvr: cam.nvr,
    };
  });
}
