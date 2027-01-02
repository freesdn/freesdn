// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Controller Detail Page
 *
 * Enterprise-grade controller view with tabs for overview, devices,
 * firmware, sync history, and connection settings.
 */

import { hostPort, hostUrl } from '@/lib/hostUrl';
import { connectionReason } from '@/lib/connectionReason';
import { useState } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ArrowLeft,
  Server,
  Clock,
  RefreshCw,
  AlertCircle,
  CheckCircle,
  XCircle,
  ExternalLink,
  TestTube,
  Loader2,
  Zap,
  Cpu,
  HardDrive,
  MemoryStick,
  Wifi,
  Router,
  Plug,
  ChevronDown,
  ChevronRight,
  Trash2,
  Activity,
  Shield,
  Network,
  ToggleLeft,
  ToggleRight,
  Search,
  WifiOff,
  Settings2,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { PageHeader } from '@/components/layout';
import { useMayRead, useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useTranslation } from 'react-i18next';
import { controllersApi, gatewayApi, type TestConnectionResult, type ControllerMetadata } from '@/lib/api';
import { forgetControllerLists } from '@/lib/api/deviceLists';
import { everySite } from '@/lib/api/everyRow';
import { cn, formatRelativeTime, formatUptime, formatWatts } from '@/lib/utils';
import { deviceCounts } from '@/lib/deviceCounts';
import { keepPhrases } from '@/lib/phrases';
import { EmptyState, ErrorState, StaleReadBanner, ReadProblem } from '@/components/ui/empty-state';
import { useToast } from '@/hooks/use-toast';
import { useModuleStore } from '@/stores/moduleStore';
import { useConfirm } from '@/hooks';
import { CopyButton } from '@/components/ui/copy-button';
import { getApiErrorMessage, isNotFoundError } from '@/lib/api/errors';
import { pollUntilFinal } from '@/lib/api/liveRead';
import { formatCount, formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { statusText, statusTone, STATUS_TONE_TEXT, STATUS_TONE_DOT } from '@/lib/statusText';
import { PRESSABLE_FOCUS, opensPage } from '@/lib/pressable';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { formatPercent } from '@/lib/number';
import { typeLabel } from '@/components/ui/type-badge';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { firmwareState } from '@/components/controllers/firmwareState';
import { SiteMappingDialog } from '@/components/controllers/SiteMappingDialog';
import { isPbxPair } from '@/lib/pbxPair';
import { DisabledReason } from '@/components/ui/disabled-reason';
import { useAuthStore } from '@/stores/authStore';
import { useSyncFloor } from '@/hooks/useSyncFloor';
import { syncIntervalText } from '@/lib/syncFloor';
import { runningFigure } from '@/lib/runningFigure';

// ─── Constants ────────────────────────────────────────────

const STATUS_CONFIG: Record<string, { icon: typeof CheckCircle; labelKey: string; className: string }> = {
  connected: { icon: CheckCircle, labelKey: 'status.connected', className: 'bg-success/10 text-success' },
  disconnected: { icon: XCircle, labelKey: 'status.disconnected', className: 'bg-muted-foreground/10 text-muted-foreground' },
  error: { icon: AlertCircle, labelKey: 'status.error', className: 'bg-destructive/10 text-destructive' },
  syncing: { icon: RefreshCw, labelKey: 'status.syncing', className: 'bg-info/10 text-info' },
  // The backend reports `unreachable` when the controller stops answering; it
  // was missing here and fell through to an amber "Unknown".
  unreachable: { icon: WifiOff, labelKey: 'status.unreachable', className: 'bg-destructive/10 text-destructive' },
  unknown: { icon: Clock, labelKey: 'status.unknown', className: 'bg-muted-foreground/10 text-muted-foreground' },
};

// ─── Helper components ────────────────────────────────────

function InfoRow({ label, value, copyable = false }: { label: string; value: React.ReactNode; copyable?: boolean }) {
  const { t } = useTranslation('controllers');
  return (
    // The value shrinks and wraps (as in ControllerDetailsSheet): at 390 px a controller id ran 16 px past the edge.
    <div className="flex items-start justify-between gap-4 py-1.5">
      <span className="text-sm text-muted-foreground shrink-0">{label}</span>
      <div className="flex min-w-0 items-center gap-2">
        <span className="min-w-0 text-sm font-medium text-right wrap-anywhere sm:max-w-[280px]">{value}</span>
        {copyable && typeof value === 'string' && (
          <CopyButton
            value={value}
            className="h-6 w-6 shrink-0"
            aria-label={t('ControllerDetailPage.copyValue', { label })}
          />
        )}
      </div>
    </div>
  );
}

function UtilBar({ label, icon: Icon, value, color }: {
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  value: number | null | undefined;
  color: string;
}) {
  const { t } = useTranslation('controllers');
  const pct = value != null ? Math.min(100, Math.max(0, value)) : null;
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs">
        <span className="flex items-center gap-1 text-muted-foreground">
          <Icon className="h-3 w-3" /> {label}
        </span>
        <span className="font-medium">{pct != null ? formatPercent(pct, 0) : t('ControllerDetailPage.common.notAvailable')}</span>
      </div>
      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
        {pct != null && (
          <div className={cn('h-full rounded-full transition-all', color)} style={{ width: `${pct}%` }} />
        )}
      </div>
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────

interface Controller {
  id: string;
  name: string;
  description: string | null;
  controller_type: string;
  host: string;
  port: number;
  status: 'connected' | 'disconnected' | 'error' | 'syncing' | 'unreachable' | 'unknown';
  last_sync: string | null;
  last_error: string | null;
  is_active: boolean;
  use_ssl: boolean;
  verify_ssl: boolean;
  sync_enabled: boolean;
  sync_interval_seconds: number;
  config?: Record<string, unknown>;
  connection_mode?: string;
  site_id: string;
  device_count?: number;
  unknown_device_count?: number;
  created_at: string;
  updated_at: string;
}

export default function ControllerDetailPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('controllers');
  const syncFloor = useSyncFloor('controller');
  const { id, tab } = useParams<{ id: string; tab: string }>();
  const navigate = useNavigate();
  const activeTab = tab && ['overview', 'devices', 'firmware', 'settings'].includes(tab) ? tab : 'overview';
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirmAction = useConfirm();
  const [testResult, setTestResult] = useState<TestConnectionResult | null>(null);
  const [showErrorHistory, setShowErrorHistory] = useState(false);
  const [editSiteMappings, setEditSiteMappings] = useState(false);
  // Saving replaces the whole map, and somebody with access to some sites only is not shown all of it.
  const seesEverySite = useAuthStore((s) => !!(s.user?.is_superuser || s.user?.is_org_admin));
  // The server's own rules (controllers.py); a sync and a test also take controller:update.
  const mayUpdate = useMayWrite('controller:update');
  const mayDelete = useMayWrite('controller:delete');
  const firewallOn = useModuleStore((s) => s.enabledModules.includes('firewall'));

  const controllerId = id;

  // Fetch controller
  const { data: controllerRes, isLoading, isError, error: controllerLoadError, refetch: refetchController, dataUpdatedAt: controllerUpdatedAt } = useQuery({
    queryKey: ['controller', controllerId],
    queryFn: () => controllersApi.getById(controllerId!),
    enabled: !!controllerId,
    // A sync runs in the background: without this the page kept the status and the last sync from before it.
    refetchInterval: pollUntilFinal(30_000),
  });
  const controller = controllerRes?.data as Controller | undefined;
  usePageSite(controller?.site_id);
  // A gateway's own row here has the gateway's id. A firewall that was added as a controller has no page under Firewall.
  const isFirewall = ['opnsense', 'pfsense', 'mikrotik', 'openwrt'].includes(controller?.controller_type ?? '');
  const mayReadGateways = useMayRead('firewall.view');
  const { data: gateway } = useQuery({
    queryKey: ['gateways', controllerId],
    queryFn: () => gatewayApi.getById(controllerId!),
    enabled: isFirewall && firewallOn && mayReadGateways,
  });

  // Fetch metadata
  const metaRead = useQuery({
    queryKey: ['controller-metadata', controllerId],
    queryFn: async () => {
      const response = await controllersApi.getMetadata(controllerId!);
      return response.data as ControllerMetadata;
    },
    enabled: !!controllerId,
    staleTime: 30000,
    refetchInterval: pollUntilFinal(30_000),
  });
  const { data: meta, isLoading: metaLoading, isError: metaError } = metaRead;

  // The mapping holds the id of the FreeSDN site: the list names it, as the dialog does.
  const { data: siteNames } = useQuery({
    queryKey: ['sites', 'selector'],
    queryFn: everySite,
    enabled: activeTab === 'settings' && Object.keys(meta?.site_mappings ?? {}).length > 0,
    staleTime: 60_000,
  });

  // Mutations
  const syncMutation = useMutation({
    mutationFn: (cId: string) => controllersApi.sync(cId),
    onSuccess: () => {
      toast({ title: t('ControllersPage.toast.syncStarted.title'), description: t('ControllersPage.toast.syncStarted.description') });
      queryClient.invalidateQueries({ queryKey: ['controller', controllerId] });
      queryClient.invalidateQueries({ queryKey: ['controller-metadata', controllerId] });
    },
    onError: (err) => {
      toast({ title: t('ControllerDetailPage.toast.syncFailed.title'), description: getApiErrorMessage(err, t('ControllerDetailPage.toast.syncFailed.description')), variant: 'destructive' });
    },
  });

  const testMutation = useMutation({
    mutationFn: async (cId: string) => {
      const response = await controllersApi.test(cId);
      return response.data;
    },
    onSuccess: (data) => setTestResult(data),
    onError: (err: Error) => {
      const axiosErr = err as unknown as import('axios').AxiosError<{ detail?: string }>;
      setTestResult({
        success: false,
        message: t('ControllerDetailPage.test.failedMessage'),
        error: getApiErrorMessage(axiosErr),
      });
    },
    // The server keeps the outcome as the controller's status and last error.
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['controller', controllerId] });
      queryClient.invalidateQueries({ queryKey: ['controllers'] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (cId: string) => controllersApi.delete(cId),
    onSuccess: () => {
      // The list it returns to is cached for 5 minutes; without this it still showed the deleted controller.
      forgetControllerLists(queryClient);
      navigate('/controllers');
    },
    onError: (err) => {
      toast({ title: t('ControllerDetailPage.toast.deleteFailed.title'), description: getApiErrorMessage(err, t('ControllerDetailPage.toast.deleteFailed.description')), variant: 'destructive' });
    },
  });

  // ─── Loading / Error states ─────────────────────────────

  if (isLoading) {
    return (
      <div className="p-6 space-y-6">
        <Skeleton className="h-8 w-48" />
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-24" />)}
        </div>
        <Skeleton className="h-[400px]" />
      </div>
    );
  }

  // Only a 404 means it does not exist; any other failure is a load error with a retry.
  if (isError && !controller && !isNotFoundError(controllerLoadError)) {
    return <ErrorState error={controllerLoadError} onRetry={() => void refetchController()} back={{ label: t('ControllerDetailPage.error.backToControllers'), to: '/controllers' }} />;
  }

  // A refresh that failed keeps the page, with a note; only a 404 says that it is gone.
  if (!controller || isNotFoundError(controllerLoadError)) {
    return (
      <div className="p-6 flex flex-col items-center justify-center h-[60vh] space-y-4">
        <AlertCircle className="h-12 w-12 text-destructive" />
        <h1 className="text-lg font-semibold">{t('ControllerDetailPage.error.notFound')}</h1>
        <Button asChild variant="outline"><Link to="/controllers">
          <ArrowLeft className="mr-2 h-4 w-4" /> {t('ControllerDetailPage.error.backToControllers')}
        </Link></Button>
      </div>
    );
  }

  const statusConfig = STATUS_CONFIG[controller.status] || STATUS_CONFIG.unknown;
  const StatusIcon = statusConfig.icon;
  const controllerUrl = hostUrl(controller.use_ssl ? 'https' : 'http', controller.host, controller.port) ?? '';
  const runtime = meta?.runtime_status || {};
  const dc = meta?.device_counts;
  // The metadata's `offline` is total minus online; how many of those nobody has asked yet comes with the controller.
  const { notOnline, unknown } = deviceCounts({
    device_count: dc?.total ?? 0, online_device_count: dc?.online ?? 0, unknown_device_count: controller.unknown_device_count,
  });
  const split = t('ControllersPage.onlineSplit', { online: dc?.online ?? 0, notOnline })
    + (unknown > 0 ? `, ${t('ControllersPage.unknownDevices', { count: unknown })}` : '');
  const poe = meta?.poe_budget;
  // No bar without a total: an empty green one said that nothing is drawn.
  const share = poe?.total_consumed_watts != null && poe.total_budget_watts ? poe.total_consumed_watts / poe.total_budget_watts : null;
  const fw = meta?.firmware;
  const fwStates = (fw?.devices ?? []).map((d) => firmwareState(d, controller.controller_type));
  const fwCurrent = fwStates.filter((s) => s === 'current').length;
  const fwUnknown = fwStates.filter((s) => s === 'unknown').length;
  const sync = meta?.sync;
  const pbxPair = isPbxPair(controller);
  // A gateway is itself the device: its page is under Firewall, and a sync finds nothing more behind it. "No devices
  // discovered yet · Run a sync" stayed on the page after every sync, and on the entry of a PBX that nothing syncs.
  const noDevices = pbxPair ? 'pbx' : gateway ? 'firewall' : controller.last_sync ? 'afterSync' : null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Server}
        title={controller.name}
        description={`${typeLabel(controller.controller_type)} · ${hostPort(controller.host, controller.port)}${runtime.version ? ` · v${runtime.version}` : ''}`}
        breadcrumbs={
          <Link to="/controllers" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            <ArrowLeft className="h-3.5 w-3.5" />
            {t('ControllerDetailPage.error.backToControllers')}
          </Link>
        }
        actions={
          <>
            <Badge className={cn('gap-1', statusConfig.className)}>
              <StatusIcon className={cn('h-3 w-3', controller.status === 'syncing' && 'animate-spin')} />
              {t(`ControllerDetailPage.${statusConfig.labelKey}`)}
            </Badge>
            {!pbxPair && <>
            <Button
              variant="outline"
              onClick={() => { syncMutation.mutate(controller.id); }}
              disabled={!mayUpdate || syncMutation.isPending}
            >
              {syncMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="mr-2 h-4 w-4" />
              )}
              {t('ControllerDetailPage.actions.syncNow')}
            </Button>
            <Button
              variant="outline"
              onClick={() => { setTestResult(null); testMutation.mutate(controller.id); }}
              disabled={!mayUpdate || testMutation.isPending}
            >
              {testMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <TestTube className="mr-2 h-4 w-4" />
              )}
              {t('ControllerDetailPage.actions.testConnection')}
            </Button>
            </>}
            {/* The UniFi page (15 tabs) is a route of the firewall module; this is the only way to it. */}
            {controller.controller_type === 'unifi' && firewallOn && (
              <Button variant="outline" asChild>
                <Link to={`/firewall/unifi/${controller.id}`}>
                  <Settings2 className="mr-2 h-4 w-4" />
                  {t('ControllerDetailPage.actions.openUnifiPage')}
                </Link>
              </Button>
            )}
            <Button variant="outline" size="icon" asChild>
              <a
                href={controllerUrl}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={`${t('ControllerDetailPage.actions.openWebUi')} ${t('common:opensInNewTab')}`}
              >
                <ExternalLink className="h-4 w-4" />
              </a>
            </Button>
          </>
        }
      />
      <StaleReadBanner show={isError} updatedAt={controllerUpdatedAt} onRetry={() => void refetchController()} />
      <StaleReadBanner show={!isError && metaError && !!meta} updatedAt={metaRead.dataUpdatedAt} onRetry={() => void metaRead.refetch()} />

      <ViewOnlyNote show={!mayUpdate && !mayDelete} />
      {pbxPair && <p className="text-sm text-muted-foreground">{t('ControllerDetailPage.pbxPair')}</p>}
      {!pbxPair && !controller.sync_enabled && <p className="text-sm text-muted-foreground">{t('ControllerDetailPage.autoSyncOff')}</p>}

      {/* Test Result Banner */}
      {testResult && (
        <div role={testResult.success ? 'status' : 'alert'} aria-label={t('ControllerDetailPage.test.label')} className={cn(
          'rounded-lg border p-4 text-sm',
          testResult.success ? 'bg-success/10 border-success/20' : 'bg-destructive/10 border-destructive/20',
        )}>
          <div className="flex items-center gap-2 font-medium">
            {testResult.success ? (
              <>
                <CheckCircle className="h-4 w-4 text-success" />
                <span className="text-success">{t('ControllerDetailPage.test.successful')}</span>
              </>
            ) : (
              <>
                <AlertCircle className="h-4 w-4 text-destructive" />
                <span className="text-destructive">{t('ControllerDetailPage.test.failed')}</span>
              </>
            )}
            {testResult.success && testResult.details && (
              <div className="ml-4 flex gap-4 text-xs text-muted-foreground">
                {testResult.details.latency_ms != null && (
                  <span className="flex items-center gap-1"><Zap className="h-3 w-3" /> {formatUnit(testResult.details.latency_ms, 'millisecond')}</span>
                )}
                {testResult.details.controller_version && (
                  <span>{t('ControllerDetailPage.test.version', { version: testResult.details.controller_version })}</span>
                )}
              </div>
            )}
          </div>
          {!testResult.success && testResult.error && (
            <p className="mt-1 text-xs text-destructive/80">{connectionReason(t, testResult.error, controller.controller_type)}</p>
          )}
        </div>
      )}

      {/* Stat Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2"><Activity className="h-4 w-4" /> {t('ControllerDetailPage.stats.devices')}</CardDescription>
          </CardHeader>
          <CardContent>
            {metaLoading ? <Skeleton className="h-8 w-20" /> : (
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className="text-2xl font-bold">{dc?.total ?? controller.device_count ?? '-'}</span>
                {/* In words: "33 / 2" told its meaning by colour alone. */}
                {dc && <span className="text-sm text-muted-foreground">{keepPhrases(split)}</span>}
              </div>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2"><Network className="h-4 w-4" /> {t('ControllerDetailPage.stats.clients')}</CardDescription>
          </CardHeader>
          <CardContent>
            {metaLoading ? <Skeleton className="h-8 w-20" /> : (
              <span className={cn('text-2xl font-bold', meta?.client_count == null && 'text-muted-foreground')}>{meta?.client_count ?? '-'}</span>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2"><Plug className="h-4 w-4" /> {t('ControllerDetailPage.stats.poePower')}</CardDescription>
          </CardHeader>
          <CardContent>
            {metaLoading ? <Skeleton className="h-8 w-20" /> : poe && poe.switches_with_poe > 0 ? (
              <div>
                <span className="text-2xl font-bold">{formatWatts(poe.total_consumed_watts)}</span>
                <span className="text-sm text-muted-foreground ml-1">{t('ControllerDetailPage.stats.ofBudget', { budget: formatWatts(poe.total_budget_watts) })}</span>
              </div>
            ) : (
              <span className="text-2xl font-bold text-muted-foreground">{t('ControllerDetailPage.common.notAvailable')}</span>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2"><Shield className="h-4 w-4" /> {t('ControllerDetailPage.stats.firmware')}</CardDescription>
          </CardHeader>
          <CardContent>
            {metaLoading ? <Skeleton className="h-8 w-20" /> : fwStates.length > 0 && fwUnknown === fwStates.length ? (
              <span className="text-2xl font-bold text-muted-foreground">{t('ControllerDetailPage.status.unknown')}</span>
            ) : fw && fwStates.length > 0 ? (
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className="text-2xl font-bold">{fwCurrent}/{fwStates.length}</span>
                <span className="text-sm text-muted-foreground">{t('ControllerDetailPage.stats.upToDate')}</span>
              </div>
            ) : (
              <span className="text-2xl font-bold text-muted-foreground">{t('ControllerDetailPage.common.notAvailable')}</span>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={(v) => navigate(`/controllers/${id}/${v}`, { replace: true })} className="space-y-4">
        <TabsList>
          <TabsTrigger value="overview">{t('ControllerDetailPage.tabs.overview')}</TabsTrigger>
          <TabsTrigger value="devices">{t('ControllerDetailPage.tabs.devices')}</TabsTrigger>
          <TabsTrigger value="firmware">{t('ControllerDetailPage.tabs.firmware')}</TabsTrigger>
          <TabsTrigger value="settings">{t('ControllerDetailPage.tabs.settings')}</TabsTrigger>
        </TabsList>

        {/* ── Overview Tab ── */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Controller Health; nobody asks the entry of a PBX, so there is nothing to say about it. */}
            {!pbxPair && <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('ControllerDetailPage.health.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {metaLoading ? <Skeleton className="h-20 w-full" /> : metaError && !meta ? (
                  <ReadProblem read={metaRead} message={t('ControllerDetailPage.health.loadError')} />
                ) : (runtime.cpu_util != null || runtime.mem_util != null || runtime.uptime != null) ? (
                  <>
                    {/* An OC300 on 6.3 gives its uptime and no CPU or memory figures. */}
                    {(runtime.cpu_util != null || runtime.mem_util != null) && (
                      <>
                        <UtilBar label={t('ControllerDetailPage.health.cpu')} icon={Cpu} value={runtime.cpu_util}
                          color={runtime.cpu_util && runtime.cpu_util > 80 ? 'bg-destructive' : 'bg-success'} />
                        <UtilBar label={t('ControllerDetailPage.health.memory')} icon={MemoryStick} value={runtime.mem_util}
                          color={runtime.mem_util && runtime.mem_util > 80 ? 'bg-destructive' : 'bg-info'} />
                      </>
                    )}
                    {runtime.disk_util != null && (
                      <UtilBar label={t('ControllerDetailPage.health.disk')} icon={HardDrive} value={runtime.disk_util}
                        color={runtime.disk_util > 90 ? 'bg-destructive' : 'bg-info'} />
                    )}
                    {runtime.uptime != null && (
                      <div className="flex items-center justify-between text-sm pt-2 border-t">
                        <span className="text-muted-foreground flex items-center gap-1"><Clock className="h-3.5 w-3.5" /> {t('ControllerDetailPage.health.uptime')}</span>
                        <span className="font-medium">{formatUptime(runtime.uptime)}</span>
                      </div>
                    )}
                  </>
                ) : (
                  <p className="text-sm text-muted-foreground">{t('ControllerDetailPage.health.unavailable')}</p>
                )}
              </CardContent>
            </Card>}

            {/* Device Breakdown */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('ControllerDetailPage.breakdown.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {metaLoading ? <Skeleton className="h-20 w-full" /> : metaError && !meta ? (
                  <ReadProblem read={metaRead} message={t('ControllerDetailPage.devices.loadError')} />
                ) : dc ? (
                  <>
                    <div className={cn('grid grid-cols-1 sm:grid-cols-2 gap-3', unknown > 0 ? 'md:grid-cols-4' : 'md:grid-cols-3')}>
                      <div className="rounded-lg border p-3 text-center">
                        <div className="text-2xl font-bold">{formatCount(dc.total)}</div>
                        <div className="text-xs text-muted-foreground">{t('ControllerDetailPage.breakdown.total')}</div>
                      </div>
                      <div className="rounded-lg border p-3 text-center">
                        <div className="text-2xl font-bold text-success">{dc.online}</div>
                        <div className="text-xs text-muted-foreground">{t('ControllerDetailPage.breakdown.online')}</div>
                      </div>
                      <div className="rounded-lg border p-3 text-center">
                        <div className={cn('text-2xl font-bold', notOnline > 0 ? 'text-warning' : 'text-muted-foreground')}>{notOnline}</div>
                        <div className="text-xs text-muted-foreground">{t('ControllerDetailPage.breakdown.notOnline')}</div>
                      </div>
                      {unknown > 0 && (
                        <div className="rounded-lg border p-3 text-center">
                          <div className="text-2xl font-bold text-muted-foreground">{unknown}</div>
                          <div className="text-xs text-muted-foreground">{t('ControllerDetailPage.breakdown.unknown')}</div>
                        </div>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {dc.switches > 0 && <Badge variant="outline" className="gap-1.5"><Router className="h-3 w-3" /> {t('ControllerDetailPage.breakdown.switches', { count: dc.switches })}</Badge>}
                      {dc.access_points > 0 && <Badge variant="outline" className="gap-1.5"><Wifi className="h-3 w-3" /> {t('ControllerDetailPage.breakdown.accessPoints', { count: dc.access_points })}</Badge>}
                      {dc.gateways > 0 && <Badge variant="outline" className="gap-1.5"><Server className="h-3 w-3" /> {t('ControllerDetailPage.breakdown.gateways', { count: dc.gateways })}</Badge>}
                      {meta?.client_count != null && meta.client_count > 0 && (
                        <Badge variant="secondary" className="gap-1.5">{t('ControllerDetailPage.breakdown.clients', { count: meta.client_count })}</Badge>
                      )}
                    </div>
                  </>
                ) : null}
              </CardContent>
            </Card>

            {/* PoE Budget */}
            {poe && poe.switches_with_poe > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2"><Plug className="h-4 w-4" /> {t('ControllerDetailPage.poe.title')}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex justify-between gap-2 text-sm">
                    <span className="text-muted-foreground">{t('ControllerDetailPage.poe.consumedBudget')}</span>
                    <span className="font-medium">{formatWatts(poe.total_consumed_watts)} / {formatWatts(poe.total_budget_watts)}</span>
                  </div>
                  {share != null && (
                    <div className="h-3 rounded-full bg-muted overflow-hidden">
                      <div
                        className={cn(
                          'h-full rounded-full transition-all',
                          share > 0.85
                            ? 'bg-destructive' : 'bg-success'
                        )}
                        style={{ width: `${Math.min(100, share * 100)}%` }}
                      />
                    </div>
                  )}
                  <div className="text-sm text-muted-foreground">
                    {poe.total_remaining_watts == null ? t('common:ControllerDetailsSheet.poe.noTotal') : poe.switches_with_poe === 1
                      ? t('ControllerDetailPage.poe.remainingOne', { watts: formatWatts(poe.total_remaining_watts) })
                      : t('ControllerDetailPage.poe.remainingOther', { watts: formatWatts(poe.total_remaining_watts), count: poe.switches_with_poe })}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Sync Status; nothing syncs the entry of a PBX, so "Auto-sync: Enabled" was not true. */}
            {!pbxPair && <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('ControllerDetailPage.sync.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                <InfoRow label={t('ControllerDetailPage.sync.autoSync')} value={
                  <span className="flex items-center gap-1">
                    {controller.sync_enabled
                      ? <><ToggleRight className="h-4 w-4 text-success" /> {t('ControllerDetailPage.sync.enabled')}</>
                      : <><ToggleLeft className="h-4 w-4 text-muted-foreground" /> {t('ControllerDetailPage.sync.disabled')}</>}
                  </span>
                } />
                <InfoRow
                  label={t('ControllerDetailPage.sync.interval')}
                  value={controller.sync_interval_seconds ? syncIntervalText(controller.sync_interval_seconds, 'controller', t, syncFloor) : '-'}
                />
                <InfoRow label={t('ControllerDetailPage.sync.lastSync')} value={
                  <span title={controller.last_sync ? formatDateTime(new Date(controller.last_sync)) : undefined}>
                    {formatRelativeTime(controller.last_sync)}
                  </span>
                } />
                {sync?.last_sync_duration_seconds != null && (
                  <InfoRow label={t('ControllerDetailPage.sync.duration')} value={formatUnit(sync.last_sync_duration_seconds, 'second', 1)} />
                )}
                {controller.last_error && (
                  // A connected controller answers; its last sync did not read everything.
                  <div className={cn('mt-2 rounded-md p-2.5 text-xs', controller.status === 'connected' ? 'bg-warning/10 text-warning' : 'bg-destructive/10 text-destructive')}>
                    {connectionReason(t, controller.last_error, controller.controller_type)}
                  </div>
                )}
                {sync && sync.error_history.length > 0 && (
                  <div className="mt-2">
                    <button
                      aria-expanded={showErrorHistory}
                      className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
                      onClick={() => setShowErrorHistory(!showErrorHistory)}
                    >
                      {showErrorHistory ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                      {t('ControllerDetailPage.sync.errorHistory', { count: sync.error_history.length })}
                    </button>
                    {showErrorHistory && (
                      <div className="mt-1 space-y-1 max-h-48 overflow-y-auto">
                        {sync.error_history.map((e: { timestamp: string; error: string }, i: number) => (
                          <div key={i} className="text-xs py-1 border-t">
                            <span className="text-muted-foreground">{formatRelativeTime(e.timestamp)}: </span>
                            <span className="text-destructive/80">{e.error}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>}
          </div>
        </TabsContent>

        {/* ── Devices Tab ── */}
        <TabsContent value="devices" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{meta
                ? t('ControllerDetailPage.devices.title', { count: dc?.total ?? meta.devices.length })
                : t('ControllerDetailPage.tabs.devices')}</CardTitle>
              <CardDescription>{t('ControllerDetailPage.devices.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {metaLoading ? (
                <div className="space-y-2">{Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-12" />)}</div>
              ) : metaError && !meta ? (
                <ReadProblem read={metaRead} message={t('ControllerDetailPage.devices.loadError')} />
              ) : meta && meta.devices.length > 0 ? (
                <>
                {/* The server sends the first 50. */}
                <ListCapNote shown={meta.devices.length} total={dc?.total} className="mb-3" />
                <div className="overflow-x-auto rounded-lg border">
                  <div role="table" aria-label={t('ControllerDetailPage.tabs.devices')} className="min-w-[800px] divide-y">
                  {/* Header */}
                  <div role="row" className="grid grid-cols-12 gap-2 px-4 py-2 text-xs font-medium text-muted-foreground bg-muted/50">
                    <div role="columnheader" className="col-span-3">{t('ControllerDetailPage.devices.columns.device')}</div>
                    <div role="columnheader" className="col-span-1">{t('ControllerDetailPage.devices.columns.type')}</div>
                    <div role="columnheader" className="col-span-2">{t('ControllerDetailPage.devices.columns.model')}</div>
                    <div role="columnheader" className="col-span-2">{t('ControllerDetailPage.devices.columns.ipAddress')}</div>
                    <div role="columnheader" className="col-span-1">{t('ControllerDetailPage.devices.columns.cpu')}</div>
                    <div role="columnheader" className="col-span-1">{t('ControllerDetailPage.devices.columns.memory')}</div>
                    <div role="columnheader" className="col-span-1">{t('ControllerDetailPage.devices.columns.uptime')}</div>
                    <div role="columnheader" className="col-span-1 text-right">{t('ControllerDetailPage.devices.columns.status')}</div>
                  </div>
                  {meta.devices.map(d => (
                    <div
                      key={d.id}
                      className={cn('grid grid-cols-12 gap-2 px-4 py-2.5 text-sm items-center hover:bg-muted/30 cursor-pointer transition-colors', PRESSABLE_FOCUS)}
                      {...opensPage(`/devices/${d.id}`, navigate, { role: null, label: d.name })}
                      role="row"
                    >
                      <div role="cell" className="col-span-3 flex items-center gap-2 min-w-0">
                        {d.type === 'switch' && <Router className="h-4 w-4 text-muted-foreground shrink-0" />}
                        {d.type === 'access_point' && <Wifi className="h-4 w-4 text-muted-foreground shrink-0" />}
                        {(d.type === 'router' || d.type === 'gateway') && <Server className="h-4 w-4 text-muted-foreground shrink-0" />}
                        <div className="min-w-0">
                          <div title={d.name} className="font-medium truncate">{d.name}</div>
                          <div className="text-xs text-muted-foreground font-mono">{d.mac}</div>
                        </div>
                      </div>
                      <div role="cell" className="col-span-1">
                        <Badge variant="outline" className="text-xs">{d.type ? typeLabel(d.type) : null}</Badge>
                      </div>
                      <div role="cell" title={d.model ?? undefined} className="col-span-2 text-xs text-muted-foreground truncate">{d.model}</div>
                      <div role="cell" className="col-span-2 text-xs font-mono">{d.ip || '-'}</div>
                      <div role="cell" className="col-span-1 text-xs">{formatPercent(runningFigure(d, d.cpu_usage))}</div>
                      <div role="cell" className="col-span-1 text-xs">{formatPercent(runningFigure(d, d.memory_usage))}</div>
                      <div role="cell" className="col-span-1 text-xs">{runningFigure(d, d.uptime) ? formatUptime(d.uptime) : '-'}</div>
                      <div role="cell" className="col-span-1 flex justify-end">
                        <div className={cn(
                          'flex items-center gap-1.5 text-xs',
                          STATUS_TONE_TEXT[statusTone(d.status)],
                        )}>
                          <div className={cn('h-2 w-2 rounded-full', STATUS_TONE_DOT[statusTone(d.status)])} />
                          {statusText(t, d.status)}
                        </div>
                      </div>
                    </div>
                  ))}
                  </div>
                </div>
                </>
              ) : (
                <EmptyState
                  icon={Search}
                  title={t(noDevices ? 'ControllerDetailPage.devices.empty.none' : 'ControllerDetailPage.devices.empty.title')}
                  description={t(`ControllerDetailPage.devices.empty.${noDevices ?? 'description'}`)}
                  action={gateway ? {
                    label: t('ControllerDetailPage.devices.empty.openGateway'),
                    onClick: () => navigate(`/firewall/gateways/${controller.id}`),
                  } : mayUpdate && !pbxPair ? {
                    label: t('ControllerDetailPage.devices.empty.action'),
                    onClick: () => syncMutation.mutate(controller.id),
                    icon: RefreshCw,
                  } : undefined}
                />
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── Firmware Tab ── */}
        <TabsContent value="firmware" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t('ControllerDetailPage.firmware.title')}</CardTitle>
              <CardDescription>{t('ControllerDetailPage.firmware.description')}</CardDescription>
            </CardHeader>
            <CardContent>
              {metaLoading ? (
                <div className="space-y-2">{Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-10" />)}</div>
              ) : metaError && !meta ? (
                <ReadProblem read={metaRead} message={t('ControllerDetailPage.devices.loadError')} />
              ) : fw && fw.devices.length > 0 ? (
                <>
                  <div className="flex flex-wrap gap-4 mb-4">
                    {fwCurrent > 0 && (
                      <Badge variant="outline" className="text-success border-success/30 gap-1">
                        <CheckCircle className="h-3 w-3" /> {t('ControllerDetailPage.firmware.upToDateCount', { count: fwCurrent })}
                      </Badge>
                    )}
                    {fwUnknown > 0 && (
                      <Badge variant="outline" className="text-muted-foreground gap-1">
                        <Clock className="h-3 w-3" /> {t('ControllerDetailPage.firmware.unknownCount', { count: fwUnknown })}
                      </Badge>
                    )}
                    {fw.needs_upgrade > 0 && (
                      <Badge variant="outline" className="text-warning border-warning/30 gap-1">
                        <AlertCircle className="h-3 w-3" /> {fw.needs_upgrade === 1
                          ? t('ControllerDetailPage.firmware.needsUpgradeOne', { count: fw.needs_upgrade })
                          : t('ControllerDetailPage.firmware.needsUpgradeOther', { count: fw.needs_upgrade })}
                      </Badge>
                    )}
                  </div>
                  <div className="overflow-x-auto rounded-lg border">
                    <div role="table" aria-label={t('ControllerDetailPage.firmware.title')} className="min-w-[700px] divide-y">
                    <div role="row" className="grid grid-cols-12 gap-2 px-4 py-2 text-xs font-medium text-muted-foreground bg-muted/50">
                      <div role="columnheader" className="col-span-4">{t('ControllerDetailPage.firmware.columns.device')}</div>
                      <div role="columnheader" className="col-span-4">{t('ControllerDetailPage.firmware.columns.currentVersion')}</div>
                      <div role="columnheader" className="col-span-3">{t('ControllerDetailPage.firmware.columns.latestVersion')}</div>
                      <div role="columnheader" className="col-span-1 text-right">{t('ControllerDetailPage.firmware.columns.status')}</div>
                    </div>
                    {fw.devices.map((d, i) => (
                      <div key={d.mac} role="row" className="grid grid-cols-12 gap-2 px-4 py-2.5 text-sm items-center">
                        <div role="cell" className="col-span-4">
                          <div className="font-medium">{d.name}</div>
                          <div className="text-xs text-muted-foreground font-mono">{d.mac}</div>
                        </div>
                        <div role="cell" className="col-span-4 text-xs font-mono text-muted-foreground">{d.current || '-'}</div>
                        <div role="cell" className="col-span-3 text-xs font-mono">{d.latest || <span className="text-muted-foreground">-</span>}</div>
                        <div role="cell" className="col-span-1 flex justify-end">
                          {fwStates[i] === 'upgrade' ? (
                            <Badge variant="outline" className="text-xs text-warning border-warning/30">{t('ControllerDetailPage.firmware.badge.upgrade')}</Badge>
                          ) : fwStates[i] === 'unknown' ? (
                            <Badge variant="outline" className="text-xs text-muted-foreground">{t('ControllerDetailPage.status.unknown')}</Badge>
                          ) : (
                            <Badge variant="outline" className="text-xs text-success border-success/30">{t('ControllerDetailPage.firmware.badge.current')}</Badge>
                          )}
                        </div>
                      </div>
                    ))}
                    </div>
                  </div>
                </>
              ) : (
                <p className="text-sm text-muted-foreground text-center py-8">{t(noDevices ? 'ControllerDetailPage.firmware.emptyNone' : 'ControllerDetailPage.firmware.empty')}</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── Settings Tab ── */}
        <TabsContent value="settings" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('ControllerDetailPage.connection.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1">
                <InfoRow label={t('ControllerDetailPage.connection.host')} value={controller.host} copyable />
                <InfoRow label={t('ControllerDetailPage.connection.port')} value={controller.port ? String(controller.port) : '-'} />
                <InfoRow label={t('ControllerDetailPage.connection.ssl')} value={controller.use_ssl ? t('ControllerDetailPage.common.enabled') : t('ControllerDetailPage.common.disabled')} />
                <InfoRow label={t('ControllerDetailPage.connection.verifyCertificate')} value={controller.verify_ssl ? t('ControllerDetailPage.common.yes') : t('ControllerDetailPage.common.no')} />
                <InfoRow label={t('ControllerDetailPage.connection.connectionMode')} value={t(`common:AddControllerModal.connectionMode.${controller.connection_mode === 'cloud' ? 'cloud' : 'local'}`)} />
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t('ControllerDetailPage.metadata.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1">
                <InfoRow label={t('ControllerDetailPage.metadata.controllerId')} value={controller.id} copyable />
                <InfoRow label={t('ControllerDetailPage.metadata.type')} value={typeLabel(controller.controller_type)} />
                <InfoRow label={t('ControllerDetailPage.metadata.active')} value={controller.is_active ? t('ControllerDetailPage.common.yes') : t('ControllerDetailPage.common.no')} />
                <InfoRow label={t('ControllerDetailPage.metadata.created')} value={controller.created_at ? formatDateTime(new Date(controller.created_at)) : '-'} />
                <InfoRow label={t('ControllerDetailPage.metadata.updated')} value={controller.updated_at ? formatDateTime(new Date(controller.updated_at)) : '-'} />
              </CardContent>
            </Card>

            {/* Only an Omada controller maps its sites; the server answers 501 for any other type. */}
            {(controller.controller_type === 'omada' || Object.keys(meta?.site_mappings ?? {}).length > 0) && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t('ControllerDetailPage.siteMappings.title')}</CardTitle>
                  <CardDescription>{t('ControllerDetailPage.siteMappings.description')}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-1">
                    {Object.entries(meta?.site_mappings ?? {}).map(([k, v]) => {
                      const name = siteNames?.items.find((site) => site.id === v)?.name;
                      return <InfoRow key={k} label={k} value={name ?? v} copyable={!name} />;
                    })}
                    {/* "None" only after a read that says so. */}
                    {!metaLoading && Object.keys(meta?.site_mappings ?? {}).length === 0 && (
                      <p className="text-sm text-muted-foreground">
                        {metaError || !meta?.site_mappings
                          ? t('ControllerDetailPage.siteMappings.unread')
                          : t('ControllerDetailPage.siteMappings.none')}
                      </p>
                    )}
                  </div>
                  {controller.controller_type === 'omada' && (
                    <DisabledReason reason={seesEverySite ? undefined : t('ControllerDetailPage.siteMappings.adminOnly')}>
                      <Button variant="outline" size="sm" disabled={!seesEverySite} onClick={() => setEditSiteMappings(true)}>
                        {t('ControllerDetailPage.siteMappings.edit')}
                      </Button>
                    </DisabledReason>
                  )}
                  <SiteMappingDialog
                    controllerId={controller.id}
                    open={editSiteMappings}
                    onOpenChange={setEditSiteMappings}
                  />
                </CardContent>
              </Card>
            )}

            <Card className="border-destructive/20">
              <CardHeader>
                <CardTitle className="text-base text-destructive">{t('ControllerDetailPage.dangerZone.title')}</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  {t('ControllerDetailPage.dangerZone.description')}
                </p>
                <DisabledReason reason={mayDelete ? undefined : t('ControllerDetailPage.dangerZone.needsDelete')}>
                  <Button
                    variant="destructive"
                    onClick={async () => {
                      const ok = await confirmAction({
                        title: t('ControllerDetailPage.dangerZone.confirmTitle', { name: controller.name }),
                        // The device count comes from the controller metadata. When it is
                        // missing (or zero), do not print "0 devices" as if it were known.
                        description: dc?.total
                          ? t('ControllerDetailPage.dangerZone.confirmBody', { count: dc.total })
                          : t('ControllerDetailPage.dangerZone.confirmBodyNoCount'),
                        items: [controller.name],
                        confirmLabel: t('ControllerDetailPage.dangerZone.delete'),
                        destructive: true,
                      });
                      if (!ok) return;
                      deleteMutation.mutate(controller.id);
                    }}
                    disabled={!mayDelete || deleteMutation.isPending}
                  >
                    {deleteMutation.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Trash2 className="mr-2 h-4 w-4" />}
                    {t('ControllerDetailPage.dangerZone.delete')}
                  </Button>
                </DisabledReason>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
