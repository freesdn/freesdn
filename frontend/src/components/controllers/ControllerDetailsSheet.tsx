// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Controller Details Sheet
 *
 * Enterprise-grade slide-out panel showing detailed controller information
 * with device breakdown, PoE budget, firmware status, and controller health.
 */

import { hostUrl } from '@/lib/hostUrl';
import { connectionReason } from '@/lib/connectionReason';
import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Server,
  Clock,
  RefreshCw,
  Settings,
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
} from 'lucide-react';
import { ReadProblem } from '@/components/ui/empty-state';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import { useTranslation } from 'react-i18next';
import { controllersApi, type TestConnectionResult, type ControllerMetadata } from '@/lib/api';
import { cn, formatRelativeTime, formatUptime, formatWatts } from '@/lib/utils';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatCount, formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { statusText, statusTone, STATUS_TONE_DOT } from '@/lib/statusText';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { firmwareState } from './firmwareState';
import { useSyncFloor } from '@/hooks/useSyncFloor';
import { syncIntervalText } from '@/lib/syncFloor';

interface Controller {
  id: string;
  name: string;
  description: string | null;
  controller_type: string;
  host: string;
  port: number;
  status: 'connected' | 'disconnected' | 'error' | 'syncing' | 'unknown';
  last_sync: string | null;
  last_error: string | null;
  is_active: boolean;
  use_ssl: boolean;
  verify_ssl: boolean;
  sync_enabled: boolean;
  sync_interval_seconds: number;
  site_id: string;
  device_count?: number;
  created_at: string;
  updated_at: string;
}

interface ControllerDetailsSheetProps {
  controller: Controller | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onEdit?: () => void;
  onSync?: () => void;
}

const TYPE_LABELS: Record<string, string> = {
  omada: 'TP-Link Omada',
  unifi: 'Ubiquiti UniFi',
  meraki: 'Cisco Meraki',
  opnsense: 'OPNsense',
  hikvision: 'HikVision',
  axis: 'Axis',
  generic_onvif: 'ONVIF',
  generic_snmp: 'SNMP',
};

const STATUS_CONFIG = {
  connected: {
    icon: CheckCircle,
    labelKey: 'status.connected',
    className: 'bg-success/10 text-success',
  },
  disconnected: {
    icon: XCircle,
    labelKey: 'status.disconnected',
    className: 'bg-muted-foreground/10 text-muted-foreground',
  },
  error: {
    icon: AlertCircle,
    labelKey: 'status.error',
    className: 'bg-destructive/10 text-destructive',
  },
  syncing: {
    icon: RefreshCw,
    labelKey: 'status.syncing',
    className: 'bg-info/10 text-info',
  },
  unknown: {
    icon: Clock,
    labelKey: 'status.unknown',
    className: 'bg-warning/10 text-warning',
  },
};

function InfoRow({ label, value, copyable = false }: { label: string; value: React.ReactNode; copyable?: boolean }) {
  const { t } = useTranslation('common');

  return (
    <div className="flex items-start justify-between gap-4 py-1.5">
      <span className="text-sm text-muted-foreground shrink-0">{label}</span>
      <div className="flex min-w-0 items-center gap-2">
        <span className="min-w-0 text-sm font-medium text-right wrap-anywhere">{value}</span>
        {copyable && typeof value === 'string' && (
          <CopyButton
            value={value}
            className="h-6 w-6"
            aria-label={t('ControllerDetailsSheet.copyValue', { label })}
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
  const { t } = useTranslation('common');
  const pct = value != null ? Math.min(100, Math.max(0, value)) : null;
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs">
        <span className="flex items-center gap-1 text-muted-foreground">
          <Icon className="h-3 w-3" /> {label}
        </span>
        <span className="font-medium">{pct != null ? `${pct.toFixed(0)}%` : t('ControllerDetailsSheet.common.notAvailable')}</span>
      </div>
      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
        {pct != null && (
          <div
            className={cn('h-full rounded-full transition-all', color)}
            style={{ width: `${pct}%` }}
          />
        )}
      </div>
    </div>
  );
}

export function ControllerDetailsSheet({
  controller,
  open,
  onOpenChange,
  onEdit,
  onSync,
}: ControllerDetailsSheetProps) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation(['common', 'controllers']);
  const syncFloor = useSyncFloor('controller');
  const queryClient = useQueryClient();
  const [testResult, setTestResult] = useState<TestConnectionResult | null>(null);
  const [showErrorHistory, setShowErrorHistory] = useState(false);
  const [showDeviceList, setShowDeviceList] = useState(false);

  // Fetch enriched metadata
  const metaRead = useQuery({
    queryKey: ['controller-metadata', controller?.id],
    queryFn: async () => {
      if (!controller) return null;
      const response = await controllersApi.getMetadata(controller.id);
      return response.data as ControllerMetadata;
    },
    enabled: !!controller && open,
    staleTime: 30000,
  });
  const { data: meta, isLoading: metaLoading } = metaRead;

  // Test connection mutation
  const testMutation = useMutation({
    mutationFn: async (id: string) => {
      const response = await controllersApi.test(id);
      return response.data;
    },
    onSuccess: (data) => {
      setTestResult(data);
      queryClient.invalidateQueries({ queryKey: ['controllers'] });
    },
    onError: (err: Error) => {
      const axiosErr = err as unknown as import('axios').AxiosError<{ detail?: string }>;
      setTestResult({
        success: false,
        message: t('ControllerDetailsSheet.test.failedMessage'),
        error: getApiErrorMessage(axiosErr),
      });
    },
  });

  if (!controller) return null;

  const statusConfig = STATUS_CONFIG[controller.status] || STATUS_CONFIG.unknown;
  const StatusIcon = statusConfig.icon;
  const controllerUrl = hostUrl(controller.use_ssl ? 'https' : 'http', controller.host, controller.port) ?? '';
  const runtime = meta?.runtime_status || {};
  const dc = meta?.device_counts;
  const poe = meta?.poe_budget;
  // No bar without a total: an empty green one said that nothing is drawn.
  const share = poe?.total_consumed_watts != null && poe.total_budget_watts ? poe.total_consumed_watts / poe.total_budget_watts : null;
  const fw = meta?.firmware;
  // Devices whose version was never compared with a newer one are neither up to date nor behind.
  const fwStates = (fw?.devices ?? []).map((d) => firmwareState(d, controller.controller_type));
  const fwCurrent = fwStates.filter((s) => s === 'current').length;
  const fwUnknown = fwStates.filter((s) => s === 'unknown').length;
  const sync = meta?.sync;

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-[90vw] sm:w-[560px] sm:max-w-[560px] overflow-y-auto">
        <SheetHeader>
          <div className="flex items-start justify-between">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10">
                <Server className="h-5 w-5 text-primary" />
              </div>
              <div>
                <SheetTitle className="text-left">{controller.name}</SheetTitle>
                <SheetDescription className="text-left">
                  {TYPE_LABELS[controller.controller_type] || controller.controller_type}
                  {runtime.version && <span className="ml-2 font-mono text-xs">{runtime.version}</span>}
                </SheetDescription>
              </div>
            </div>
            <Badge className={cn('gap-1', statusConfig.className)}>
              <StatusIcon className={cn('h-3 w-3', controller.status === 'syncing' && 'animate-spin')} />
              {t(`ControllerDetailsSheet.${statusConfig.labelKey}`)}
            </Badge>
          </div>
        </SheetHeader>

        <div className="mt-6 space-y-5">
          {/* Quick Actions */}
          <div className="flex gap-2">
            <Button variant="outline" className="flex-1" onClick={onSync}>
              <RefreshCw className="mr-2 h-4 w-4" />
              {t('ControllerDetailsSheet.actions.syncNow')}
            </Button>
            <Button
              variant="outline"
              className="flex-1"
              onClick={() => { setTestResult(null); testMutation.mutate(controller.id); }}
              disabled={testMutation.isPending}
            >
              {testMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <TestTube className="mr-2 h-4 w-4" />
              )}
              {t('ControllerDetailsSheet.actions.test')}
            </Button>
            <Button variant="outline" className="flex-1" onClick={onEdit}>
              <Settings className="mr-2 h-4 w-4" />
              {t('ControllerDetailsSheet.actions.edit')}
            </Button>
            <Button variant="outline" size="icon" asChild>
              <a
                href={controllerUrl}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={`${t('controllers:ControllerDetailPage.actions.openWebUi')} ${t('common:opensInNewTab')}`}
              >
                <ExternalLink className="h-4 w-4" />
              </a>
            </Button>
          </div>

          {/* Test Result */}
          {testResult && (
            <div className={cn(
              'rounded-lg border p-3 text-sm space-y-2',
              testResult.success
                ? 'bg-success/10 border-success/20'
                : 'bg-destructive/10 border-destructive/20',
            )}>
              <div className="flex items-center gap-2 font-medium">
                {testResult.success ? (
                  <>
                    <CheckCircle className="h-4 w-4 text-success" />
                    <span className="text-success">{t('ControllerDetailsSheet.test.successful')}</span>
                  </>
                ) : (
                  <>
                    <AlertCircle className="h-4 w-4 text-destructive" />
                    <span className="text-destructive">{t('ControllerDetailsSheet.test.failed')}</span>
                  </>
                )}
              </div>
              {testResult.success && testResult.details && (
                <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-muted-foreground">
                  {testResult.details.latency_ms != null && (
                    <>
                      <span className="flex items-center gap-1"><Zap className="h-3 w-3" /> {t('ControllerDetailsSheet.test.latency')}</span>
                      <span className="font-medium text-foreground">{testResult.details.latency_ms} ms</span>
                    </>
                  )}
                  {testResult.details.controller_version && (
                    <>
                      <span>{t('ControllerDetailsSheet.test.version')}</span>
                      <span className="font-medium text-foreground">{testResult.details.controller_version}</span>
                    </>
                  )}
                </div>
              )}
              {!testResult.success && testResult.error && (
                <p className="text-xs text-destructive/80 whitespace-pre-line">{testResult.error}</p>
              )}
            </div>
          )}

          <Separator />

          {/* Controller Health */}
          {(runtime.cpu_util != null || runtime.mem_util != null) && (
            <div>
              <h3 className="text-sm font-semibold mb-3">{t('ControllerDetailsSheet.health.title')}</h3>
              <div className="rounded-lg border p-3 space-y-3">
                <UtilBar
                  label={t('ControllerDetailsSheet.health.cpu')}
                  icon={Cpu}
                  value={runtime.cpu_util}
                  color={runtime.cpu_util && runtime.cpu_util > 80 ? 'bg-destructive' : 'bg-success'}
                />
                <UtilBar
                  label={t('ControllerDetailsSheet.health.memory')}
                  icon={MemoryStick}
                  value={runtime.mem_util}
                  color={runtime.mem_util && runtime.mem_util > 80 ? 'bg-destructive' : 'bg-info'}
                />
                {runtime.disk_util != null && (
                  <UtilBar
                    label={t('ControllerDetailsSheet.health.disk')}
                    icon={HardDrive}
                    value={runtime.disk_util}
                    color={runtime.disk_util && runtime.disk_util > 90 ? 'bg-destructive' : 'bg-info'}
                  />
                )}
                {runtime.uptime != null && (
                  <div className="flex items-center justify-between text-xs pt-1 border-t">
                    <span className="text-muted-foreground flex items-center gap-1">
                      <Clock className="h-3 w-3" /> {t('ControllerDetailsSheet.health.uptime')}
                    </span>
                    <span className="font-medium">{formatUptime(runtime.uptime)}</span>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Device Breakdown */}
          <div>
            <h3 className="text-sm font-semibold mb-3">{t('ControllerDetailsSheet.devices.title')}</h3>
            <ReadProblem read={metaRead} message={t('controllers:ControllerDetailPage.devices.loadError')} className="mb-3" />
            {metaLoading ? (
              <Skeleton className="h-20 w-full" />
            ) : dc ? (
              <div className="space-y-3">
                {/* Main counts */}
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
                  <div className="rounded-lg border p-2.5 text-center">
                    <div className="text-xl font-bold">{formatCount(dc.total)}</div>
                    <div className="text-xs text-muted-foreground">{t('ControllerDetailsSheet.devices.total')}</div>
                  </div>
                  <div className="rounded-lg border p-2.5 text-center">
                    <div className="text-xl font-bold text-success">{dc.online}</div>
                    <div className="text-xs text-muted-foreground">{t('ControllerDetailsSheet.devices.online')}</div>
                  </div>
                  <div className="rounded-lg border p-2.5 text-center">
                    <div className={cn('text-xl font-bold', dc.offline > 0 ? 'text-destructive' : 'text-muted-foreground')}>
                      {dc.offline}
                    </div>
                    <div className="text-xs text-muted-foreground">{t('ControllerDetailsSheet.devices.offline')}</div>
                  </div>
                </div>
                {/* Type breakdown + clients */}
                <div className="flex flex-wrap gap-2">
                  {dc.switches > 0 && (
                    <Badge variant="outline" className="gap-1.5">
                      <Router className="h-3 w-3" /> {t('ControllerDetailsSheet.devices.switchesCount', { count: dc.switches })}
                    </Badge>
                  )}
                  {dc.access_points > 0 && (
                    <Badge variant="outline" className="gap-1.5">
                      <Wifi className="h-3 w-3" /> {t('ControllerDetailsSheet.devices.apsCount', { count: dc.access_points })}
                    </Badge>
                  )}
                  {dc.gateways > 0 && (
                    <Badge variant="outline" className="gap-1.5">
                      <Server className="h-3 w-3" /> {t('ControllerDetailsSheet.devices.gatewaysCount', { count: dc.gateways })}
                    </Badge>
                  )}
                  {meta?.client_count != null && meta.client_count > 0 && (
                    <Badge variant="secondary" className="gap-1.5">
                      {t('ControllerDetailsSheet.devices.clientsCount', { count: meta.client_count })}
                    </Badge>
                  )}
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
                <div className="rounded-lg border p-2.5 text-center">
                  <div className="text-xl font-bold">{controller.device_count || 0}</div>
                  <div className="text-xs text-muted-foreground">{t('ControllerDetailsSheet.devices.total')}</div>
                </div>
              </div>
            )}
          </div>

          {/* PoE Budget */}
          {poe && poe.switches_with_poe > 0 && (
            <div>
              <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
                <Plug className="h-4 w-4" /> {t('ControllerDetailsSheet.poe.title')}
              </h3>
              <div className="rounded-lg border p-3 space-y-2">
                <div className="flex justify-between gap-2 text-sm">
                  <span className="text-muted-foreground">{t('ControllerDetailsSheet.poe.consumedBudget')}</span>
                  <span className="font-medium">
                    {formatWatts(poe.total_consumed_watts)} / {formatWatts(poe.total_budget_watts)}
                  </span>
                </div>
                {share != null && (
                  <div className="h-2 rounded-full bg-muted overflow-hidden">
                    <div
                      className={cn(
                        'h-full rounded-full transition-all',
                        share > 0.85
                          ? 'bg-destructive'
                          : 'bg-success'
                      )}
                      style={{
                        width: `${Math.min(100, share * 100)}%`,
                      }}
                    />
                  </div>
                )}
                <div className="text-xs text-muted-foreground">
                  {poe.total_remaining_watts == null ? t('ControllerDetailsSheet.poe.noTotal') : t('ControllerDetailsSheet.poe.remaining', {
                    watts: formatWatts(poe.total_remaining_watts),
                    count: poe.switches_with_poe,
                  })}
                </div>
              </div>
            </div>
          )}

          {/* Firmware Status */}
          {fw && fw.total_devices > 0 && (
            <div>
              <h3 className="text-sm font-semibold mb-3">{t('ControllerDetailsSheet.firmware.title')}</h3>
              <div className="rounded-lg border p-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm text-muted-foreground">{t('ControllerDetailsSheet.firmware.compliance')}</span>
                  <span className="text-sm font-medium">
                    {fwUnknown > 0 && fwUnknown === fwStates.length
                      ? '-'
                      : t('ControllerDetailsSheet.firmware.upToDate', { current: fwCurrent, total: fw.total_devices })}
                  </span>
                </div>
                {fwUnknown > 0 && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t('controllers:ControllerDetailPage.firmware.unknownCount', { count: fwUnknown })}
                  </p>
                )}
                {fw.needs_upgrade > 0 && (
                  <div className="mt-2 space-y-1">
                    {fw.devices.filter(d => d.needs_upgrade).map(d => (
                      <div key={d.mac} className="flex items-center justify-between text-xs py-1 border-t">
                        <span className="text-muted-foreground">{d.name}</span>
                        <div className="flex items-center gap-2">
                          <span className="font-mono">{d.current}</span>
                          <span className="text-muted-foreground">&rarr;</span>
                          <Badge variant="outline" className="text-xs h-5 text-warning border-warning/30">
                            {d.latest}
                          </Badge>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          <Separator />

          {/* Connection Info */}
          <div>
            <h3 className="text-sm font-semibold mb-3">{t('ControllerDetailsSheet.connection.title')}</h3>
            <div className="space-y-1 rounded-lg border p-3">
              <InfoRow label={t('ControllerDetailsSheet.connection.host')} value={controller.host} copyable />
              <InfoRow label={t('ControllerDetailsSheet.connection.port')} value={controller.port.toString()} />
              <InfoRow label={t('ControllerDetailsSheet.connection.ssl')} value={controller.use_ssl ? t('ControllerDetailsSheet.common.enabled') : t('ControllerDetailsSheet.common.disabled')} />
              <InfoRow label={t('ControllerDetailsSheet.connection.verifyCertificate')} value={controller.verify_ssl ? t('ControllerDetailsSheet.common.yes') : t('ControllerDetailsSheet.common.no')} />
            </div>
          </div>

          {/* Sync Status */}
          <div>
            <h3 className="text-sm font-semibold mb-3">{t('ControllerDetailsSheet.sync.title')}</h3>
            <div className="space-y-1 rounded-lg border p-3">
              <InfoRow label={t('ControllerDetailsSheet.sync.autoSync')} value={controller.sync_enabled ? t('ControllerDetailsSheet.common.enabled') : t('ControllerDetailsSheet.common.disabled')} />
              <InfoRow label={t('ControllerDetailsSheet.sync.interval')} value={syncIntervalText(controller.sync_interval_seconds, 'controller', t, syncFloor)} />
              <InfoRow
                label={t('ControllerDetailsSheet.sync.lastSync')}
                value={
                  <span title={controller.last_sync ? formatDateTime(new Date(controller.last_sync)) : undefined}>
                    {formatRelativeTime(controller.last_sync)}
                  </span>
                }
              />
              {sync?.last_sync_duration_seconds != null && (
                <InfoRow label={t('ControllerDetailsSheet.sync.duration')} value={formatUnit(sync.last_sync_duration_seconds, 'second', 1)} />
              )}
              {controller.last_error && (
                <div className="mt-2 rounded-md bg-destructive/10 p-2 text-xs text-destructive">
                  {connectionReason(t, controller.last_error, controller.controller_type)}
                </div>
              )}
              {/* Error History */}
              {sync && sync.error_history.length > 0 && (
                <div className="mt-2">
                  <button
                    aria-expanded={showErrorHistory}
                    className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
                    onClick={() => setShowErrorHistory(!showErrorHistory)}
                  >
                    {showErrorHistory ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
                    {t('ControllerDetailsSheet.sync.errorHistory', { count: sync.error_history.length })}
                  </button>
                  {showErrorHistory && (
                    <div className="mt-1 space-y-1 max-h-40 overflow-y-auto">
                      {sync.error_history.map((e, i) => (
                        <div key={i} className="text-xs py-1 border-t">
                          <span className="text-muted-foreground">{formatRelativeTime(e.timestamp)}: </span>
                          <span className="text-destructive/80">{e.error}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Quick Device List */}
          {meta && meta.devices.length > 0 && (
            <div>
              <button
                aria-expanded={showDeviceList}
                className="flex items-center gap-2 text-sm font-semibold hover:text-primary transition-colors"
                onClick={() => setShowDeviceList(!showDeviceList)}
              >
                {showDeviceList ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                {t('ControllerDetailsSheet.devices.managedDevices', { count: meta.devices.length })}
              </button>
              {showDeviceList && (
                <div className="mt-2 rounded-lg border divide-y max-h-64 overflow-y-auto">
                  {meta.devices.map(d => (
                    <div key={d.id} className="flex items-center justify-between px-3 py-2 text-xs">
                      <div className="flex items-center gap-2 min-w-0">
                        {d.type === 'switch' && <Router className="h-3.5 w-3.5 text-muted-foreground shrink-0" />}
                        {d.type === 'access_point' && <Wifi className="h-3.5 w-3.5 text-muted-foreground shrink-0" />}
                        {(d.type === 'router' || d.type === 'gateway') && <Server className="h-3.5 w-3.5 text-muted-foreground shrink-0" />}
                        <div className="min-w-0">
                          <div title={d.name} className="font-medium truncate">{d.name}</div>
                          <div className="text-muted-foreground">{d.ip || d.mac}</div>
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        {d.firmware_version && (
                          <span className="text-muted-foreground font-mono">{d.firmware_version}</span>
                        )}
                        <div className={cn(
                          'h-2 w-2 rounded-full',
                          STATUS_TONE_DOT[statusTone(d.status)]
                        )} role="img" aria-label={statusText(t, d.status)} title={statusText(t, d.status)} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Metadata */}
          <div>
            <h3 className="text-sm font-semibold mb-3">{t('ControllerDetailsSheet.details.title')}</h3>
            <div className="space-y-1 rounded-lg border p-3">
              <InfoRow label={t('ControllerDetailsSheet.details.controllerId')} value={controller.id} copyable />
              <InfoRow label={t('ControllerDetailsSheet.details.active')} value={controller.is_active ? t('ControllerDetailsSheet.common.yes') : t('ControllerDetailsSheet.common.no')} />
              <InfoRow
                label={t('ControllerDetailsSheet.details.created')}
                value={controller.created_at ? formatDateTime(new Date(controller.created_at)) : '-'}
              />
              <InfoRow
                label={t('ControllerDetailsSheet.details.updated')}
                value={controller.updated_at ? formatDateTime(new Date(controller.updated_at)) : '-'}
              />
            </div>
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
