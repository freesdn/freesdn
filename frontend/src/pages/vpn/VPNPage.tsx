/* eslint-disable @typescript-eslint/no-explicit-any */
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import React, { useState, useEffect, Suspense } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText, keyLabel, humanizeValue } from '@/lib/statusText';

// A template's topology as the template dialog names it; it was shown humanized, in English in every language.
const TOPOLOGY_LABELS: Record<string, string> = {
  full_mesh: 'VPNPage.templateDialog.topologyFullMesh',
  hub_spoke: 'VPNPage.templateDialog.topologyHubSpoke',
  point_to_point: 'VPNPage.templateDialog.topologyPointToPoint',
};
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield,
  Wifi,
  WifiOff,
  Activity,
  Server,
  Globe,
  MapPin,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Settings,
  Play,
  Square,
  Network,
  ExternalLink,
  Plus,
  Pencil,
  Trash2,
  Lock,
  RefreshCw,
  BarChart3,
  Zap,
  Route,
  ChevronDown,
  HeartPulse,
} from 'lucide-react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
} from 'recharts';
import { PageHeader, PageTabs, type PageTab } from '@/components/layout';
import { useMayWrite, useMayWriteAt, useSiteLimited, ViewOnlyNote } from '@/components/auth/writeAccess';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { useParams } from 'react-router-dom';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { addedEntries, netProblem } from '@/lib/netInput';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { StatsGrid } from '@/components/ui/stats-grid';
import { DataTable } from '@/components/ui/data-table';
import type { DataTableColumn } from '@/components/ui/data-table';
import { EmptyState, ErrorState, ReadProblem } from '@/components/ui/empty-state';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import OverlayDiscoveryTab from '@/components/vpn/OverlayDiscoveryTab';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import {
  vpnApi,
  sitePickerQuery,
  type VPNConnection,
  type VPNConnectionCreate,
  type VPNType,
  type TailscaleNode,
  type NetbirdPeer,
  type Site,
  type SiteVPNConfig,
  type VPNEvent,
  type VPNTunnelTemplateCreate,
  type VPNRouteConflict,
  type VPNCertExpiry,
} from '@/lib/api';
import TailscaleSetupWizard from './TailscaleSetupWizard';
import { getApiErrorMessage, isNotFoundError } from '@/lib/api/errors';
import type { VPNConnectionPatch } from '@/lib/api/vpn';
import { everyTunnel, everyTunnelTemplate } from '@/lib/api/everyRow';
import { formatDateTime, formatLocale } from '@/lib/formatLocale';
import { hostPort } from '@/lib/hostUrl';
import { formatSpan, formatUnit } from '@/lib/duration';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useRecordOnly } from '@/hooks/useRecordOnly';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import { withoutRecordOnlyHint } from '@/lib/api/asked';
import { NewTabHint } from '@/components/ui/new-tab-hint';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { vpnTypeLabel } from '@/lib/vpnType';
import { formatPercent } from '@/lib/number';

const VPNTopologyTab = React.lazy(() => import('./VPNTopologyTab'));

// ─── Status helpers ──────────────────────────────────────────────────────────

/** Status ids from the API, shown through i18n; an unknown id falls back to itself. */
function vpnStatusLabel(t: (key: string, opts?: { defaultValue: string }) => string, status: string): string {
  return t(`VPNPage.statusLabel.${status}`, { defaultValue: status });
}

/** A tunnel's provisioning state. Its own words: in Spanish a tunnel is masculine, a connection feminine. */
function tunnelStatusLabel(t: (key: string, opts?: { defaultValue: string }) => string, status: string): string {
  return t(`VPNPage.tunnelStatus.${status}`, { defaultValue: humanizeValue(status) });
}

/** Types the server keeps as an entry only: its connect action has no client for them. */
const RECORD_ONLY_TYPES: readonly string[] = ['ipsec', 'zerotier', 'generic'];

/** The most health checks the server returns at once. */
const HEALTH_HISTORY_LIMIT = 1000;

const bytesRead = (provider: string, s: { rx_bytes: number; tx_bytes: number }) =>
  provider === 'wireguard' || s.rx_bytes > 0 || s.tx_bytes > 0;

/** Everything Refresh reloads, by the first part of the query key; only what is on screen is asked again. */
const REFRESH_KEYS: readonly unknown[] = [
  'vpn', 'vpnConnections', 'vpnHealthHistory', 'vpnReconnectStatus', 'tailscaleStatus', 'tailscaleSetupStatus',
  'netbirdStatus', 'sites', 'vpnEvents', 'vpnAggregateMetrics', 'vpnTunnelTemplates', 'vpnRouteConflicts',
  'vpnCertsExpiring', 'vpnOverlayDiscovery',
];

const statusColors: Record<string, string> = {
  connected: 'bg-success/10 text-success border-success/20',
  active: 'bg-success/10 text-success border-success/20',
  online: 'bg-success/10 text-success border-success/20',
  disconnected: 'bg-destructive/10 text-destructive border-destructive/20',
  offline: 'bg-destructive/10 text-destructive border-destructive/20',
  error: 'bg-destructive/10 text-destructive border-destructive/20',
  connecting: 'bg-warning/10 text-warning border-warning/20',
  idle: 'bg-muted text-muted-foreground border-border',
  not_configured: 'bg-muted text-muted-foreground border-border',
};

const statusIcons: Record<string, React.ComponentType<{ className?: string }>> = {
  connected: CheckCircle,
  active: CheckCircle,
  online: CheckCircle,
  disconnected: XCircle,
  offline: XCircle,
  error: AlertTriangle,
  connecting: Activity,
  idle: Clock,
  not_configured: Clock,
};

// A colour per VPN type (a category, not a state), with a lighter shade on the dark theme.
const vpnTypeColors: Record<string, string> = {
  tailscale: 'bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/20',
  wireguard: 'bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/20',
  openvpn: 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/20',
  netbird: 'bg-teal-500/10 text-teal-600 dark:text-teal-400 border-teal-500/20',
  ipsec: 'bg-yellow-500/10 text-yellow-600 dark:text-yellow-400 border-yellow-500/20',
  zerotier: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20',
  generic: 'bg-muted-foreground/10 text-muted-foreground border-muted-foreground/20',
};

const severityColors: Record<string, string> = {
  info: 'bg-info/10 text-info border-info/20',
  warning: 'bg-warning/10 text-warning border-warning/20',
  error: 'bg-destructive/10 text-destructive border-destructive/20',
  critical: 'bg-destructive/10 text-destructive border-destructive/20 font-bold',
};

const tunnelStatusColors: Record<string, string> = {
  pending: 'bg-muted text-muted-foreground border-border',
  provisioning: 'bg-warning/10 text-warning border-warning/20',
  active: 'bg-success/10 text-success border-success/20',
  error: 'bg-destructive/10 text-destructive border-destructive/20',
  disabled: 'bg-muted text-muted-foreground border-border',
};

function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B';
  return formatByteSize(bytes);
}

function formatDuration(seconds: number): string {
  return formatSpan(seconds, { parts: 3 });
}

// ─── Reconnect Status Badge ─────────────────────────────────────────────────

function ReconnectStatusBadge({ connectionId }: { connectionId: string }) {
  const { t } = useTranslation('vpn');
  // The server's own rule for every change here (vpn.py, vpn_orchestration.py).
  const mayWrite = useMayWrite('vpn:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const { data: reconnectStatus } = useQuery({
    queryKey: ['vpnReconnectStatus', connectionId],
    queryFn: async () => (await vpnApi.getReconnectStatus(connectionId)).data,
    refetchInterval: 15_000,
    refetchIntervalInBackground: false,
  });

  const resetMutation = useMutation({
    mutationFn: async () => (await vpnApi.resetReconnect(connectionId)).data,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['vpnReconnectStatus', connectionId] });
      queryClient.invalidateQueries({ queryKey: ['vpnConnections'] });
      toast({ title: t('VPNPage.reconnect.resetToast'), description: data.message });
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.common.error'), description: getApiErrorMessage(err, t('VPNPage.reconnect.resetFailed')), variant: 'destructive' });
    },
  });

  if (!reconnectStatus) return null;

  const why = reconnectStatus.last_error && (
    <p className="mt-1 text-xs text-muted-foreground break-words">
      <span className="font-medium">{t('VPNPage.reconnect.lastError')}</span> {reconnectStatus.last_error}
    </p>
  );

  if (reconnectStatus.state === 'retrying') {
    const nextRetryIn = reconnectStatus.next_retry_at
      ? Math.max(0, Math.round((new Date(reconnectStatus.next_retry_at).getTime() - Date.now()) / 1000))
      : reconnectStatus.backoff_seconds;
    return (
      <>
        <Badge variant="outline" className="bg-warning/10 text-warning border-warning/20 text-xs">
          <RefreshCw className="mr-1 h-3 w-3 animate-spin" />
          {t('VPNPage.reconnect.retrying', { attempt: reconnectStatus.attempt_count, max: reconnectStatus.max_attempts, seconds: nextRetryIn })}
        </Badge>
        {why}
      </>
    );
  }

  if (reconnectStatus.state === 'exhausted') {
    return (
      <>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="bg-destructive/10 text-destructive border-destructive/20 text-xs">
            {t('VPNPage.reconnect.exhausted')}
          </Badge>
          <Button
            variant="outline"
            size="sm"
            className="h-6 px-2 text-xs"
            onClick={() => resetMutation.mutate()}
            disabled={!mayWrite || resetMutation.isPending}
          >
            {resetMutation.isPending ? <RefreshCw className="h-3 w-3 animate-spin" /> : t('VPNPage.reconnect.reset')}
          </Button>
        </div>
        {why}
      </>
    );
  }

  return null;
}

// ─── VPN Health History Chart ────────────────────────────────────────────────

const healthTimeRanges = [
  { label: '1H', value: 1 },
  { label: '6H', value: 6 },
  { label: '24H', value: 24 },
  { label: '7D', value: 168 },
] as const;

interface HealthChartPoint {
  time: string;
  label: string;
  latency: number | null;
  healthy: boolean;
  status: string;
  error: string | null;
}

function formatHealthTime(isoString: string, rangeHours: number): string {
  return formatDateTime(new Date(isoString), rangeHours <= 24 ? 'timeShort' : 'dayTime');
}

/** Only the far side's public address answered, which it does with the tunnel down too: neither healthy nor not. */
const wasNotChecked = (point: { status: string }) => point.status === 'not_configured';

// Custom dot that renders green for healthy, red for unhealthy, grey for not checked
function HealthDot(props: any) {
  const { cx, cy, payload } = props;
  if (cx == null || cy == null || !payload) return null;
  const color = wasNotChecked(payload) ? 'hsl(var(--muted-foreground))' : payload.healthy ? 'hsl(var(--success, 142 71% 45%))' : 'hsl(var(--destructive, 0 84% 60%))';
  return (
    <circle cx={cx} cy={cy} r={3} fill={color} stroke={color} strokeWidth={1} />
  );
}

function VPNHealthHistoryChart({ connectionId }: { connectionId: string }) {
  const { t } = useTranslation('vpn');
  const [rangeHours, setRangeHours] = useRememberedState<number>(`vpnHealthRange:${connectionId}`, 24);

  const read = useQuery({
    queryKey: ['vpnHealthHistory', connectionId, rangeHours],
    queryFn: async () => (await vpnApi.getHealthHistory(connectionId, rangeHours, HEALTH_HISTORY_LIMIT)).data,
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
    staleTime: 30_000,
  });
  const { data: healthRecords, isLoading, isError } = read;

  const chartData: HealthChartPoint[] = React.useMemo(() => {
    if (!healthRecords || healthRecords.length === 0) return [];
    return healthRecords
      .slice()
      .sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime())
      .map((r) => ({
        time: r.time,
        label: formatHealthTime(r.time, rangeHours),
        latency: r.latency_ms,
        healthy: r.is_healthy,
        status: r.status,
        error: r.error_message,
      }));
  }, [healthRecords, rangeHours]);

  // Compute stats
  const stats = React.useMemo(() => {
    if (chartData.length === 0) return null;
    const checked = chartData.filter((p) => !wasNotChecked(p));
    if (checked.length === 0) return null;
    const validLatencies = checked.filter((p) => p.latency != null).map((p) => p.latency!);
    const healthyCount = checked.filter((p) => p.healthy).length;
    return {
      avgLatency: validLatencies.length > 0 ? Math.round(validLatencies.reduce((a, b) => a + b, 0) / validLatencies.length) : null,
      maxLatency: validLatencies.length > 0 ? Math.round(Math.max(...validLatencies)) : null,
      uptimePercent: Math.round((healthyCount / checked.length) * 100),
    };
  }, [chartData]);

  return (
    <div className="space-y-3">
      {/* Header with time range selector: in a narrow card the ranges go to their own line */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <HeartPulse className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="text-sm font-medium text-muted-foreground">{t('VPNPage.health.title')}</span>
          {stats && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              <span>{t('VPNPage.health.uptime')} <span className={stats.uptimePercent >= 95 ? 'text-success font-medium' : stats.uptimePercent >= 80 ? 'text-warning font-medium' : 'text-destructive font-medium'}>{formatPercent(stats.uptimePercent)}</span></span>
              {stats.avgLatency != null && <span>{t('VPNPage.health.avg', { value: stats.avgLatency })}</span>}
              {stats.maxLatency != null && <span>{t('VPNPage.health.max', { value: stats.maxLatency })}</span>}
            </div>
          )}
        </div>
        <div className="flex gap-1 rounded-lg bg-muted p-0.5">
          {healthTimeRanges.map((range) => (
            <Button
              aria-pressed={rangeHours === range.value}
              key={range.value}
              variant="ghost"
              size="sm"
              className={`h-6 px-2 text-xs ${rangeHours === range.value ? 'bg-background shadow-sm' : ''}`}
              onClick={() => setRangeHours(range.value)}
            >
              {range.label}
            </Button>
          ))}
        </div>
      </div>

      <ReadProblem read={read} message={t('VPNPage.health.loadError')} />

      {/* Chart area */}
      {isLoading ? (
        <div className="h-[180px] flex items-center justify-center">
          <RefreshCw className="h-5 w-5 animate-spin text-muted-foreground" />
        </div>
      ) : isError && !healthRecords ? null : chartData.length === 0 ? (
        <div className="h-[180px] flex flex-col items-center justify-center text-sm text-muted-foreground">
          <HeartPulse className="h-8 w-8 mb-2 opacity-30" />
          {t('VPNPage.health.noData')}
        </div>
      ) : (
        <div className="h-[180px]">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={chartData} margin={{ top: 5, right: 10, left: -10, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="hsl(var(--border))" />
              <XAxis
                dataKey="label"
                axisLine={false}
                tickLine={false}
                tick={{ fill: 'hsl(var(--muted-foreground))', fontSize: 10 }}
                tickMargin={6}
                interval="preserveStartEnd"
                minTickGap={40}
              />
              <YAxis
                axisLine={false}
                tickLine={false}
                tick={{ fill: 'hsl(var(--muted-foreground))', fontSize: 10 }}
                tickMargin={6}
                unit="ms"
                domain={[0, 'auto']}
              />
              <RechartsTooltip
                content={({ active, payload }) => {
                  if (!active || !payload || payload.length === 0) return null;
                  const point = payload[0]?.payload as HealthChartPoint | undefined;
                  if (!point) return null;
                  return (
                    <div className="rounded-lg border bg-popover px-3 py-2 shadow-md text-sm">
                      <p className="text-xs text-muted-foreground mb-1">
                        {formatDateTime(new Date(point.time))}
                      </p>
                      <div className="flex items-center gap-1.5 mb-0.5">
                        <span className={`h-2 w-2 rounded-full ${wasNotChecked(point) ? 'bg-muted-foreground' : point.healthy ? 'bg-success' : 'bg-destructive'}`} />
                        <span className="font-medium">{wasNotChecked(point) ? t('VPNPage.health.notChecked') : point.healthy ? t('VPNPage.health.healthy') : t('VPNPage.health.unhealthy')}</span>
                      </div>
                      {point.latency != null && (
                        <p>{t('VPNPage.health.latency')} <span className="font-mono">{formatUnit(point.latency, 'millisecond', 1)}</span></p>
                      )}
                      {point.error && (
                        <p className={`text-xs mt-1 max-w-[200px] break-words ${wasNotChecked(point) ? 'text-muted-foreground' : 'text-destructive'}`}>{point.error}</p>
                      )}
                    </div>
                  );
                }}
              />
              <Line
                type="monotone"
                dataKey="latency"
                stroke="hsl(var(--primary))"
                strokeWidth={2}
                dot={<HealthDot />}
                activeDot={{ r: 5 }}
                connectNulls
                animationDuration={300}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
      {/* Of a long range the server sends this many checks, spread evenly over it. */}
      {chartData.length >= HEALTH_HISTORY_LIMIT && (
        <p className="text-xs text-muted-foreground">
          {t('VPNPage.health.sampled', { shown: chartData.length.toLocaleString(formatLocale()) })}
        </p>
      )}
    </div>
  );
}

// ─── VPN Connection Card (with actions) ──────────────────────────────────────

function VPNConnectionCard({
  connection,
  onEdit,
  onDelete,
  onAction,
  isActioning,
}: {
  connection: VPNConnection;
  onEdit: (c: VPNConnection) => void;
  onDelete: (c: VPNConnection) => void;
  onAction: (id: string, action: 'connect' | 'disconnect') => void;
  isActioning: boolean;
}) {
  const { t } = useTranslation('vpn');
  // The server's own rule for every change here (vpn.py, vpn_orchestration.py).
  const mayWrite = useMayWrite('vpn:write');
  const confirm = useConfirm();
  const StatusIcon = statusIcons[connection.status] || Activity;
  const isConnected = connection.status === 'connected';
  const isError = connection.status === 'error';
  // Being brought up, or down although it is wanted: the server goes on trying, so both can be disconnected too.
  const canDisconnect = isConnected || isError || connection.status === 'connecting';
  const canConnect = !isConnected && connection.status !== 'connecting';
  const isRecordOnly = RECORD_ONLY_TYPES.includes(connection.vpn_type);
  // The server's word for a record that no check can judge. For the others it is one that was not connected yet.
  const isNotChecked = isRecordOnly && connection.status === 'not_configured';
  const [showHealth, setShowHealth] = useState(false);

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <Card className="h-full hover:border-primary/30 transition-colors">
        <CardContent noOffset className="p-4">
          <div className="flex items-start justify-between gap-2 mb-3">
            <div className="flex min-w-0 items-center gap-3">
              <div className={`p-2 rounded-lg ${isConnected ? 'bg-success/10' : 'bg-muted'}`}>
                <Shield className={`h-5 w-5 ${isConnected ? 'text-success' : 'text-muted-foreground'}`} />
              </div>
              <div className="min-w-0">
                <div className="truncate font-medium" title={connection.name}>{connection.name}</div>
                <Badge variant="outline" className={`text-xs mt-1 ${vpnTypeColors[connection.vpn_type] || vpnTypeColors.generic}`}>
                  {vpnTypeLabel(connection.vpn_type)}
                </Badge>
              </div>
            </div>
            <Badge variant="outline" className={`shrink-0 ${statusColors[connection.status] || 'bg-muted text-muted-foreground border-border'}`}>
              <StatusIcon className="mr-1 h-3 w-3" />
              {vpnStatusLabel(t, isNotChecked ? 'not_checked' : connection.status)}
            </Badge>
          </div>

          {isNotChecked && !connection.remote_ip && (
            <p className="mb-3 text-xs text-muted-foreground">{t('VPNPage.connectionCard.notChecked')}</p>
          )}

          {/* Reconnect status for error connections */}
          {isError && (
            <div className="mb-3">
              <ReconnectStatusBadge connectionId={connection.id} />
            </div>
          )}

          {/* Why the tunnel is not up, from the tunnel's own log (the status sync) */}
          {!isConnected && typeof connection.extra_data?.tunnel_reason === 'string' && (
            <p className="mb-3 text-xs text-warning break-words">
              <span className="font-medium">{t('VPNPage.connectionCard.tunnelReason')}</span>{' '}
              <span className="font-mono">{connection.extra_data.tunnel_reason}</span>
            </p>
          )}

          {/* Connection details */}
          <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,13rem),1fr))] gap-2 text-sm">
            {connection.endpoint && (
              <div className="min-w-0 break-words">
                <span className="text-muted-foreground">{t('VPNPage.connectionCard.endpoint')}</span>
                <span className="ml-1 font-mono text-xs">{hostPort(connection.endpoint, connection.port || null)}</span>
              </div>
            )}
            {connection.local_ip && (
              <div className="min-w-0 break-words">
                <span className="text-muted-foreground">{t('VPNPage.connectionCard.localIp')}</span>
                <span className="ml-1 font-mono text-xs">{connection.local_ip}</span>
              </div>
            )}
            {!isNotChecked && connection.latency_ms != null && connection.latency_ms > 0 && (
              <div className="min-w-0 break-words">
                <span className="text-muted-foreground">{t('VPNPage.connectionCard.latency')}</span>
                <span className="ml-1">{formatUnit(connection.latency_ms, 'millisecond', 1)}</span>
              </div>
            )}
            {(connection.rx_bytes != null && connection.rx_bytes > 0) && (
              <div className="min-w-0 break-words">
                <span className="text-muted-foreground">{t('VPNPage.connectionCard.traffic')}</span>
                <span className="ml-1">{formatBytes(connection.rx_bytes!)} / {formatBytes(connection.tx_bytes || 0)}</span>
              </div>
            )}
            {(connection.connected_since || connection.connected_at) && isConnected && (
              <div className="col-span-full">
                <span className="text-muted-foreground">{t('VPNPage.connectionCard.uptime')}</span>
                <span className="ml-1">{formatDuration(Date.now() / 1000 - new Date(connection.connected_since || connection.connected_at!).getTime() / 1000)}</span>
              </div>
            )}
          </div>

          {/* Actions */}
          <div className="mt-4 pt-3 border-t flex flex-wrap items-center gap-2">
            {isRecordOnly && (
              <p className="min-w-0 flex-1 text-xs text-muted-foreground">{t('VPNPage.connectionCard.recordOnly')}</p>
            )}
            {!isRecordOnly && canDisconnect && (
              <Button
                variant="outline"
                size="sm"
                className="flex-1 text-destructive hover:text-destructive"
                aria-label={t('VPNPage.common.named', { action: t('VPNPage.connectionCard.disconnect'), name: connection.name })}
                onClick={async () => {
                  const ok = await confirm({
                    title: t('VPNPage.connectionCard.disconnectConfirm', { name: connection.name }),
                    description: t('VPNPage.connectionCard.disconnectBody'),
                    items: [connection.name],
                    confirmLabel: t('VPNPage.connectionCard.disconnect'),
                    destructive: true,
                  });
                  if (ok) {
                    onAction(connection.id, 'disconnect');
                  }
                }}
                disabled={!mayWrite || isActioning}
              >
                {isActioning ? <RefreshCw className="mr-1 h-3 w-3 animate-spin" /> : <Square className="mr-1 h-3 w-3" />}
                {t('VPNPage.connectionCard.disconnect')}
              </Button>
            )}
            {!isRecordOnly && canConnect && (
              <Button
                variant="outline"
                size="sm"
                className="flex-1 text-success hover:text-success"
                aria-label={t('VPNPage.common.named', { action: t('VPNPage.connectionCard.connect'), name: connection.name })}
                onClick={() => onAction(connection.id, 'connect')}
                disabled={!mayWrite || isActioning}
              >
                {isActioning ? <RefreshCw className="mr-1 h-3 w-3 animate-spin" /> : <Play className="mr-1 h-3 w-3" />}
                {t('VPNPage.connectionCard.connect')}
              </Button>
            )}
            <Button variant="outline" size="sm" disabled={!mayWrite} onClick={() => onEdit(connection)} aria-label={t('VPNPage.common.named', { action: t('VPNPage.connectionCard.editAria'), name: connection.name })} title={t('VPNPage.connectionCard.editAria')}>
              <Pencil className="h-3 w-3" />
            </Button>
            <Button variant="outline" size="sm" className="text-destructive hover:text-destructive" disabled={!mayWrite} onClick={() => onDelete(connection)} aria-label={t('VPNPage.common.named', { action: t('VPNPage.connectionCard.deleteAria'), name: connection.name })} title={t('VPNPage.connectionCard.deleteAria')}>
              <Trash2 className="h-3 w-3" />
            </Button>
          </div>

          {/* Health History toggle */}
          <button
            aria-expanded={showHealth}
            aria-label={t('VPNPage.common.named', { action: t(showHealth ? 'VPNPage.connectionCard.hideHealth' : 'VPNPage.connectionCard.showHealth'), name: connection.name })}
            type="button"
            className="mt-3 pt-2 border-t w-full flex items-center justify-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors"
            onClick={() => setShowHealth((prev) => !prev)}
          >
            <HeartPulse className="h-3 w-3" />
            {showHealth ? t('VPNPage.connectionCard.hideHealth') : t('VPNPage.connectionCard.showHealth')}
            <ChevronDown className={`h-3 w-3 transition-transform ${showHealth ? 'rotate-180' : ''}`} />
          </button>

          {/* Expandable health history chart (lazy-loaded) */}
          <AnimatePresence>
            {showHealth && (
              <motion.div
                initial={{ height: 0, opacity: 0 }}
                animate={{ height: 'auto', opacity: 1 }}
                exit={{ height: 0, opacity: 0 }}
                transition={{ duration: 0.2 }}
                className="overflow-hidden"
              >
                <div className="mt-3">
                  <VPNHealthHistoryChart connectionId={connection.id} />
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </CardContent>
      </Card>
    </motion.div>
  );
}

// ─── Create / Edit Connection Dialog ─────────────────────────────────────────

function ConnectionFormDialog({
  open,
  onOpenChange,
  connection,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  connection?: VPNConnection | null;
}) {
  const { t } = useTranslation('vpn');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const isEdit = !!connection;

  const [name, setName] = useState('');
  const [vpnType, setVpnType] = useState<VPNType>('tailscale');
  const [endpoint, setEndpoint] = useState('');
  const [port, setPort] = useState('');
  const [localIp, setLocalIp] = useState('');
  const [remoteIp, setRemoteIp] = useState('');
  const [allowedIps, setAllowedIps] = useState('');
  const [dnsServers, setDnsServers] = useState('');
  // OpenVPN
  const [ovpnConfigPath, setOvpnConfigPath] = useState('');
  const [ovpnProtocol, setOvpnProtocol] = useState('udp');
  const [ovpnConfigContent, setOvpnConfigContent] = useState('');
  // WireGuard
  const [wgConfigContent, setWgConfigContent] = useState('');
  // Netbird
  const [netbirdSetupKey, setNetbirdSetupKey] = useState('');
  const [netbirdMgmtUrl, setNetbirdMgmtUrl] = useState('');

  useEffect(() => {
    if (connection) {
      setName(connection.name || '');
      setVpnType(connection.vpn_type || 'tailscale');
      setEndpoint(connection.endpoint || '');
      setPort(connection.port?.toString() || '');
      setLocalIp(connection.local_ip || '');
      setRemoteIp(connection.remote_ip || '');
      setAllowedIps(connection.allowed_ips?.join(', ') || '');
      setDnsServers(connection.dns_servers?.join(', ') || '');
      setOvpnConfigPath(connection.openvpn_config_path || '');
      setOvpnProtocol(connection.openvpn_protocol || 'udp');
      setOvpnConfigContent(''); // write-only field, never returned by API
      setWgConfigContent(''); // write-only field, never returned by API
      setNetbirdSetupKey(''); // write-only field, never returned by API
      setNetbirdMgmtUrl(connection.netbird_management_url || '');
    } else {
      setName(''); setVpnType('tailscale'); setEndpoint(''); setPort('');
      setLocalIp(''); setRemoteIp(''); setAllowedIps(''); setDnsServers('');
      setOvpnConfigPath(''); setOvpnProtocol('udp'); setOvpnConfigContent('');
      setWgConfigContent(''); setNetbirdSetupKey(''); setNetbirdMgmtUrl('');
    }
  }, [connection, open]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const payload: VPNConnectionCreate = {
        name: name.trim(),
        vpn_type: vpnType,
        endpoint: endpoint || undefined,
        port: port ? Number(port) : undefined,
        local_ip: localIp || undefined,
        remote_ip: remoteIp || undefined,
        allowed_ips: allowedIps ? allowedIps.split(',').map(s => s.trim()).filter(Boolean) : undefined,
        dns_servers: dnsServers ? dnsServers.split(',').map(s => s.trim()).filter(Boolean) : undefined,
        openvpn_config_path: vpnType === 'openvpn' ? ovpnConfigPath || undefined : undefined,
        openvpn_protocol: vpnType === 'openvpn' ? ovpnProtocol : undefined,
        openvpn_config_content: vpnType === 'openvpn' ? ovpnConfigContent || undefined : undefined,
        wireguard_config_content: vpnType === 'wireguard' ? wgConfigContent || undefined : undefined,
        netbird_setup_key: vpnType === 'netbird' ? netbirdSetupKey || undefined : undefined,
        netbird_management_url: vpnType === 'netbird' ? netbirdMgmtUrl || undefined : undefined,
      };
      if (isEdit && connection) {
        // An emptied field goes out as null (a list as []): a missing one is kept by the server, which then answered
        // "updated" for a change it never made. Only for the fields this form shows filled. The write-only ones open
        // empty and stay missing when left so, because null deletes the stored secret. The type cannot be changed.
        const cleared = (stored: unknown) => (stored ? null : undefined);
        const patch: VPNConnectionPatch = {
          ...payload,
          vpn_type: undefined,
          endpoint: payload.endpoint ?? cleared(connection.endpoint),
          port: payload.port ?? cleared(connection.port),
          local_ip: payload.local_ip ?? cleared(connection.local_ip),
          remote_ip: payload.remote_ip ?? cleared(connection.remote_ip),
          allowed_ips: payload.allowed_ips ?? (connection.allowed_ips?.length ? [] : undefined),
          dns_servers: payload.dns_servers ?? (connection.dns_servers?.length ? [] : undefined),
          netbird_management_url: payload.netbird_management_url
            ?? (vpnType === 'netbird' ? cleared(connection.netbird_management_url) : undefined),
        };
        return (await vpnApi.updateConnection(connection.id, patch)).data;
      }
      return (await vpnApi.createConnection(payload)).data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['vpnConnections'] });
      toast({
        title: isEdit ? t('VPNPage.connectionForm.updatedToast') : t('VPNPage.connectionForm.createdToast'),
        description: isEdit ? t('VPNPage.connectionForm.updatedDesc', { name }) : t('VPNPage.connectionForm.createdDesc', { name }),
      });
      onOpenChange(false);
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.common.error'), description: getApiErrorMessage(err, t('VPNPage.connectionForm.saveFailed')), variant: 'destructive' });
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('VPNPage.connectionForm.editTitle') : t('VPNPage.connectionForm.newTitle')}</DialogTitle>
          <DialogDescription>
            {isEdit ? t('VPNPage.connectionForm.editDescription') : t('VPNPage.connectionForm.newDescription')}
          </DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); saveMutation.mutate(); }}>

        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label>{t('VPNPage.connectionForm.connectionName')}</Label>
            <Input aria-label={t('VPNPage.connectionForm.connectionName')} value={name} onChange={e => setName(e.target.value)} placeholder={t('VPNPage.connectionForm.connectionNamePlaceholder')} />
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.connectionForm.vpnProvider')}</Label>
            <Select value={vpnType} onValueChange={(v) => setVpnType(v as VPNType)} disabled={isEdit}>
              <SelectTrigger aria-label={t('VPNPage.connectionForm.vpnProvider')}><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="tailscale">Tailscale</SelectItem>
                <SelectItem value="wireguard">WireGuard</SelectItem>
                <SelectItem value="openvpn">OpenVPN</SelectItem>
                <SelectItem value="netbird">NetBird</SelectItem>
                <SelectItem value="ipsec">IPsec</SelectItem>
                <SelectItem value="zerotier">ZeroTier</SelectItem>
                <SelectItem value="generic">{t('VPNPage.connectionForm.generic')}</SelectItem>
              </SelectContent>
            </Select>
            {isEdit && <p className="text-xs text-muted-foreground">{t('VPNPage.connectionForm.providerFixed')}</p>}
            {RECORD_ONLY_TYPES.includes(vpnType) && (
              <p className="text-xs text-warning">{t('VPNPage.connectionForm.recordOnly')}</p>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-2">
              <Label>{t('VPNPage.connectionForm.endpoint')}</Label>
              <Input verbatim aria-label={t('VPNPage.connectionForm.endpoint')} value={endpoint} onChange={e => setEndpoint(e.target.value)} placeholder="vpn.example.com" />
            </div>
            <div className="space-y-2">
              <Label>{t('VPNPage.connectionForm.port')}</Label>
              <IntegerInput aria-label={t('VPNPage.connectionForm.port')} value={port ? Number(port) : null} onValueChange={n => setPort(String(n))} onClear={() => setPort('')} placeholder="51820" min={1} max={65535} />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-2">
              <Label>{t('VPNPage.connectionForm.localIp')}</Label>
              <CheckedInput check="address" aria-label={t('VPNPage.connectionForm.localIp')} value={localIp} onChange={e => setLocalIp(e.target.value)} placeholder="10.0.0.2" />
            </div>
            <div className="space-y-2">
              <Label>{t('VPNPage.connectionForm.remoteIp')}</Label>
              <CheckedInput check="address" aria-label={t('VPNPage.connectionForm.remoteIp')} value={remoteIp} onChange={e => setRemoteIp(e.target.value)} placeholder="10.0.0.1" />
            </div>
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.connectionForm.allowedIps')}</Label>
            <CheckedInput check="networkList" aria-label={t('VPNPage.connectionForm.allowedIps')} value={allowedIps} onChange={e => setAllowedIps(e.target.value)} placeholder="10.0.0.0/24, 192.168.1.0/24" />
            <p className="text-xs text-muted-foreground">{t('VPNPage.connectionForm.allowedIpsHelp')}</p>
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.connectionForm.dnsServers')}</Label>
            <Input verbatim aria-label={t('VPNPage.connectionForm.dnsServers')} value={dnsServers} onChange={e => setDnsServers(e.target.value)} placeholder="1.1.1.1, 8.8.8.8" />
          </div>

          {/* OpenVPN-specific */}
          {vpnType === 'openvpn' && (
            <div className="space-y-3 p-3 rounded-lg border bg-orange-500/5">
              <h3 className="text-sm font-medium text-orange-700 dark:text-orange-400">{t('VPNPage.connectionForm.openvpnSettings')}</h3>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.ovpnConfigContent')}</Label>
                <Textarea spellCheck={false} aria-label={t('VPNPage.connectionForm.ovpnConfigContent')}
                  value={ovpnConfigContent}
                  onChange={e => setOvpnConfigContent(e.target.value)}
                  placeholder={'client\nremote vpn.example.com 1194\nproto udp\ncipher AES-256-CBC\n<ca>...</ca>\n<cert>...</cert>\n<key>...</key>'}
                  className="font-mono text-xs"
                  rows={8}
                />
                <p className="text-xs text-muted-foreground">{isEdit ? t('VPNPage.connectionForm.configKeepHelp') : t('VPNPage.connectionForm.ovpnConfigContentHelp')}</p>
              </div>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.protocol')}</Label>
                <Select value={ovpnProtocol} onValueChange={setOvpnProtocol}>
                  <SelectTrigger aria-label={t('VPNPage.connectionForm.protocol')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="udp">UDP</SelectItem>
                    <SelectItem value="tcp">TCP</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          )}

          {/* WireGuard-specific */}
          {vpnType === 'wireguard' && (
            <div className="space-y-3 p-3 rounded-lg border bg-purple-500/5">
              <h3 className="text-sm font-medium text-purple-700 dark:text-purple-400">{t('VPNPage.connectionForm.wireguardSettings')}</h3>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.wgConfigContent')}</Label>
                <Textarea spellCheck={false} aria-label={t('VPNPage.connectionForm.wgConfigContent')}
                  value={wgConfigContent}
                  onChange={e => setWgConfigContent(e.target.value)}
                  placeholder={'[Interface]\nPrivateKey = ...\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.0.0.0/24'}
                  className="font-mono text-xs"
                  rows={8}
                />
                <p className="text-xs text-muted-foreground">{isEdit ? t('VPNPage.connectionForm.configKeepHelp') : t('VPNPage.connectionForm.wgConfigContentHelp')}</p>
              </div>
            </div>
          )}

          {/* Netbird-specific */}
          {vpnType === 'netbird' && (
            <div className="space-y-3 p-3 rounded-lg border bg-teal-500/5">
              <h3 className="text-sm font-medium text-teal-700 dark:text-teal-400">{t('VPNPage.connectionForm.netbirdSettings')}</h3>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.setupKey')}</Label>
                <Input aria-label={t('VPNPage.connectionForm.setupKey')} value={netbirdSetupKey} onChange={e => setNetbirdSetupKey(e.target.value)} placeholder={t('VPNPage.connectionForm.setupKeyPlaceholder')} type="password" autoComplete="new-password" />
                {isEdit && <p className="text-xs text-muted-foreground">{t('VPNPage.connectionForm.setupKeyKeepHelp')}</p>}
              </div>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.managementUrl')}</Label>
                <Input inputMode="url" verbatim aria-label={t('VPNPage.connectionForm.managementUrl')} value={netbirdMgmtUrl} onChange={e => setNetbirdMgmtUrl(e.target.value)} placeholder="https://api.netbird.io" />
              </div>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('VPNPage.common.cancel')}</Button>
          <Button type="submit" disabled={saveMutation.isPending || !name.trim() || netProblem('address', localIp) || netProblem('address', remoteIp) || netProblem('networkList', addedEntries(allowedIps, connection?.allowed_ips))}>
            {saveMutation.isPending ? t('VPNPage.common.saving') : isEdit ? t('VPNPage.connectionForm.updateConnection') : t('VPNPage.connectionForm.createConnection')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ─── Delete Confirmation Dialog ──────────────────────────────────────────────

function DeleteConnectionDialog({
  open,
  onOpenChange,
  connection,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  connection: VPNConnection | null;
}) {
  const { t } = useTranslation('vpn');
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const deleteMutation = useMutation({
    mutationFn: async () => {
      if (!connection) return;
      await vpnApi.deleteConnection(connection.id);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['vpnConnections'] });
      toast({ title: t('VPNPage.deleteDialog.deletedToast'), description: t('VPNPage.deleteDialog.deletedDesc', { name: connection?.name }) });
      onOpenChange(false);
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.common.error'), description: getApiErrorMessage(err, t('VPNPage.deleteDialog.deleteFailed')), variant: 'destructive' });
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('VPNPage.deleteDialog.title')}</DialogTitle>
          <DialogDescription>
            {t('VPNPage.deleteDialog.confirmPrefix')} <strong>{connection?.name}</strong>{t('VPNPage.deleteDialog.confirmSuffix')}
          </DialogDescription>
        </DialogHeader>
        {/* What the server does with the live connection (vpn.py, delete_connection): it takes these three down, and
            leaves a Tailscale node joined. Any other type is a record only. */}
        {connection && ['wireguard', 'openvpn', 'netbird'].includes(connection.vpn_type) && (
          <p className="text-sm text-warning">{t('VPNPage.deleteDialog.takesDown')}</p>
        )}
        {connection?.vpn_type === 'tailscale' && connection.status === 'connected' && (
          <p className="text-sm text-muted-foreground">{t('VPNPage.deleteDialog.staysConnected')}</p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{t('VPNPage.common.cancel')}</Button>
          <Button variant="destructive" onClick={() => deleteMutation.mutate()} disabled={deleteMutation.isPending}>
            {deleteMutation.isPending ? t('VPNPage.deleteDialog.deleting') : t('VPNPage.common.delete')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** A ping goes to an address of the caller's choosing: the server also asks for a site where the account may write. */
const useMayPing = () => useMayWrite('vpn:read', undefined, 'write');

// ─── Tailscale Node Card ─────────────────────────────────────────────────────

function TailscaleNodeCard({
  node,
  offLabel,
  onPing,
  isPinging,
}: {
  node: TailscaleNode;
  /** For this server's own node while Tailscale does not run or nobody signed it in: it calls itself online then too. */
  offLabel?: string;
  onPing: (hostname: string) => void;
  isPinging: boolean;
}) {
  const { t } = useTranslation('vpn');
  const mayPing = useMayPing();
  const status = offLabel ? 'offline' : node.status;
  const StatusIcon = statusIcons[status] || Activity;
  const isOnline = !offLabel && (node.status === 'online' || node.online);
  const tailscaleIp = node.tailscale_ip || node.tailscale_ips?.[0];
  const tailscaleIpv6 = node.tailscale_ips?.find((ip) => ip.includes(':') && ip !== tailscaleIp);

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <Card className="h-full hover:border-primary/30 transition-colors">
        <CardContent noOffset className="p-4">
          <div className="flex items-start justify-between gap-2 mb-4">
            <div className="flex min-w-0 items-center gap-3">
              <div className={`p-2 rounded-lg ${isOnline ? 'bg-success/10' : 'bg-muted'}`}>
                <Server className={`h-5 w-5 ${isOnline ? 'text-success' : 'text-muted-foreground'}`} />
              </div>
              <div className="min-w-0">
                <div className="truncate font-medium" title={node.name}>{node.name}</div>
                <div className="truncate text-xs text-muted-foreground font-mono" title={node.dns_name}>{node.dns_name}</div>
              </div>
            </div>
            <Badge variant="outline" className={`shrink-0 ${statusColors[status]}`}>
              <StatusIcon className="mr-1 h-3 w-3" />
              {isOnline ? t('VPNPage.common.online') : offLabel ?? t('VPNPage.common.offline')}
            </Badge>
          </div>

          <div className="space-y-2 text-sm">
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">{t('VPNPage.tailscaleNode.tailscaleIp')}</span>
              <span className="min-w-0 break-words text-right font-mono">{tailscaleIp || t('VPNPage.common.na')}</span>
            </div>
            {tailscaleIpv6 && (
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">{t('VPNPage.tailscaleNode.tailscaleIpv6')}</span>
                <span className="min-w-0 wrap-anywhere text-right font-mono">{tailscaleIpv6}</span>
              </div>
            )}
            {node.public_ip && (
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">{t('VPNPage.tailscaleNode.publicIp')}</span>
                <span className="min-w-0 break-words text-right font-mono">{node.public_ip}</span>
              </div>
            )}
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">{t('VPNPage.tailscaleNode.os')}</span>
              <span className="min-w-0 break-words text-right">{node.os}</span>
            </div>
            {node.relay && (
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">{t('VPNPage.tailscaleNode.relay')}</span>
                <span className="min-w-0 break-words text-right">{node.relay}</span>
              </div>
            )}
          </div>

          {node.advertised_routes && node.advertised_routes.length > 0 && (
            <div className="mt-4 pt-4 border-t">
              <div className="text-xs text-muted-foreground mb-2">{t('VPNPage.tailscaleNode.advertisedRoutes')}</div>
              <div className="flex flex-wrap gap-1">
                {node.advertised_routes.map((route) => (
                  <Badge key={route} variant="secondary" className="text-xs font-mono">{route}</Badge>
                ))}
              </div>
            </div>
          )}

          {node.tags && node.tags.length > 0 && (
            <div className="mt-4 pt-4 border-t">
              <div className="text-xs text-muted-foreground mb-2">{t('VPNPage.tailscaleNode.tags')}</div>
              <div className="flex flex-wrap gap-1">
                {node.tags.map((tag) => (
                  <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                ))}
              </div>
            </div>
          )}

          <div className="mt-4 pt-4 border-t flex gap-2">
            <Button variant="outline" size="sm" className="flex-1" aria-label={t('VPNPage.common.named', { action: t('VPNPage.common.ping'), name: node.name })} onClick={() => onPing(node.name)} disabled={!mayPing || !isOnline || isPinging}>
              {isPinging ? <RefreshCw className="mr-1 h-3 w-3 animate-spin" /> : <Activity className="mr-1 h-3 w-3" />}
              {t('VPNPage.common.ping')}
            </Button>
          </div>
        </CardContent>
      </Card>
    </motion.div>
  );
}

// ─── Netbird Peer Card ───────────────────────────────────────────────────────

function NetbirdPeerCard({
  peer,
  onPing,
  isPinging,
}: {
  peer: NetbirdPeer;
  onPing: (target: string) => void;
  isPinging: boolean;
}) {
  const { t } = useTranslation('vpn');
  const mayPing = useMayPing();
  const isOnline = peer.status === 'connected' || peer.status === 'online';

  return (
    <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3 }}>
      <Card className="h-full hover:border-primary/30 transition-colors">
        <CardContent noOffset className="p-4">
          <div className="flex items-start justify-between gap-2 mb-4">
            <div className="flex min-w-0 items-center gap-3">
              <div className={`p-2 rounded-lg ${isOnline ? 'bg-teal-500/10' : 'bg-muted'}`}>
                <Network className={`h-5 w-5 ${isOnline ? 'text-teal-500' : 'text-muted-foreground'}`} />
              </div>
              <div className="min-w-0">
                <div className="truncate font-medium" title={peer.name}>{peer.name}</div>
                <div className="truncate text-xs text-muted-foreground font-mono" title={peer.hostname}>{peer.hostname}</div>
              </div>
            </div>
            <Badge variant="outline" className={`shrink-0 ${isOnline ? statusColors.connected : statusColors.disconnected}`}>
              {isOnline ? <CheckCircle className="mr-1 h-3 w-3" /> : <XCircle className="mr-1 h-3 w-3" />}
              {vpnStatusLabel(t, peer.status)}
            </Badge>
          </div>

          <div className="space-y-2 text-sm">
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">{t('VPNPage.netbirdPeer.ipAddress')}</span>
              <span className="min-w-0 break-words text-right font-mono">{peer.ip}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-muted-foreground">{t('VPNPage.netbirdPeer.connection')}</span>
              <span className="min-w-0 break-words text-right">{/* The server's `direct` is false for a peer without any connection, too. */}
                {!isOnline ? '-' : peer.direct ? t('VPNPage.netbirdPeer.directP2P') : (peer.relay ? t('VPNPage.netbirdPeer.relayWith', { relay: peer.relay }) : t('VPNPage.netbirdPeer.relay'))}</span>
            </div>
            {peer.last_handshake && (
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">{t('VPNPage.netbirdPeer.lastHandshake')}</span>
                <span className="min-w-0 break-words text-right">{formatDateTime(new Date(peer.last_handshake))}</span>
              </div>
            )}
          </div>

          {peer.routes && peer.routes.length > 0 && (
            <div className="mt-4 pt-4 border-t">
              <div className="text-xs text-muted-foreground mb-2">{t('VPNPage.netbirdPeer.routes')}</div>
              <div className="flex flex-wrap gap-1">
                {peer.routes.map((route) => (
                  <Badge key={route} variant="secondary" className="text-xs font-mono">{route}</Badge>
                ))}
              </div>
            </div>
          )}

          <div className="mt-4 pt-4 border-t flex gap-2">
            <Button variant="outline" size="sm" className="flex-1" aria-label={t('VPNPage.common.named', { action: t('VPNPage.common.ping'), name: peer.name })} onClick={() => onPing(peer.ip)} disabled={!mayPing || !isOnline || isPinging}>
              {isPinging ? <RefreshCw className="mr-1 h-3 w-3 animate-spin" /> : <Activity className="mr-1 h-3 w-3" />}
              {t('VPNPage.common.ping')}
            </Button>
          </div>
        </CardContent>
      </Card>
    </motion.div>
  );
}

// ─── Site VPN Configuration Dialog (enhanced) ────────────────────────────────

/** The types this form can set up; a stored one outside the list is offered too, so a save does not replace it. */
const SITE_VPN_TYPES: readonly string[] = ['tailscale', 'wireguard', 'openvpn', 'netbird'];

function SiteVPNConfigDialog({
  open,
  onOpenChange,
  site,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  site: Site;
}) {
  const { t } = useTranslation('vpn');
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t('VPNPage.siteConfig.title', { name: site.name })}</DialogTitle>
          <DialogDescription>{t('VPNPage.siteConfig.description')}</DialogDescription>
        </DialogHeader>
        <SiteVPNConfigLoader site={site} onClose={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  );
}

/**
 * The form mounts only when the stored configuration has been read. It used to open empty, as Tailscale, and Save
 * wrote that over what the site had.
 */
function SiteVPNConfigLoader({ site, onClose }: { site: Site; onClose: () => void }) {
  const { t } = useTranslation('vpn');
  const { data: config, isError, error, refetch } = useQuery({
    queryKey: ['siteVpnConfig', site.id],
    queryFn: async (): Promise<SiteVPNConfig | null> => {
      try {
        return (await vpnApi.getSiteConfig(site.id)).data ?? null;
      } catch (err) {
        if (isNotFoundError(err)) return null; // no configuration yet
        throw err;
      }
    },
    // Read once per opening: nothing cached from before, and no reload under what is being typed.
    gcTime: 0,
    staleTime: 'static',
  });

  if (isError) return <ErrorState error={error} onRetry={() => void refetch()} />;
  if (config === undefined) {
    return (
      <div role="status" aria-label={t('common:loading')} className="space-y-4 py-2">
        {[1, 2, 3].map((i) => <Skeleton key={i} className="h-14 w-full" />)}
      </div>
    );
  }
  return <SiteVPNConfigForm key={config?.id ?? 'new'} site={site} config={config} onClose={onClose} />;
}

function SiteVPNConfigForm({
  site,
  config,
  onClose,
}: {
  site: Site;
  config: SiteVPNConfig | null;
  onClose: () => void;
}) {
  const { t } = useTranslation('vpn');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [vpnType, setVpnType] = useState(config?.vpn_type || 'tailscale');
  const [tailscaleHostname, setTailscaleHostname] = useState(config?.tailscale_hostname || config?.tailscale_node || '');
  const [wireguardInterface, setWireguardInterface] = useState(config?.wireguard_interface || '');
  const [remoteSubnets, setRemoteSubnets] = useState(config?.remote_subnets?.join(', ') || '');
  const [healthCheckIp, setHealthCheckIp] = useState(config?.health_check_ip || '');
  // OpenVPN
  const [ovpnConfigPath, setOvpnConfigPath] = useState(config?.openvpn_config_path || '');
  const [ovpnProtocol, setOvpnProtocol] = useState(config?.openvpn_protocol || 'udp');
  // Netbird
  const [netbirdPeerId, setNetbirdPeerId] = useState(config?.netbird_peer_id || '');
  const [netbirdGroup, setNetbirdGroup] = useState(config?.netbird_group || '');

  const typeOptions = config?.vpn_type && !SITE_VPN_TYPES.includes(config.vpn_type)
    ? [...SITE_VPN_TYPES, config.vpn_type]
    : SITE_VPN_TYPES;

  const updateMutation = useMutation({
    mutationFn: async () => {
      // The server keeps a value that is missing or null, so a field that was filled and is now empty goes out as "".
      const text = (value: string, stored?: string | null) => value || (stored ? '' : undefined);
      const data: Partial<SiteVPNConfig> = {
        vpn_type: vpnType,
        tailscale_hostname: vpnType === 'tailscale' ? text(tailscaleHostname, config?.tailscale_hostname) : undefined,
        tailscale_node: vpnType === 'tailscale' ? text(tailscaleHostname, config?.tailscale_node) : undefined,
        wireguard_interface: vpnType === 'wireguard' ? text(wireguardInterface, config?.wireguard_interface) : undefined,
        health_check_ip: text(healthCheckIp, config?.health_check_ip),
        remote_subnets: remoteSubnets.split(',').map((s: string) => s.trim()).filter(Boolean),
        openvpn_config_path: vpnType === 'openvpn' ? text(ovpnConfigPath, config?.openvpn_config_path) : undefined,
        openvpn_protocol: vpnType === 'openvpn' ? ovpnProtocol : undefined,
        netbird_peer_id: vpnType === 'netbird' ? text(netbirdPeerId, config?.netbird_peer_id) : undefined,
        netbird_group: vpnType === 'netbird' ? text(netbirdGroup, config?.netbird_group) : undefined,
      };
      return (await vpnApi.updateSiteConfig(site.id, data)).data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs'] });
      queryClient.invalidateQueries({ queryKey: ['vpn', 'dashboard'] });
      toast({ title: t('VPNPage.siteConfig.updatedToast'), description: t('VPNPage.siteConfig.updatedDesc', { name: site.name }) });
      onClose();
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.common.error'), description: getApiErrorMessage(err, t('VPNPage.siteConfig.saveFailed')), variant: 'destructive' });
    },
  });

  return (
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); updateMutation.mutate(); }}>

        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label>{t('VPNPage.siteConfig.vpnType')}</Label>
            <Select value={vpnType} onValueChange={setVpnType}>
              <SelectTrigger aria-label={t('VPNPage.siteConfig.vpnType')}><SelectValue /></SelectTrigger>
              <SelectContent>
                {typeOptions.map((type) => <SelectItem key={type} value={type}>{vpnTypeLabel(type)}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>

          {vpnType === 'tailscale' && (
            <div className="space-y-2">
              <Label>{t('VPNPage.siteConfig.tailscaleHostname')}</Label>
              <Input verbatim aria-label={t('VPNPage.siteConfig.tailscaleHostname')} value={tailscaleHostname} onChange={e => setTailscaleHostname(e.target.value)} placeholder={t('VPNPage.siteConfig.tailscaleHostnamePlaceholder')} />
              <p className="text-xs text-muted-foreground">{t('VPNPage.siteConfig.tailscaleHostnameHelp')}</p>
            </div>
          )}

          {vpnType === 'wireguard' && (
            <div className="space-y-2">
              <Label>{t('VPNPage.siteConfig.wireguardInterface')}</Label>
              <Input verbatim aria-label={t('VPNPage.siteConfig.wireguardInterface')} value={wireguardInterface} onChange={e => setWireguardInterface(e.target.value)} placeholder={t('VPNPage.siteConfig.wireguardInterfacePlaceholder')} />
            </div>
          )}

          {vpnType === 'openvpn' && (
            <div className="space-y-3 p-3 rounded-lg border bg-orange-500/5">
              <h3 className="text-sm font-medium text-orange-700 dark:text-orange-400">{t('VPNPage.connectionForm.openvpnSettings')}</h3>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.configFilePath')}</Label>
                <Input verbatim aria-label={t('VPNPage.connectionForm.configFilePath')} value={ovpnConfigPath} onChange={e => setOvpnConfigPath(e.target.value)} placeholder="/etc/openvpn/client/office.conf" />
              </div>
              <div className="space-y-2">
                <Label>{t('VPNPage.connectionForm.protocol')}</Label>
                <Select value={ovpnProtocol} onValueChange={setOvpnProtocol}>
                  <SelectTrigger aria-label={t('VPNPage.connectionForm.protocol')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="udp">UDP</SelectItem>
                    <SelectItem value="tcp">TCP</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          )}

          {vpnType === 'netbird' && (
            <div className="space-y-3 p-3 rounded-lg border bg-teal-500/5">
              <h3 className="text-sm font-medium text-teal-700 dark:text-teal-400">{t('VPNPage.connectionForm.netbirdSettings')}</h3>
              <div className="space-y-2">
                <Label>{t('VPNPage.siteConfig.peerId')}</Label>
                <Input verbatim aria-label={t('VPNPage.siteConfig.peerId')} value={netbirdPeerId} onChange={e => setNetbirdPeerId(e.target.value)} placeholder={t('VPNPage.siteConfig.peerIdPlaceholder')} />
              </div>
              <div className="space-y-2">
                <Label>{t('VPNPage.siteConfig.networkGroup')}</Label>
                <Input verbatim aria-label={t('VPNPage.siteConfig.networkGroup')} value={netbirdGroup} onChange={e => setNetbirdGroup(e.target.value)} placeholder={t('VPNPage.siteConfig.networkGroupPlaceholder')} />
              </div>
            </div>
          )}

          <div className="space-y-2">
            <Label>{t('VPNPage.siteConfig.remoteSubnets')}</Label>
            <CheckedInput check="networkList" aria-label={t('VPNPage.siteConfig.remoteSubnets')} value={remoteSubnets} onChange={e => setRemoteSubnets(e.target.value)} placeholder={t('VPNPage.siteConfig.remoteSubnetsPlaceholder')} />
            <p className="text-xs text-muted-foreground">{t('VPNPage.siteConfig.remoteSubnetsHelp')}</p>
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.siteConfig.healthCheckIp')}</Label>
            <Input verbatim aria-label={t('VPNPage.siteConfig.healthCheckIp')} value={healthCheckIp} onChange={e => setHealthCheckIp(e.target.value)} placeholder={t('VPNPage.siteConfig.healthCheckIpPlaceholder')} />
            <p className="text-xs text-muted-foreground">{t('VPNPage.siteConfig.healthCheckIpHelp')}</p>
          </div>
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>{t('VPNPage.common.cancel')}</Button>
          <Button type="submit" disabled={updateMutation.isPending || netProblem('networkList', addedEntries(remoteSubnets, config?.remote_subnets))}>
            {updateMutation.isPending ? t('VPNPage.common.saving') : t('VPNPage.siteConfig.saveConfiguration')}
          </Button>
        </DialogFooter>
        </form>
  );
}

// ─── Create Tunnel Template Dialog ───────────────────────────────────────────

function CreateTemplateDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useTranslation('vpn');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [vpnType, setVpnType] = useState<'ipsec' | 'wireguard' | 'openvpn'>('wireguard');
  const [topology, setTopology] = useState<'hub_spoke' | 'full_mesh' | 'point_to_point'>('point_to_point');
  const [defaultSubnets, setDefaultSubnets] = useState('');

  useEffect(() => {
    if (open) {
      setName('');
      setVpnType('wireguard');
      setTopology('point_to_point');
      setDefaultSubnets('');
    }
  }, [open]);

  const createMutation = useMutation({
    mutationFn: async () => {
      const payload: VPNTunnelTemplateCreate = {
        name: name.trim(),
        vpn_type: vpnType,
        topology,
        default_subnets: defaultSubnets ? defaultSubnets.split(',').map(s => s.trim()).filter(Boolean) : undefined,
      };
      return (await vpnApi.orchestration.createTemplate(payload)).data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['vpnTunnelTemplates'] });
      toast({ title: t('VPNPage.templateDialog.createdToast'), description: t('VPNPage.templateDialog.createdDesc', { name }) });
      onOpenChange(false);
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.common.error'), description: getApiErrorMessage(err, t('VPNPage.templateDialog.createFailed')), variant: 'destructive' });
    },
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t('VPNPage.templateDialog.title')}</DialogTitle>
          <DialogDescription>{t('VPNPage.templateDialog.description')}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createMutation.mutate(); }}>

        <div className="space-y-4 py-2">
          <div className="space-y-2">
            <Label>{t('VPNPage.templateDialog.templateName')}</Label>
            <Input aria-label={t('VPNPage.templateDialog.templateName')} value={name} onChange={e => setName(e.target.value)} placeholder={t('VPNPage.templateDialog.templateNamePlaceholder')} />
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.templateDialog.vpnType')}</Label>
            <Select value={vpnType} onValueChange={(v) => setVpnType(v as 'ipsec' | 'wireguard' | 'openvpn')}>
              <SelectTrigger aria-label={t('VPNPage.templateDialog.vpnType')}><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="wireguard">WireGuard</SelectItem>
                <SelectItem value="ipsec">IPsec</SelectItem>
                <SelectItem value="openvpn">OpenVPN</SelectItem>
              </SelectContent>
            </Select>
            {vpnType !== 'wireguard' && (
              <p role="status" className="text-xs text-warning">{t('VPNPage.templateDialog.typeNotPushed')}</p>
            )}
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.templateDialog.topology')}</Label>
            <Select value={topology} onValueChange={(v) => setTopology(v as 'hub_spoke' | 'full_mesh' | 'point_to_point')}>
              <SelectTrigger aria-label={t('VPNPage.templateDialog.topology')}><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="point_to_point">{t('VPNPage.templateDialog.topologyPointToPoint')}</SelectItem>
                <SelectItem value="hub_spoke">{t('VPNPage.templateDialog.topologyHubSpoke')}</SelectItem>
                <SelectItem value="full_mesh">{t('VPNPage.templateDialog.topologyFullMesh')}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-2">
            <Label>{t('VPNPage.templateDialog.defaultSubnets')}</Label>
            <CheckedInput check="networkList" aria-label={t('VPNPage.templateDialog.defaultSubnets')} value={defaultSubnets} onChange={e => setDefaultSubnets(e.target.value)} placeholder="10.0.0.0/24, 192.168.0.0/24" />
            <p className="text-xs text-muted-foreground">{t('VPNPage.templateDialog.defaultSubnetsHelp')}</p>
          </div>
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('VPNPage.common.cancel')}</Button>
          <Button type="submit" disabled={createMutation.isPending || !name.trim() || netProblem('networkList', defaultSubnets)}>
            {createMutation.isPending ? t('VPNPage.templateDialog.creating') : t('VPNPage.templateDialog.createTemplate')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ─── Main VPN Page ───────────────────────────────────────────────────────────

const VPN_TAB_VALUES = [
  'overview', 'connections', 'discovery', 'tailscale', 'netbird', 'sites',
  'events', 'metrics', 'tunnels', 'topology', 'conflicts', 'certificates',
] as const;

export default function VPNPage() {
  const { t } = useTranslation('vpn');
  // The server's own rules: vpn.py and vpn_orchestration.py, and discovery.py for adopting a discovered device.
  const mayWrite = useMayWrite('vpn:write');
  const mayAdopt = useMayWrite('discovery:write');
  // The settings of a site and a tunnel belong to their sites: "write" is needed there, for a tunnel at both ends.
  const mayWriteAt = useMayWriteAt();
  const mayChangeSite = (siteId: string) => mayWriteAt('vpn:write', siteId);
  const mayChangeTunnel = (tunnel: { site_a_id: string; site_b_id: string }) => mayChangeSite(tunnel.site_a_id) && mayChangeSite(tunnel.site_b_id);
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const confirm = useConfirm();
  const ask = useAskedRequest();
  const recordOnly = useRecordOnly();
  const { tab: tabParam } = useParams<{ tab?: string }>();
  const activeTab =
    (VPN_TAB_VALUES as readonly string[]).includes(tabParam ?? '') ? (tabParam as string) : 'overview';
  const [pingingNode, setPingingNode] = useState<string | null>(null);
  const [configDialogOpen, setConfigDialogOpen] = useState(false);
  const [selectedSite, setSelectedSite] = useState<Site | null>(null);
  // Connection CRUD dialogs
  const [connectionFormOpen, setConnectionFormOpen] = useState(false);
  const [editingConnection, setEditingConnection] = useState<VPNConnection | null>(null);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [deletingConnection, setDeletingConnection] = useState<VPNConnection | null>(null);
  const [actioningIds, setActioningIds] = useState<Set<string>>(new Set());
  // Events filter
  const [severityFilter, setSeverityFilter] = useRememberedState<string>('severityFilter', 'all');
  // Tunnels
  const [createTemplateOpen, setCreateTemplateOpen] = useState(false);

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ── Queries ──

  const {
    data: connections,
    isLoading: connectionsLoading,
    isError: connectionsError,
    refetch: refetchConnections,
  } = useQuery({
    queryKey: ['vpnConnections'],
    queryFn: async () => (await vpnApi.listConnections()).data,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
  });

  const {
    data: tailscaleStatus,
    isLoading: tailscaleLoading,
    isError: tailscaleError,
  } = useQuery({
    queryKey: ['tailscaleStatus'],
    queryFn: async () => (await vpnApi.tailscale.getStatus()).data,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
  });

  // "Stopped" is tailscaled's own state for a node taken down with Disconnect
  // (no daemon reads "NotRunning"). The server runs a bare `tailscale up`,
  // which keeps every preference the node has.
  const tailscaleReconnectMutation = useMutation({
    mutationFn: async () => (await vpnApi.tailscale.setup.reconnect()).data,
    onSuccess: (data) => {
      toast({
        title: data.success ? t('VPNPage.overview.reconnected') : t('VPNPage.toasts.actionFailed'),
        description: data.message,
        variant: data.success ? undefined : 'destructive',
      });
      queryClient.invalidateQueries({ queryKey: ['tailscaleStatus'] });
      queryClient.invalidateQueries({ queryKey: ['tailscaleSetupStatus'] });
    },
    onError: (err: unknown) => {
      toast({ title: t('VPNPage.common.error'), description: getApiErrorMessage(err, t('VPNPage.overview.reconnectFailed')), variant: 'destructive' });
    },
  });

  const {
    data: netbirdStatus,
    isLoading: netbirdLoading,
    isError: netbirdError,
    refetch: refetchNetbird,
  } = useQuery({
    queryKey: ['netbirdStatus'],
    queryFn: async () => (await vpnApi.netbird.getStatus()).data,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
  });

  // The shared site-list query (see sitePickerQuery): the bare ['sites'] key had other fetches elsewhere.
  const { data: sitesData, isError: sitesError, isLoading: sitesLoading, refetch: refetchSites } = useQuery(sitePickerQuery);
  const sites: Site[] = sitesData?.items || [];

  const { data: vpnDashboard, isError: vpnDashboardError } = useQuery({
    queryKey: ['vpn', 'dashboard'],
    queryFn: async () => (await vpnApi.getDashboard()).data,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
  });

  // The server leaves events without a site (a connection's) out for an account limited to some sites.
  const siteLimited = useSiteLimited();

  // Events query
  const {
    data: eventsData,
    isLoading: eventsLoading,
    isError: eventsError,
    refetch: refetchEvents,
  } = useQuery({
    queryKey: ['vpnEvents', { severity: severityFilter === 'all' ? undefined : severityFilter, siteId: selectedSiteId }],
    queryFn: async () => (await vpnApi.events.list({
      site_id: selectedSiteId || undefined,
      severity: severityFilter === 'all' ? undefined : severityFilter,
      limit: 200,
    })).data,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
    enabled: activeTab === 'events',
  });

  // Metrics query
  const {
    data: aggregateMetrics,
    isLoading: metricsLoading,
    isError: metricsError,
  } = useQuery({
    queryKey: ['vpnAggregateMetrics'],
    queryFn: async () => (await vpnApi.getAggregateMetrics()).data,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
    enabled: activeTab === 'metrics',
  });

  // Tunnels queries
  const {
    data: tunnelsData,
    isLoading: tunnelsLoading,
    isError: tunnelsError,
  } = useQuery({
    queryKey: ['vpn', 'tunnels'],
    queryFn: everyTunnel,
    refetchInterval: 30000,
    refetchIntervalInBackground: false,
    enabled: activeTab === 'tunnels',
  });

  const {
    data: templatesData,
    isLoading: templatesLoading,
    isError: templatesError,
  } = useQuery({
    queryKey: ['vpnTunnelTemplates'],
    queryFn: everyTunnelTemplate,
    enabled: activeTab === 'tunnels',
  });

  // Route conflicts query
  const conflictsRead = useQuery({
    queryKey: ['vpnRouteConflicts'],
    queryFn: async () => (await vpnApi.getRouteConflicts()).data,
    refetchInterval: 60000,
    refetchIntervalInBackground: false,
    enabled: activeTab === 'conflicts',
  });
  const { data: conflictsData, isLoading: conflictsLoading } = conflictsRead;

  // Certificates query
  const certsRead = useQuery({
    queryKey: ['vpnCertsExpiring'],
    queryFn: async () => (await vpnApi.certs.getExpiring(90)).data,
    refetchInterval: 60000,
    refetchIntervalInBackground: false,
    enabled: activeTab === 'certificates',
  });
  const { data: certsData, isLoading: certsLoading } = certsRead;

  // ── Mutations ──

  const pingTailscaleMutation = useMutation({
    mutationFn: async (hostname: string) => {
      setPingingNode(hostname);
      return (await vpnApi.tailscale.ping(hostname)).data;
    },
    onSuccess: (data) => {
      toast({ title: t('VPNPage.toasts.pingResult'), description: data.reachable ? t('VPNPage.toasts.reachable', { latency: data.latency_ms }) : t('VPNPage.toasts.unreachable') });
    },
    onError: (err: Error) => {
      toast({ title: t('VPNPage.toasts.operationFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
    onSettled: () => setPingingNode(null),
  });

  const pingNetbirdMutation = useMutation({
    mutationFn: async (target: string) => {
      setPingingNode(target);
      return (await vpnApi.netbird.ping(target)).data;
    },
    onSuccess: (data) => {
      toast({ title: t('VPNPage.toasts.pingResult'), description: data.reachable ? t('VPNPage.toasts.reachable', { latency: data.latency_ms }) : t('VPNPage.toasts.unreachable') });
    },
    onError: (err: Error) => {
      toast({ title: t('VPNPage.toasts.operationFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
    onSettled: () => setPingingNode(null),
  });

  const actionMutation = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'connect' | 'disconnect' }) => {
      setActioningIds((prev) => new Set(prev).add(id));
      return (await vpnApi.connectionAction(id, action)).data;
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['vpnConnections'] });
      // A refused connect comes back as HTTP 200 with success: false.
      toast({
        title: data.success ? t('VPNPage.toasts.success') : t('VPNPage.toasts.actionFailed'),
        description: data.message,
        variant: data.success ? undefined : 'destructive',
      });
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.toasts.actionFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
    onSettled: (_d, _e, vars) => {
      setActioningIds((prev) => { const next = new Set(prev); next.delete(vars.id); return next; });
    },
  });

  const tunnelActionMutation = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'enable' | 'disable' | 'reprovision' }) => {
      return (await ask((confirmed) => vpnApi.orchestration.tunnelAction(id, action, confirmed)))?.data;
    },
    onSuccess: (data) => {
      if (!data) return;
      queryClient.invalidateQueries({ queryKey: ['vpn', 'tunnels'] });
      // A refused push comes back as HTTP 200 with success:false; showing it as
      // a plain confirmation read as if the tunnel had come up.
      if (data.success === false) {
        toast({
          title: t('VPNPage.toasts.actionFailed'),
          description: data.error_message ? `${data.message}: ${data.error_message}` : data.message,
          variant: 'destructive',
        });
        return;
      }
      // What a gateway leaves to do by hand (a preshared key to enter again) comes after "Side A:" in the answer of a
      // push that worked, and is said nowhere else.
      const toDo = /\bSide [AB]: /.test(data.message ?? '');
      toast({
        title: t('VPNPage.toasts.tunnelAction'),
        description: data.message,
        ...(toDo ? { variant: 'warning' as const, duration: 60_000 } : {}),
      });
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.toasts.actionFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const teardownMutation = useMutation({
    // Whether both gateways removed it. When one did not, FreeSDN kept the tunnel and says why.
    mutationFn: async (id: string) => {
      const answer = await ask((confirmed) => vpnApi.orchestration.teardownTunnel(id, { confirmed }));
      if (!answer) return false;
      const kept = answer.data;
      if (!kept || kept.success !== false) return true;
      await recordOnly(withoutRecordOnlyHint(kept.reason ?? t('VPNPage.toasts.teardownFailed')), () =>
        vpnApi.orchestration.teardownTunnel(id, { localOnly: true }));
      return false;
    },
    onSuccess: (removed) => {
      queryClient.invalidateQueries({ queryKey: ['vpn', 'tunnels'] });
      if (!removed) return;
      toast({ title: t('VPNPage.toasts.tunnelRemoved'), description: t('VPNPage.toasts.tunnelRemovedDesc') });
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.toasts.teardownFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const certScanMutation = useMutation({
    mutationFn: async () => (await vpnApi.certs.scan()).data,
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['vpnCertsExpiring'] });
      toast({ title: t('VPNPage.toasts.certScanComplete'), description: t('VPNPage.toasts.certScanCompleteDesc', { scanned: data.scanned, updated: data.updated, errors: data.errors }) });
    },
    onError: (err: any) => {
      toast({ title: t('VPNPage.toasts.certScanFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  // ── WebSocket VPN event listener ──

  useEffect(() => {
    function handleVpnEvent(e: Event) {
      const { type, data } = (e as CustomEvent).detail as { type: string; data: any };
      const connectionName = data?.connection_name || data?.name || '';

      switch (type) {
        case 'vpn_connection_down':
          toast({
            title: t('VPNPage.wsEvents.connectionDown'),
            description: connectionName
              ? t('VPNPage.wsEvents.connectionDownNamed', { name: connectionName })
              : t('VPNPage.wsEvents.connectionDownGeneric'),
            variant: 'destructive',
          });
          break;
        case 'vpn_connection_restored':
          toast({
            title: t('VPNPage.wsEvents.connectionRestored'),
            description: connectionName
              ? t('VPNPage.wsEvents.connectionRestoredNamed', { name: connectionName })
              : t('VPNPage.wsEvents.connectionRestoredGeneric'),
          });
          break;
        case 'vpn_health_degraded':
          toast({
            title: t('VPNPage.wsEvents.healthDegraded'),
            description: connectionName && typeof data?.latency_ms === 'number' && typeof data?.threshold_ms === 'number'
              ? t('VPNPage.wsEvents.healthDegradedNamed', {
                  name: connectionName, latency: Math.round(data.latency_ms), limit: Math.round(data.threshold_ms),
                })
              : t('VPNPage.wsEvents.healthDegradedGeneric'),
            variant: 'destructive',
          });
          break;
        case 'vpn_tunnel_status_changed': {
          const status = data?.new_status ? tunnelStatusLabel(t, data.new_status) : '';
          let description = t('VPNPage.wsEvents.tunnelStatusChangedGeneric');
          if (status && data.tunnel_name) {
            description = t('VPNPage.wsEvents.tunnelStatusChangedNamed', { name: data.tunnel_name, status });
          } else if (status) description = t('VPNPage.wsEvents.tunnelStatusChangedTo', { status });
          toast({ title: t('VPNPage.wsEvents.tunnelStatusChanged'), description });
          break;
        }
        case 'vpn_reconnect_started':
          toast({
            title: t('VPNPage.wsEvents.reconnectStarted'),
            description: connectionName
              ? t('VPNPage.wsEvents.reconnectStartedNamed', { name: connectionName })
              : t('VPNPage.wsEvents.reconnectStartedGeneric'),
          });
          break;
        case 'vpn_reconnect_exhausted':
          toast({
            title: t('VPNPage.wsEvents.reconnectFailed'),
            description: connectionName
              ? t('VPNPage.wsEvents.reconnectFailedNamed', { name: connectionName })
              : t('VPNPage.wsEvents.reconnectFailedGeneric'),
            variant: 'destructive',
          });
          break;
      }
    }

    window.addEventListener('freesdn:vpn-event', handleVpnEvent);
    return () => window.removeEventListener('freesdn:vpn-event', handleVpnEvent);
  }, [toast, t]);

  // ── Stats ──

  const activeConnections = connections?.filter(c => c.status === 'connected').length || 0;
  const totalConnections = connections?.length || 0;
  // Only the state of tailscaled counts: it calls its own node online while nobody has signed it in to a tailnet.
  const tailscaleOnline = tailscaleStatus?.connected ?? false;
  const tailscaleOff = tailscaleStatus?.backend_state === 'NeedsLogin' ? t('VPNPage.common.notSignedIn') : t('VPNPage.common.offline');
  const tailscalePeers = tailscaleStatus?.peers?.filter((p: TailscaleNode) => p.online).length || 0;
  const netbirdConnected = netbirdStatus?.connected || false;
  const netbirdPeerCount = netbirdStatus?.connected_peers || 0;
  // A read that failed with nothing cached: its cards say so instead of 0 or "Offline", which the server never said.
  const connectionsUnknown = connectionsError && !connections;
  const connectionsPending = !connections && !connectionsError;
  const tailscaleUnknown = tailscaleError && !tailscaleStatus;
  const netbirdUnknown = netbirdError && !netbirdStatus;
  // No answer yet (first read or its retries): neither online nor offline is known, so the cards say "Checking…".
  const tailscalePending = tailscaleLoading && !tailscaleStatus && !tailscaleError;
  const netbirdPending = netbirdLoading && !netbirdStatus && !netbirdError;

  // Tailscale + NetBird both use 100.64.0.0/10 and collide on one host. Warn when
  // both overlays are configured (FreeSDN runs Tailscale with --netfilter-mode=off
  // to let them coexist — see backend _resolve_tailscale_netfilter_mode).
  const overlayCoexistence =
    (connections || []).some(c => c.vpn_type === 'tailscale') &&
    (connections || []).some(c => c.vpn_type === 'netbird');

  const hasQueryError = connectionsError || tailscaleError || netbirdError || sitesError;

  const handleRefresh = () =>
    queryClient.refetchQueries({ type: 'active', predicate: (query) => REFRESH_KEYS.includes(query.queryKey[0]) });

  const handleEditConnection = (c: VPNConnection) => {
    setEditingConnection(c);
    setConnectionFormOpen(true);
  };

  const handleNewConnection = () => {
    setEditingConnection(null);
    setConnectionFormOpen(true);
  };

  const handleDeleteConnection = (c: VPNConnection) => {
    setDeletingConnection(c);
    setDeleteDialogOpen(true);
  };

  // ── Events table columns ──

  const eventColumns: DataTableColumn<VPNEvent>[] = [
    {
      id: 'time',
      header: t('VPNPage.eventColumns.time'),
      accessorKey: 'created_at',
      cell: (row) => (
        <span className="text-sm whitespace-nowrap">
          {formatDateTime(new Date(row.created_at))}
        </span>
      ),
      sortable: true,
    },
    {
      id: 'event_type',
      header: t('VPNPage.eventColumns.type'),
      accessorKey: 'event_type',
      cell: (row) => (
        <span className="text-sm font-mono">{row.event_type}</span>
      ),
      sortable: true,
    },
    {
      id: 'severity',
      header: t('VPNPage.eventColumns.severity'),
      cell: (row) => (
        <Badge variant="outline" className={`text-xs ${severityColors[row.severity] || ''}`}>
          {t(`VPNPage.severity.${row.severity}`, { defaultValue: row.severity })}
        </Badge>
      ),
      sortable: true,
    },
    {
      id: 'title',
      header: t('VPNPage.eventColumns.title'),
      accessorKey: 'title',
      cell: (row) => (
        <span className="text-sm">{row.title}</span>
      ),
    },
    {
      id: 'site',
      header: t('VPNPage.eventColumns.site'),
      accessorFn: (row) => (row.site_id ? sites.find((s) => s.id === row.site_id)?.name ?? '' : ''),
      cell: (row) => {
        if (!row.site_id) return <span className="text-muted-foreground text-sm">-</span>;
        const site = sites.find(s => s.id === row.site_id);
        return <span className="text-sm">{site?.name || row.site_id.slice(0, 8)}</span>;
      },
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: -20 }} animate={{ opacity: 1, y: 0 }}>
        <PageHeader
          title={t('VPNPage.header.title')}
          titleBadge={<CapabilityMaturityBadge capabilityId="vpn" />}
          description={t('VPNPage.header.description')}
          icon={Shield}
          onRefresh={handleRefresh}
          refreshing={connectionsLoading || tailscaleLoading || netbirdLoading}
        />
      </motion.div>

      <ViewOnlyNote show={!mayWrite && !mayAdopt} />

      {hasQueryError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('VPNPage.errors.someDataFailed')}</span>
          </CardContent>
        </Card>
      )}

      {overlayCoexistence && (
        <Card className="border-warning/50 bg-warning/5">
          <CardContent noOffset className="p-4 flex items-start gap-3">
            <AlertTriangle className="h-5 w-5 text-warning mt-0.5 shrink-0" />
            <div className="text-sm space-y-1">
              <p className="font-medium text-warning">{t('VPNPage.coexistence.title')}</p>
              <p className="text-muted-foreground">
                {/* The option stays in one piece: a line broke after its two dashes. */}
                {t('VPNPage.coexistence.body').split(/(--netfilter-mode=off)/).map((part, i) => (i % 2 ? <code key={i} className="whitespace-nowrap">{part}</code> : part))}
              </p>
              <details className="text-muted-foreground">
                <summary className="cursor-pointer w-fit">{t('VPNPage.coexistence.more')}</summary>
                <p className="mt-1 wrap-anywhere">{t('VPNPage.coexistence.tradeOff')}</p>
              </details>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Stats */}
      <StatsGrid
        columns={5}
        stats={[
          {
            title: t('VPNPage.stats.activeConnections'),
            value: connectionsPending ? '-' : activeConnections,
            icon: Shield,
            variant: 'success',
            description: connectionsPending ? t('VPNPage.common.checking') : t('VPNPage.stats.activeConnectionsDesc', { total: totalConnections }),
            unavailable: connectionsUnknown,
          },
          // A status word in the big-number slot truncated ("Connec..."): the
          // number is the peer count and the state is the subtitle.
          {
            title: t('VPNPage.stats.tailscalePeers'),
            value: tailscalePending ? '-' : tailscalePeers,
            icon: tailscaleOnline ? Wifi : WifiOff,
            variant: tailscaleOnline ? 'success' : tailscalePending ? 'primary' : 'destructive',
            description: tailscalePending ? t('VPNPage.common.checking') : tailscaleOnline ? t('VPNPage.common.connected') : tailscaleOff,
            unavailable: tailscaleUnknown,
          },
          {
            title: t('VPNPage.stats.netbirdPeers'),
            value: netbirdPending ? '-' : netbirdPeerCount,
            icon: netbirdConnected ? Network : WifiOff,
            variant: netbirdConnected ? 'success' : netbirdPending ? 'primary' : 'destructive',
            description: netbirdPending ? t('VPNPage.common.checking') : netbirdConnected ? t('VPNPage.common.connected') : t('VPNPage.common.offline'),
            unavailable: netbirdUnknown,
          },
          {
            title: t('VPNPage.stats.onlinePeers'),
            value: tailscalePending || netbirdPending ? '-' : tailscalePeers + netbirdPeerCount,
            icon: Server,
            variant: 'primary',
            description: tailscalePending || netbirdPending ? t('VPNPage.common.checking') : t('VPNPage.stats.onlinePeersDesc'),
            unavailable: tailscaleUnknown || netbirdUnknown,
          },
          {
            title: t('VPNPage.stats.sitesWithVpn'),
            value: vpnDashboard?.sites_with_vpn ?? '-',
            icon: Globe,
            variant: 'info',
            description: vpnDashboard ? t('VPNPage.stats.sitesWithVpnDesc') : t('VPNPage.common.checking'),
            unavailable: vpnDashboardError && !vpnDashboard,
          },
        ]}
      />

      {/* Tabs */}
      <PageTabs
        basePath="/vpn"
        tabs={[
          {
            value: 'overview',
            label: t('VPNPage.tabs.overview'),
            content: (
              <div className="space-y-6">
          {/* Provider Status Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
            {/* Tailscale */}
            <Card className="hover:border-blue-500/30 transition-colors">
              <CardContent noOffset className="p-4">
                <div className="flex items-center gap-3 mb-3 min-w-0">
                  <div className={`p-2 rounded-lg ${tailscaleOnline ? 'bg-blue-500/10' : 'bg-muted'}`}>
                    <Globe className={`h-5 w-5 ${tailscaleOnline ? 'text-blue-500' : 'text-muted-foreground'}`} />
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-medium">{t('VPNPage.providers.tailscale')}</div>
                    <div className="text-xs text-muted-foreground">{t('VPNPage.providers.meshVpn')}</div>
                  </div>
                  <Badge variant="outline" className={`ml-auto shrink-0 ${tailscaleOnline ? statusColors.connected : tailscaleUnknown || tailscalePending ? statusColors.idle : statusColors.disconnected}`}>
                    {tailscaleUnknown ? t('VPNPage.common.unknown') : tailscalePending ? t('VPNPage.common.checking') : tailscaleOnline ? t('VPNPage.common.connected') : tailscaleOff}
                  </Badge>
                </div>
                <div className="text-sm text-muted-foreground">
                  {tailscaleUnknown ? t('common:StatsGrid.unavailable') : tailscalePending ? t('VPNPage.common.checking') : t('VPNPage.stats.peersOnline', { count: tailscalePeers })}
                  {tailscaleStatus?.tailnet_name && <> &middot; {tailscaleStatus.tailnet_name}</>}
                </div>
              </CardContent>
            </Card>

            {/* Netbird */}
            <Card className="hover:border-teal-500/30 transition-colors">
              <CardContent noOffset className="p-4">
                <div className="flex items-center gap-3 mb-3 min-w-0">
                  <div className={`p-2 rounded-lg ${netbirdConnected ? 'bg-teal-500/10' : 'bg-muted'}`}>
                    <Network className={`h-5 w-5 ${netbirdConnected ? 'text-teal-500' : 'text-muted-foreground'}`} />
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-medium">{t('VPNPage.providers.netbird')}</div>
                    <div className="text-xs text-muted-foreground">{t('VPNPage.providers.p2pMesh')}</div>
                  </div>
                  <Badge variant="outline" className={`ml-auto shrink-0 ${netbirdConnected ? statusColors.connected : netbirdUnknown || netbirdPending ? statusColors.idle : statusColors.disconnected}`}>
                    {netbirdUnknown ? t('VPNPage.common.unknown') : netbirdPending ? t('VPNPage.common.checking') : netbirdConnected ? t('VPNPage.common.connected') : t('VPNPage.common.offline')}
                  </Badge>
                </div>
                <div className="text-sm text-muted-foreground">
                  {netbirdUnknown ? t('common:StatsGrid.unavailable') : netbirdPending ? t('VPNPage.common.checking') : t('VPNPage.stats.peersConnected', { count: netbirdPeerCount })}
                </div>
              </CardContent>
            </Card>

            {/* WireGuard */}
            <Card className="hover:border-purple-500/30 transition-colors">
              <CardContent noOffset className="p-4">
                <div className="flex items-center gap-3 mb-3 min-w-0">
                  <div className="p-2 rounded-lg bg-purple-500/10">
                    <Lock className="h-5 w-5 text-purple-500" />
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-medium">{t('VPNPage.providers.wireguard')}</div>
                    <div className="text-xs text-muted-foreground">{t('VPNPage.providers.tunnelVpn')}</div>
                  </div>
                  <Badge variant="outline" className="ml-auto shrink-0 bg-muted text-muted-foreground">
                    {connectionsUnknown ? t('VPNPage.common.unknown') : connectionsPending ? t('VPNPage.common.checking') : t('VPNPage.providers.activeCount', { count: connections?.filter(c => c.vpn_type === 'wireguard' && (c.status === 'connected')).length || 0 })}
                  </Badge>
                </div>
                <div className="text-sm text-muted-foreground">
                  {connectionsUnknown ? t('common:StatsGrid.unavailable') : connectionsPending ? t('VPNPage.common.checking') : t('VPNPage.providers.tunnelsConfigured', { count: connections?.filter(c => c.vpn_type === 'wireguard').length || 0 })}
                </div>
              </CardContent>
            </Card>

            {/* OpenVPN */}
            <Card className="hover:border-orange-500/30 transition-colors">
              <CardContent noOffset className="p-4">
                <div className="flex items-center gap-3 mb-3 min-w-0">
                  <div className="p-2 rounded-lg bg-orange-500/10">
                    <Shield className="h-5 w-5 text-orange-500" />
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-medium">{t('VPNPage.providers.openvpn')}</div>
                    <div className="text-xs text-muted-foreground">{t('VPNPage.providers.classicVpn')}</div>
                  </div>
                  <Badge variant="outline" className="ml-auto shrink-0 bg-muted text-muted-foreground">
                    {connectionsUnknown ? t('VPNPage.common.unknown') : connectionsPending ? t('VPNPage.common.checking') : t('VPNPage.providers.activeCount', { count: connections?.filter(c => c.vpn_type === 'openvpn' && (c.status === 'connected')).length || 0 })}
                  </Badge>
                </div>
                <div className="text-sm text-muted-foreground">
                  {connectionsUnknown ? t('common:StatsGrid.unavailable') : connectionsPending ? t('VPNPage.common.checking') : t('VPNPage.providers.connectionsConfigured', { count: connections?.filter(c => c.vpn_type === 'openvpn').length || 0 })}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Tailscale Quick Status */}
          {tailscaleStatus && (
            <Card>
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Globe className="h-4 w-4 text-blue-500" /> {/* Tailscale's type colour */}
                    {t('VPNPage.overview.tailscaleNetwork')}
                  </CardTitle>
                  <Badge variant="outline" className={tailscaleOnline ? statusColors.online : statusColors.offline}>
                    {tailscaleOnline ? t('VPNPage.common.connected') : tailscaleOff}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,10rem),1fr))] gap-4 text-sm">
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.hostname')}</span>
                    <span className="ml-1 font-medium">{(tailscaleStatus.self || tailscaleStatus.self_node)?.name}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.tailscaleIp')}</span>
                    <span className="ml-1 font-mono">{(tailscaleStatus.self || tailscaleStatus.self_node)?.tailscale_ip || (tailscaleStatus.self || tailscaleStatus.self_node)?.tailscale_ips?.[0] || t('VPNPage.common.na')}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.tailnet')}</span>
                    <span className="ml-1">{tailscaleStatus.tailnet_name || t('VPNPage.common.na')}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.magicDns')}</span>
                    <span className="ml-1">{tailscaleStatus.magic_dns_enabled ? t('VPNPage.common.enabled') : t('VPNPage.common.disabled')}</span>
                  </div>
                </div>
                {tailscaleStatus.backend_state === 'Stopped' && (
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                    <span className="text-sm text-muted-foreground">{t('VPNPage.overview.disconnectedHint')}</span>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => tailscaleReconnectMutation.mutate()}
                      disabled={!mayWrite || tailscaleReconnectMutation.isPending}
                    >
                      {tailscaleReconnectMutation.isPending ? (
                        <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      ) : (
                        <Wifi className="mr-2 h-4 w-4" />
                      )}
                      {t('VPNPage.overview.reconnect')}
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          {/* Netbird Quick Status */}
          {netbirdStatus && netbirdStatus.connected && (
            <Card>
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Network className="h-4 w-4 text-teal-500" />
                    {t('VPNPage.overview.netbirdNetwork')}
                  </CardTitle>
                  <Badge variant="outline" className={statusColors.connected}>
                    {t('VPNPage.common.connected')}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,10rem),1fr))] gap-4 text-sm">
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.ip')}</span>
                    <span className="ml-1 font-mono">{netbirdStatus.self_ip}</span>
                  </div>
                  <div className="min-w-0">
                    <span className="text-muted-foreground">{t('VPNPage.overview.fqdn')}</span>
                    {/* A long FQDN wraps in its own cell instead of running into the next one. */}
                    <span className="ml-1 font-mono wrap-anywhere">{netbirdStatus.fqdn || t('VPNPage.common.na')}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.interface')}</span>
                    <span className="ml-1">{netbirdStatus.interface || 'wt0'}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">{t('VPNPage.overview.peers')}</span>
                    <span className="ml-1">{netbirdStatus.connected_peers} / {netbirdStatus.peer_count}</span>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Recent Connections */}
          <div>
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-lg font-semibold">{t('VPNPage.overview.allConnections')}</h2>
              <Button size="sm" disabled={!mayWrite} onClick={handleNewConnection}>
                <Plus className="mr-1 h-4 w-4" />
                {t('VPNPage.actions.newConnection')}
              </Button>
            </div>
            {connectionsLoading ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {[1, 2].map((i) => (
                  <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-24 w-full" /></CardContent></Card>
                ))}
              </div>
            ) : connections && connections.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {connections.map((conn) => (
                  <VPNConnectionCard
                    key={conn.id || conn.name}
                    connection={conn}
                    onEdit={handleEditConnection}
                    onDelete={handleDeleteConnection}
                    onAction={(id, action) => actionMutation.mutate({ id, action })}
                    isActioning={actioningIds.has(conn.id)}
                  />
                ))}
              </div>
            ) : connectionsError ? (
              <ErrorState onRetry={() => void refetchConnections()} variant="card" />
            ) : (
              <EmptyState
                icon={Shield}
                title={t('VPNPage.overview.emptyTitle')}
                description={t('VPNPage.overview.emptyDescription')}
                action={mayWrite ? { label: t('VPNPage.overview.emptyAction'), onClick: handleNewConnection, icon: Plus } : undefined}
                variant="card"
              />
            )}
          </div>
              </div>
            ),
          },
          {
            value: 'connections',
            label: t('VPNPage.tabs.connections'),
            content: (
              <div className="space-y-6">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">{t('VPNPage.connections.heading')}</h2>
              <p className="text-sm text-muted-foreground">{t('VPNPage.connections.subtitle')}</p>
            </div>
            <Button disabled={!mayWrite} onClick={handleNewConnection}>
              <Plus className="mr-1 h-4 w-4" />
              {t('VPNPage.actions.newConnection')}
            </Button>
          </div>

          {connectionsLoading ? (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {[1, 2, 3].map((i) => (
                <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-40 w-full" /></CardContent></Card>
              ))}
            </div>
          ) : connections && connections.length > 0 ? (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {connections.map((conn) => (
                <VPNConnectionCard
                  key={conn.id || conn.name}
                  connection={conn}
                  onEdit={handleEditConnection}
                  onDelete={handleDeleteConnection}
                  onAction={(id, action) => actionMutation.mutate({ id, action })}
                  isActioning={actioningIds.has(conn.id)}
                />
              ))}
            </div>
          ) : connectionsError ? (
            <ErrorState onRetry={() => void refetchConnections()} variant="card" />
          ) : (
            <EmptyState
              icon={Shield}
              title={t('VPNPage.connections.emptyTitle')}
              description={t('VPNPage.connections.emptyDescription')}
              action={mayWrite ? { label: t('VPNPage.connections.emptyAction'), onClick: handleNewConnection, icon: Plus } : undefined}
              variant="card"
            />
          )}
              </div>
            ),
          },
          {
            value: 'discovery',
            label: t('VPNPage.tabs.discovery'),
            content: <OverlayDiscoveryTab active={activeTab === 'discovery'} noMesh={!!tailscaleStatus && !tailscaleOnline && !netbirdConnected && !netbirdPending} />,
          },
          {
            value: 'tailscale',
            label: 'Tailscale',
            content: (
              <div className="space-y-6">
          {/* Setup Wizard · always shown to manage lifecycle */}
          <TailscaleSetupWizard />

          {/* Peer Grid · shown when Tailscale is connected with peers */}
          {tailscaleLoading ? (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {[1, 2, 3].map((i) => (
                <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-48 w-full" /></CardContent></Card>
              ))}
            </div>
          ) : tailscaleStatus?.peers && tailscaleStatus.peers.length > 0 ? (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('VPNPage.tailscaleTab.tailnetPeers')}</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {(tailscaleStatus.self || tailscaleStatus.self_node) && (
                  <TailscaleNodeCard
                    node={(tailscaleStatus.self || tailscaleStatus.self_node)!}
                    offLabel={tailscaleOnline ? undefined : tailscaleOff}
                    onPing={pingTailscaleMutation.mutate}
                    isPinging={pingingNode === (tailscaleStatus.self || tailscaleStatus.self_node)!.name}
                  />
                )}
                {tailscaleStatus.peers.map((peer: TailscaleNode) => (
                  <TailscaleNodeCard
                    key={peer.name}
                    node={peer}
                    onPing={pingTailscaleMutation.mutate}
                    isPinging={pingingNode === peer.name}
                  />
                ))}
              </div>
            </div>
          ) : (tailscaleStatus?.self || tailscaleStatus?.self_node) ? (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{t('VPNPage.tailscaleTab.tailnetPeers')}</h2>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                <TailscaleNodeCard
                  node={(tailscaleStatus.self || tailscaleStatus.self_node)!}
                  offLabel={tailscaleOnline ? undefined : tailscaleOff}
                  onPing={pingTailscaleMutation.mutate}
                  isPinging={pingingNode === (tailscaleStatus.self || tailscaleStatus.self_node)!.name}
                />
                {tailscaleOnline && (
                  <Card className="md:col-span-2">
                    <EmptyState
                      icon={Globe}
                      title={t('VPNPage.tailscaleTab.emptyTitle')}
                      description={t('VPNPage.tailscaleTab.emptyDescription')}
                    />
                  </Card>
                )}
              </div>
            </div>
          ) : null}
              </div>
            ),
          },
          {
            value: 'netbird',
            label: 'NetBird',
            content: (
              <div className="space-y-6">
          {netbirdLoading ? (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {[1, 2, 3].map((i) => (
                <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-48 w-full" /></CardContent></Card>
              ))}
            </div>
          ) : netbirdUnknown ? (
            <ErrorState onRetry={() => void refetchNetbird()} variant="card" />
          ) : netbirdStatus?.connected && netbirdStatus.peers?.length > 0 ? (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {netbirdStatus.peers.map((peer: NetbirdPeer) => (
                <NetbirdPeerCard
                  key={peer.id}
                  peer={peer}
                  onPing={pingNetbirdMutation.mutate}
                  isPinging={pingingNode === peer.ip}
                />
              ))}
            </div>
          ) : netbirdStatus?.connected ? (
            <Card className="p-12">
              <div className="flex flex-col items-center justify-center text-center">
                <Network className="h-12 w-12 text-muted-foreground/50 mb-4" />
                <h2 className="text-lg font-medium text-foreground mb-2">{t('VPNPage.netbirdTab.connectedNoPeersTitle')}</h2>
                <p className="text-muted-foreground max-w-md">
                  {t('VPNPage.netbirdTab.connectedNoPeersDescription')}
                </p>
              </div>
            </Card>
          ) : (
            <Card className="p-12">
              <div className="flex flex-col items-center justify-center text-center">
                <Network className="h-12 w-12 text-muted-foreground/50 mb-4" />
                <h2 className="text-lg font-medium text-foreground mb-2">{t('VPNPage.netbirdTab.notConnectedTitle')}</h2>
                <p className="text-muted-foreground max-w-md">
                  {t('VPNPage.netbirdTab.notConnectedDescription')}
                </p>
                <Button asChild variant="outline"><a href="https://netbird.io/download" target="_blank" rel="noopener noreferrer" className="mt-4">
                    <ExternalLink className="mr-1 h-4 w-4" />
                    {t('VPNPage.netbirdTab.getNetbird')}
                    <NewTabHint />
                  </a></Button>
              </div>
            </Card>
          )}
              </div>
            ),
          },
          {
            value: 'sites',
            label: t('VPNPage.tabs.sites'),
            content: (
              <div className="space-y-6">
          <div>
            <h2 className="text-lg font-semibold mb-1">{t('VPNPage.sitesTab.heading')}</h2>
            <p className="text-sm text-muted-foreground mb-4">{t('VPNPage.sitesTab.subtitle')}</p>
          </div>

          <div className="grid grid-cols-1 gap-4">
            {sites.map((site) => (
              <Card key={site.id} className="hover:border-primary/30 transition-colors">
                <CardContent noOffset className="p-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-muted">
                        <MapPin className="h-5 w-5 text-muted-foreground" />
                      </div>
                      <div>
                        <div className="font-medium">{site.name}</div>
                        <div className="text-sm text-muted-foreground">
                          {site.address || t('VPNPage.sitesTab.noAddress')}
                        </div>
                        {mayWrite && !mayChangeSite(site.id) && (
                          <p className="text-xs text-muted-foreground">{t('VPNPage.sitesTab.viewOnlySite')}</p>
                        )}
                      </div>
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={!mayChangeSite(site.id)}
                      aria-label={t('VPNPage.common.named', { action: t('VPNPage.sitesTab.configureVpn'), name: site.name })}
                      onClick={() => {
                        setSelectedSite(site);
                        setConfigDialogOpen(true);
                      }}
                    >
                      <Settings className="mr-1 h-4 w-4" />
                      {t('VPNPage.sitesTab.configureVpn')}
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}

            {sitesLoading ? (
              [1, 2, 3].map((i) => (
                <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-12 w-full" /></CardContent></Card>
              ))
            ) : sitesError && !sitesData ? (
              <ErrorState onRetry={() => void refetchSites()} variant="card" />
            ) : sites.length === 0 && (
              <Card className="p-12">
                <div className="flex flex-col items-center justify-center text-center">
                  <Globe className="h-12 w-12 text-muted-foreground/50 mb-4" />
                  <h2 className="text-lg font-medium text-foreground mb-2">{t('VPNPage.sitesTab.emptyTitle')}</h2>
                  <p className="text-muted-foreground max-w-md">
                    {t('VPNPage.sitesTab.emptyDescription')}
                  </p>
                </div>
              </Card>
            )}
          </div>
              </div>
            ),
          },
          {
            value: 'events',
            label: t('VPNPage.tabs.events'),
            content: (
              <div className="space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-lg font-semibold">{t('VPNPage.eventsTab.heading')}</h2>
              <p className="text-sm text-muted-foreground">
                {t('VPNPage.eventsTab.subtitle')}
                {siteLimited ? <> {t('VPNPage.eventsTab.siteLimited')}</> : selectedSiteId && <> {t('VPNPage.eventsTab.siteOnly')}</>}
              </p>
            </div>
          </div>

          {/* Severity filter buttons */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm text-muted-foreground mr-1">{t('VPNPage.eventsTab.severityLabel')}</span>
            {['all', 'info', 'warning', 'error', 'critical'].map((sev) => (
              <Button
                key={sev}
                aria-pressed={severityFilter === sev}
                variant={severityFilter === sev ? 'default' : 'outline'}
                size="sm"
                onClick={() => setSeverityFilter(sev)}
               
              >
                {t(`VPNPage.severity.${sev}`)}
              </Button>
            ))}
          </div>

          {eventsError && (
            <Card role="alert" className="border-destructive">
              <CardContent noOffset className="p-4 flex items-center gap-3">
                <AlertTriangle className="h-5 w-5 text-destructive" />
                <span className="text-sm">{t('VPNPage.eventsTab.loadError')}</span>
              </CardContent>
            </Card>
          )}

          <ListCapNote shown={eventsData?.events?.length ?? 0} total={eventsData?.total} />
          <DataTable<VPNEvent>
            data={eventsData?.events || []}
            columns={eventColumns}
            isLoading={eventsLoading}
            searchable
            searchPlaceholder={t('VPNPage.eventsTab.searchPlaceholder')}
            emptyState={
              eventsError ? (
                <ErrorState onRetry={() => void refetchEvents()} />
              ) : (
              <EmptyState
                icon={Zap}
                title={t('VPNPage.eventsTab.emptyTitle')}
                description={severityFilter !== 'all'
                  ? t('VPNPage.eventsTab.emptyDescriptionFiltered', { severity: t(`VPNPage.severity.${severityFilter}`, { defaultValue: severityFilter }) })
                  : t('VPNPage.eventsTab.emptyDescription')}
              />
              )
            }
          />
              </div>
            ),
          },
          {
            value: 'metrics',
            label: t('VPNPage.tabs.metrics'),
            content: (
              <div className="space-y-6">
          <div>
            <h2 className="text-lg font-semibold">{t('VPNPage.metricsTab.heading')}</h2>
            <p className="text-sm text-muted-foreground">{t('VPNPage.metricsTab.subtitle')}</p>
          </div>

          {metricsError && (
            <Card role="alert" className="border-destructive">
              <CardContent noOffset className="p-4 flex items-center gap-3">
                <AlertTriangle className="h-5 w-5 text-destructive" />
                <span className="text-sm">{t('VPNPage.metricsTab.loadError')}</span>
              </CardContent>
            </Card>
          )}

          {metricsLoading ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {[1, 2, 3, 4].map((i) => (
                <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-20 w-full" /></CardContent></Card>
              ))}
            </div>
          ) : aggregateMetrics ? (
            <>
              <StatsGrid
                columns={4}
                stats={[
                  {
                    title: t('VPNPage.metricsTab.totalRx'),
                    value: formatBytes(aggregateMetrics.total_rx_bytes),
                    icon: Activity,
                    variant: 'primary',
                    description: t('VPNPage.metricsTab.totalRxDesc'),
                  },
                  {
                    title: t('VPNPage.metricsTab.totalTx'),
                    value: formatBytes(aggregateMetrics.total_tx_bytes),
                    icon: Activity,
                    variant: 'primary',
                    description: t('VPNPage.metricsTab.totalTxDesc'),
                  },
                  {
                    title: t('VPNPage.metricsTab.avgLatency'),
                    value: aggregateMetrics.avg_latency_ms != null ? formatUnit(aggregateMetrics.avg_latency_ms, 'millisecond', 1) : t('VPNPage.common.na'),
                    icon: Clock,
                    variant: 'primary',
                    description: t('VPNPage.metricsTab.avgLatencyDesc'),
                  },
                  {
                    title: t('VPNPage.metricsTab.connections'),
                    value: aggregateMetrics.connection_count,
                    icon: Shield,
                    variant: 'primary',
                    description: t('VPNPage.metricsTab.connectionsDesc'),
                  },
                ]}
              />

              {/* Connections by Provider */}
              {aggregateMetrics.by_provider && Object.keys(aggregateMetrics.by_provider).length > 0 && (
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="flex items-center gap-2 text-base">
                      <BarChart3 className="h-4 w-4" />
                      {t('VPNPage.metricsTab.connectionsByProvider')}
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      {Object.entries(aggregateMetrics.by_provider).map(([provider, stats]) => (
                        <div key={provider} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 p-3 rounded-lg border">
                          <div className="flex items-center gap-3">
                            <Badge variant="outline" className={`${vpnTypeColors[provider] || vpnTypeColors.generic}`}>
                              {vpnTypeLabel(provider)}
                            </Badge>
                            <span className="text-sm font-medium">{t('VPNPage.metricsTab.connectionCount', { count: stats.count })}</span>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
                            {/* Only WireGuard's bytes are read; 0 for another type is not a measurement. */}
                            <span>{t('VPNPage.metricsTab.rx', { value: bytesRead(provider, stats) ? formatBytes(stats.rx_bytes) : '-' })}</span>
                            <span>{t('VPNPage.metricsTab.tx', { value: bytesRead(provider, stats) ? formatBytes(stats.tx_bytes) : '-' })}</span>
                            <span>{t('VPNPage.metricsTab.latency', { value: stats.avg_latency_ms != null ? formatUnit(stats.avg_latency_ms, 'millisecond', 1) : t('VPNPage.common.na') })}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              )}
            </>
          ) : metricsError && !aggregateMetrics ? null : (
            <Card className="p-12">
              <div className="flex flex-col items-center justify-center text-center">
                <BarChart3 className="h-12 w-12 text-muted-foreground/50 mb-4" />
                <h2 className="text-lg font-medium text-foreground mb-2">{t('VPNPage.metricsTab.emptyTitle')}</h2>
                <p className="text-muted-foreground max-w-md">
                  {t('VPNPage.metricsTab.emptyDescription')}
                </p>
              </div>
            </Card>
          )}
              </div>
            ),
          },
          {
            value: 'tunnels',
            label: t('VPNPage.tabs.tunnels'),
            content: (
              <div className="space-y-6">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">{t('VPNPage.tunnelsTab.heading')}</h2>
              <p className="text-sm text-muted-foreground">{t('VPNPage.tunnelsTab.subtitle')}</p>
            </div>
            <Button size="sm" disabled={!mayWrite} onClick={() => setCreateTemplateOpen(true)}>
              <Plus className="mr-1 h-4 w-4" />
              {t('VPNPage.actions.createTemplate')}
            </Button>
          </div>

          {(tunnelsError || templatesError) && (
            <Card role="alert" className="border-destructive">
              <CardContent noOffset className="p-4 flex items-center gap-3">
                <AlertTriangle className="h-5 w-5 text-destructive" />
                <span className="text-sm">{t('VPNPage.tunnelsTab.loadError')}</span>
              </CardContent>
            </Card>
          )}

          {/* Templates section */}
          <div>
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide mb-3">{t('VPNPage.tunnelsTab.templates')}</h3>
            {templatesLoading ? (
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {[1, 2].map((i) => (
                  <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-20 w-full" /></CardContent></Card>
                ))}
              </div>
            ) : templatesData?.templates && templatesData.templates.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                {templatesData.templates.map((tmpl) => (
                  <Card key={tmpl.id} className="hover:border-primary/30 transition-colors">
                    <CardContent noOffset className="p-4">
                      <div className="flex items-start justify-between mb-2">
                        <div>
                          <div className="font-medium">{tmpl.name}</div>
                          <div className="text-xs text-muted-foreground mt-1">
                            {t('VPNPage.tunnelsTab.created', { date: formatDateTime(new Date(tmpl.created_at), 'date') })}
                          </div>
                        </div>
                        <Badge variant="outline" className={vpnTypeColors[tmpl.vpn_type] || vpnTypeColors.generic}>
                          {vpnTypeLabel(tmpl.vpn_type)}
                        </Badge>
                      </div>
                      <div className="flex items-center gap-2 text-sm text-muted-foreground">
                        <Route className="h-3 w-3" />
                        <span>{TOPOLOGY_LABELS[tmpl.topology] ? t(TOPOLOGY_LABELS[tmpl.topology]) : keyLabel(tmpl.topology)}</span>
                        {tmpl.default_subnets && tmpl.default_subnets.length > 0 && (
                          <span> &middot; {t('VPNPage.tunnelsTab.subnetCount', { count: tmpl.default_subnets.length })}</span>
                        )}
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            ) : templatesError && !templatesData ? null : (
              <Card className="p-8">
                <div className="flex flex-col items-center justify-center text-center">
                  <Settings className="h-8 w-8 text-muted-foreground/50 mb-3" />
                  <p className="text-sm text-muted-foreground">{t('VPNPage.tunnelsTab.noTemplates')}</p>
                </div>
              </Card>
            )}
          </div>

          {/* Tunnels section */}
          <div>
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide mb-3">{t('VPNPage.tunnelsTab.tunnels')}</h3>
            {tunnelsLoading ? (
              <div className="space-y-3">
                {[1, 2].map((i) => (
                  <Card key={i}><CardContent noOffset className="p-4"><Skeleton className="h-16 w-full" /></CardContent></Card>
                ))}
              </div>
            ) : tunnelsData?.tunnels && tunnelsData.tunnels.length > 0 ? (
              <div className="space-y-3">
                {tunnelsData.tunnels.map((tunnel) => {
                  const siteA = sites.find(s => s.id === tunnel.site_a_id);
                  const siteB = sites.find(s => s.id === tunnel.site_b_id);
                  const isActionPending = (tunnelActionMutation.isPending && tunnelActionMutation.variables?.id === tunnel.id)
                    || (teardownMutation.isPending && teardownMutation.variables === tunnel.id);
                  const ends = [siteA?.name || tunnel.site_a_id.slice(0, 8), siteB?.name || tunnel.site_b_id.slice(0, 8)];
                  const tunnelName = ends.join(' ↔ ');

                  return (
                    <Card key={tunnel.id} className="hover:border-primary/30 transition-colors">
                      <CardContent noOffset className="p-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2">
                            <div className="flex items-center gap-2">
                              <div className="p-1.5 rounded bg-muted">
                                <MapPin className="h-3.5 w-3.5 text-muted-foreground" />
                              </div>
                              <span className="text-sm font-medium">{ends[0]}</span>
                            </div>
                            <Route className="h-4 w-4 text-muted-foreground" />
                            <div className="flex items-center gap-2">
                              <div className="p-1.5 rounded bg-muted">
                                <MapPin className="h-3.5 w-3.5 text-muted-foreground" />
                              </div>
                              <span className="text-sm font-medium">{ends[1]}</span>
                            </div>
                            <Badge variant="outline" className={`text-xs ${tunnelStatusColors[tunnel.status] || ''}`}>
                              {tunnelStatusLabel(t, tunnel.status)}
                            </Badge>
                            {tunnel.error_message && (
                              <span className="text-xs text-destructive line-clamp-3 break-words min-w-48 max-w-xs" title={tunnel.error_message}>
                                {tunnel.error_message}
                              </span>
                            )}
                          </div>

                          <div className="flex items-center gap-2">
                            {/* "Provisioning" is a tunnel whose keys were made and that no gateway has yet: enabling it is
                                the next step, and the page offered only Disable. A "pending" one with a message still
                                waits for its keys. */}
                            {['disabled', 'error', 'provisioning'].includes(tunnel.status)
                              || (tunnel.status === 'pending' && !tunnel.error_message) ? (
                              <Button
                                variant="outline"
                                size="sm"
                                aria-label={t('VPNPage.common.named', { action: t('VPNPage.tunnelsTab.enable'), name: tunnelName })}
                                onClick={() => tunnelActionMutation.mutate({ id: tunnel.id, action: 'enable' })}
                                disabled={!mayChangeTunnel(tunnel) || isActionPending}
                              >
                                <Play className="mr-1 h-3 w-3" />
                                {t('VPNPage.tunnelsTab.enable')}
                              </Button>
                            ) : tunnel.status === 'active' ? (
                              <Button
                                variant="outline"
                                size="sm"
                                aria-label={t('VPNPage.common.named', { action: t('VPNPage.tunnelsTab.disable'), name: tunnelName })}
                                onClick={async () => {
                                  const ok = await confirm({
                                    title: t('VPNPage.tunnelsTab.disableTitle', { siteA: siteA?.name || t('VPNPage.tunnelsTab.siteA'), siteB: siteB?.name || t('VPNPage.tunnelsTab.siteB') }),
                                    description: t('VPNPage.tunnelsTab.disableBody'),
                                    confirmLabel: t('VPNPage.tunnelsTab.disableAction'),
                                    destructive: true,
                                  });
                                  if (ok) {
                                    tunnelActionMutation.mutate({ id: tunnel.id, action: 'disable' });
                                  }
                                }}
                                disabled={!mayChangeTunnel(tunnel) || isActionPending}
                              >
                                <Square className="mr-1 h-3 w-3" />
                                {t('VPNPage.tunnelsTab.disable')}
                              </Button>
                            ) : null}
                            <Button
                              variant="outline"
                              size="sm"
                              className="text-destructive hover:text-destructive"
                              onClick={async () => {
                                const ok = await confirm({
                                  title: t('VPNPage.tunnelsTab.teardownConfirm', { siteA: siteA?.name || t('VPNPage.tunnelsTab.siteA'), siteB: siteB?.name || t('VPNPage.tunnelsTab.siteB') }),
                                  description: t('VPNPage.tunnelsTab.teardownBody'),
                                  confirmLabel: t('VPNPage.tunnelsTab.teardownAction'),
                                  destructive: true,
                                });
                                if (ok) {
                                  teardownMutation.mutate(tunnel.id);
                                }
                              }}
                              disabled={!mayChangeTunnel(tunnel) || isActionPending}
                              aria-label={t('VPNPage.common.named', { action: t('VPNPage.tunnelsTab.teardownAria'), name: tunnelName })}
                              title={t('VPNPage.tunnelsTab.teardownAria')}
                            >
                              <Trash2 className="h-3 w-3" />
                            </Button>
                          </div>
                        </div>
                        {mayWrite && !mayChangeTunnel(tunnel) && (
                          <p className="mt-2 text-xs text-muted-foreground">{t('VPNPage.tunnelsTab.needsBothSites')}</p>
                        )}
                        {tunnel.provisioned_at && (
                          <div className="mt-2 text-xs text-muted-foreground">
                            {t('VPNPage.tunnelsTab.provisioned', { date: formatDateTime(new Date(tunnel.provisioned_at)) })}
                            {tunnel.last_health_check && (
                              <> &middot; {t('VPNPage.tunnelsTab.lastCheck', { date: formatDateTime(new Date(tunnel.last_health_check)) })}</>
                            )}
                          </div>
                        )}
                        {/* "Active" is the provisioning state, not health: a tunnel whose health is not checked is
                            neither healthy nor failed, and says why (backend SORT row 102). */}
                        {tunnel.status === 'active' && tunnel.health_check === 'not_checked' && (
                          <p className="mt-2 flex items-start gap-1.5 text-xs text-muted-foreground">
                            <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0 text-warning" />
                            {/* The line in the page language always; the server's reason (English) under it as detail. */}
                            <span>
                              {t('VPNPage.tunnelsTab.healthNotChecked')}
                              {tunnel.health_check_reason && (
                                <span className="block opacity-80">{tunnel.health_check_reason}</span>
                              )}
                            </span>
                          </p>
                        )}
                      </CardContent>
                    </Card>
                  );
                })}
              </div>
            ) : tunnelsError && !tunnelsData ? null : (
              <Card className="p-12">
                <div className="flex flex-col items-center justify-center text-center">
                  <Route className="h-12 w-12 text-muted-foreground/50 mb-4" />
                  <h2 className="text-lg font-medium text-foreground mb-2">{t('VPNPage.tunnelsTab.emptyTitle')}</h2>
                  <p className="text-muted-foreground max-w-md">
                    {t('VPNPage.tunnelsTab.emptyDescription')}
                  </p>
                </div>
              </Card>
            )}
          </div>
              </div>
            ),
          },
          {
            value: 'topology',
            label: t('VPNPage.tabs.topology'),
            content: (
              <div className="space-y-4">
          <Suspense fallback={<Skeleton className="h-96" />}>
            <VPNTopologyTab />
          </Suspense>
              </div>
            ),
          },
          {
            value: 'conflicts',
            label: t('VPNPage.tabs.conflicts'),
            content: (
              <div className="space-y-6">
          {conflictsLoading ? (
            <div className="space-y-4">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-64 w-full" />
            </div>
          ) : conflictsRead.isError && !conflictsData ? (
            <ReadProblem read={conflictsRead} message={t('VPNPage.conflictsTab.loadError')} />
          ) : (
            <div className="space-y-4">
              <ReadProblem read={conflictsRead} message={t('VPNPage.conflictsTab.loadError')} />
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <h2 className="text-lg font-semibold">{t('VPNPage.conflictsTab.heading')}</h2>
                  {conflictsData && (
                    <Badge variant="outline" className="text-xs">
                      {t('VPNPage.conflictsTab.sourcesScanned', { count: conflictsData.scanned_sources })}
                    </Badge>
                  )}
                </div>
              </div>

              {!conflictsData?.conflicts?.length ? (
                <Card className="border-success/30 bg-success/5 p-6">
                  <div className="flex items-center gap-3">
                    <CheckCircle className="h-6 w-6 text-success" />
                    <div>
                      <h3 className="font-medium text-success">{t('VPNPage.conflictsTab.noConflictsTitle')}</h3>
                      <p className="text-sm text-muted-foreground mt-1">
                        {t('VPNPage.conflictsTab.noConflictsDescription')}
                      </p>
                    </div>
                  </div>
                </Card>
              ) : (
                <DataTable<VPNRouteConflict>
                  data={conflictsData.conflicts}
                  itemName={t('VPNPage.conflictsTab.itemName')}
                  columns={[
                    { id: 'subnet', header: t('VPNPage.conflictsTab.colSubnet'), accessorKey: 'subnet' },
                    { id: 'source_a', header: t('VPNPage.conflictsTab.colSourceA'), accessorKey: 'source_a' },
                    { id: 'source_b', header: t('VPNPage.conflictsTab.colSourceB'), accessorKey: 'source_b' },
                    {
                      id: 'severity',
                      header: t('VPNPage.conflictsTab.colSeverity'),
                      accessorKey: 'severity',
                      cell: (row: VPNRouteConflict) => (
                        <Badge className={row.severity === 'error'
                          ? 'bg-destructive/10 text-destructive border-destructive/20'
                          : 'bg-warning/10 text-warning border-warning/20'
                        }>
                          {statusText(t, row.severity)}
                        </Badge>
                      ),
                    },
                    {
                      id: 'overlap_type',
                      header: t('VPNPage.conflictsTab.colOverlapType'),
                      accessorKey: 'overlap_type',
                      cell: (row: VPNRouteConflict) => (
                        <Badge variant="outline">{t(`VPNPage.conflictsTab.overlap.${row.overlap_type}`, { defaultValue: humanizeValue(row.overlap_type) })}</Badge>
                      ),
                    },
                  ]}
                />
              )}
            </div>
          )}
              </div>
            ),
          },
          {
            value: 'certificates',
            label: t('VPNPage.tabs.certificates'),
            content: (
              <div className="space-y-6">
          {certsLoading ? (
            <div className="space-y-4">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-64 w-full" />
            </div>
          ) : certsRead.isError && !certsData ? (
            <ReadProblem read={certsRead} message={t('VPNPage.certsTab.loadError')} />
          ) : (
            <div className="space-y-4">
              <ReadProblem read={certsRead} message={t('VPNPage.certsTab.loadError')} />
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold">{t('VPNPage.certsTab.heading')}</h2>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => certScanMutation.mutate()}
                  disabled={!mayWrite || certScanMutation.isPending}
                >
                  <RefreshCw className={`h-4 w-4 mr-2 ${certScanMutation.isPending ? 'animate-spin' : ''}`} />
                  {certScanMutation.isPending ? t('VPNPage.certsTab.scanning') : t('VPNPage.certsTab.scanCertificates')}
                </Button>
              </div>

              {!certsData?.certs?.length ? (
                <Card className="p-12">
                  <div className="flex flex-col items-center justify-center text-center">
                    <Lock className="h-12 w-12 text-muted-foreground/50 mb-4" />
                    <h2 className="text-lg font-medium text-foreground mb-2">{t('VPNPage.certsTab.emptyTitle')}</h2>
                    <p className="text-muted-foreground max-w-md">
                      {t('VPNPage.certsTab.emptyDescription')}
                    </p>
                  </div>
                </Card>
              ) : (
                <DataTable<VPNCertExpiry>
                  data={certsData.certs}
                  itemName={t('VPNPage.certsTab.itemName')}
                  columns={[
                    { id: 'site_name', header: t('VPNPage.certsTab.colSite'), accessorFn: (row: VPNCertExpiry) => row.site_name || '-' },
                    { id: 'vpn_type', header: t('VPNPage.certsTab.colVpnType'), accessorFn: (row: VPNCertExpiry) => vpnTypeLabel(row.vpn_type) },
                    { id: 'cert_subject', header: t('VPNPage.certsTab.colSubject'), accessorFn: (row: VPNCertExpiry) => row.cert_subject || '-' },
                    {
                      id: 'expires_at',
                      header: t('VPNPage.certsTab.colExpiresAt'),
                      accessorKey: 'expires_at',
                      cell: (row: VPNCertExpiry) => formatDateTime(new Date(row.expires_at), 'date'),
                    },
                    {
                      id: 'days_remaining',
                      header: t('VPNPage.certsTab.colDaysRemaining'),
                      accessorKey: 'days_remaining',
                      cell: (row: VPNCertExpiry) => (
                        <span className={row.days_remaining <= 7 ? 'text-destructive font-semibold' : row.days_remaining <= 30 ? 'text-warning font-medium' : ''}>
                          {row.days_remaining}
                        </span>
                      ),
                    },
                    {
                      id: 'severity',
                      header: t('VPNPage.certsTab.colSeverity'),
                      accessorKey: 'severity',
                      cell: (row: VPNCertExpiry) => {
                        const severityColors: Record<string, string> = {
                          info: 'bg-info/10 text-info border-info/20',
                          warning: 'bg-warning/10 text-warning border-warning/20',
                          error: 'bg-destructive/10 text-destructive border-destructive/20',
                          critical: 'bg-destructive/10 text-destructive border-destructive/20 font-bold',
                        };
                        return (
                          <Badge className={severityColors[row.severity] || ''}>
                            {statusText(t, row.severity)}
                          </Badge>
                        );
                      },
                    },
                  ] as DataTableColumn<VPNCertExpiry>[]}
                />
              )}
            </div>
          )}
              </div>
            ),
          },
        ] satisfies PageTab[]}
      />

      {/* ── Dialogs ── */}

      <ConnectionFormDialog
        open={connectionFormOpen}
        onOpenChange={setConnectionFormOpen}
        connection={editingConnection}
      />

      <DeleteConnectionDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        connection={deletingConnection}
      />

      {selectedSite && (
        <SiteVPNConfigDialog
          key={selectedSite.id}
          open={configDialogOpen}
          onOpenChange={setConfigDialogOpen}
          site={selectedSite}
        />
      )}

      <CreateTemplateDialog
        open={createTemplateOpen}
        onOpenChange={setCreateTemplateOpen}
      />
    </div>
  );
}
