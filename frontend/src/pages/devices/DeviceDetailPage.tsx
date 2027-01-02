// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise Device Detail Page
 * =============================================
 *
 * Comprehensive single-device view with identity, health gauges,
 * port status, network info, and management actions · all API-driven.
 */

import { useParams, useNavigate, Link } from 'react-router-dom';
import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { devicesApi, deviceControlApi, credentialsApi, networkApi, getApiErrorMessage } from '@/lib/api';
import { forgetDeviceLists } from '@/lib/api/deviceLists';
import { useMayRead, useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { restartPermission } from '@/lib/restartPermission';
import { restartOff } from './deviceAnswers';
import {
  ArrowLeft,
  RefreshCw,
  Power,
  Settings,
  Activity,
  Wifi,
  HardDrive,
  Router,
  Camera,
  Server,
  MoreHorizontal,
  CheckCircle,
  XCircle,
  AlertCircle,
  AlertTriangle,
  Clock,
  Zap,
  Cpu,
  Network,
  Cable,
  Edit,
  Trash2,
  Globe,
  Shield,
  Phone,
  Radio,
  DoorOpen,
  Video,
  Copy,
  Check,
  X,
  Info,
  Loader2,
  ExternalLink,
  KeyRound,
} from 'lucide-react';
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
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Input } from '@/components/ui/input';
import { Label, RequiredMark } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { typeLabel } from '@/components/ui/type-badge';
import { useToast } from '@/hooks/use-toast';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger, TabCount } from '@/components/ui/tabs';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState, FailedRead, StaleReadBanner } from '@/components/ui/empty-state';
import { Separator } from '@/components/ui/separator';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';
import { isNotFoundError } from '@/lib/api/errors';
import { formatLocale } from '@/lib/formatLocale';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { ObjectView } from '@/components/object-view/ObjectView';
import { formatPercent } from '@/lib/number';
import { humanizeValue, keyLabel } from '@/lib/statusText';
import { runningFigure } from '@/lib/runningFigure';


/* ============================================================
   Types
   ============================================================ */

interface Device {
  /** Its controller lists it as waiting, its adoption failed, or it was forgotten here: "Adopt" works now. */
  can_be_adopted?: boolean;
  lifecycle_error?: string | null;
  id: string;
  name: string;
  device_type: string;
  model: string | null;
  manufacturer: string | null;
  mac_address: string;
  ip_address: string | null;
  firmware_version: string | null;
  serial_number: string | null;
  status: string;
  is_active: boolean;
  is_managed: boolean;
  uptime_seconds: number | null;
  cpu_usage_percent: number | null;
  memory_usage_percent: number | null;
  controller_id: string | null;
  credential_id: string | null;
  driver_id: string | null;
  discovery_method: string | null;
  site_id: string;
  location: string | null;
  floor: string | null;
  room: string | null;
  notes: string | null;
  connection_type: string | null;
  vlan_id: number | null;
  port_count: number;
  active_port_count: number;
  client_count: number;
  last_seen: string | null;
  created_at: string;
  updated_at: string;
  external_id: string | null;
  metadata: Record<string, unknown>;
  capabilities: Record<string, unknown>;
}


/* ============================================================
   Constants
   ============================================================ */

// `labelKey` is a suffix under DeviceDetailPage.deviceTypes.*, translated at the use site.
const TYPE_META: Record<string, { icon: typeof Server; labelKey: string; color: string }> = {
  switch:         { icon: HardDrive,  labelKey: 'switch',         color: 'text-blue-500' },
  access_point:   { icon: Wifi,       labelKey: 'access_point',   color: 'text-indigo-500' },
  router:         { icon: Router,     labelKey: 'router',         color: 'text-teal-500' },
  gateway:        { icon: Globe,      labelKey: 'gateway',        color: 'text-cyan-500' },
  firewall:       { icon: Shield,     labelKey: 'firewall',       color: 'text-rose-500' },
  camera:         { icon: Camera,     labelKey: 'camera',         color: 'text-violet-500' },
  nvr:            { icon: Video,      labelKey: 'nvr',            color: 'text-purple-500' },
  dvr:            { icon: Video,      labelKey: 'dvr',            color: 'text-purple-400' },
  access_control: { icon: DoorOpen,   labelKey: 'access_control', color: 'text-amber-500' },
  intercom:       { icon: Radio,      labelKey: 'intercom',       color: 'text-orange-500' },
  voip_phone:     { icon: Phone,      labelKey: 'voip_phone',     color: 'text-green-500' },
  pbx:            { icon: Phone,      labelKey: 'pbx',            color: 'text-emerald-500' },
  server:         { icon: Cpu,        labelKey: 'server',         color: 'text-muted-foreground' },
  hypervisor:     { icon: Cpu,        labelKey: 'hypervisor',     color: 'text-muted-foreground' },
  iot:            { icon: Zap,        labelKey: 'iot',            color: 'text-yellow-500' },
  sensor:         { icon: Activity,   labelKey: 'sensor',         color: 'text-lime-500' },
  other:          { icon: Server,     labelKey: 'other',          color: 'text-muted-foreground' },
  // Not "other": the type could not be found out (DeviceType.UNKNOWN).
  unknown:        { icon: Server,     labelKey: 'unknown',        color: 'text-muted-foreground' },
};

// `labelKey` is a suffix under DeviceDetailPage.statuses.*, translated at the use site.
const STATUS_META: Record<string, { icon: typeof CheckCircle; labelKey: string; dot: string; bg: string; text: string; border: string }> = {
  online:          { icon: CheckCircle,   labelKey: 'online',          dot: 'bg-success', bg: 'bg-success/10', text: 'text-success', border: 'border-success/20' },
  offline:         { icon: XCircle,       labelKey: 'offline',         dot: 'bg-destructive',     bg: 'bg-destructive/10',     text: 'text-destructive',         border: 'border-destructive/20' },
  degraded:        { icon: AlertTriangle, labelKey: 'degraded',        dot: 'bg-warning',   bg: 'bg-warning/10',   text: 'text-warning',     border: 'border-warning/20' },
  adopting:        { icon: RefreshCw,     labelKey: 'adopting',        dot: 'bg-info',    bg: 'bg-info/10',    text: 'text-info',       border: 'border-info/20' },
  provisioning:    { icon: RefreshCw,     labelKey: 'provisioning',    dot: 'bg-info',    bg: 'bg-info/10',    text: 'text-info',       border: 'border-info/20' },
  adoption_failed: { icon: XCircle,       labelKey: 'adoption_failed', dot: 'bg-destructive',     bg: 'bg-destructive/10',     text: 'text-destructive',         border: 'border-destructive/20' },
  unknown:         { icon: AlertCircle,   labelKey: 'unknown',         dot: 'bg-muted-foreground',   bg: 'bg-muted-foreground/10',   text: 'text-muted-foreground',     border: 'border-muted-foreground/20' },
};


const portState = (status: string) =>
  status === 'up' ? 'active' : status === 'disabled' || status === 'unknown' ? status : 'inactive';

/** The states of a port. A tooltip told two of them from an inactive port, and a phone has none. */
const PORT_STATE = {
  active: 'bg-success text-success-foreground',
  inactive: 'bg-muted text-muted-foreground',
  disabled: 'border border-dashed border-muted-foreground bg-muted text-muted-foreground',
  unknown: 'border border-muted-foreground bg-transparent text-muted-foreground',
};


/* ============================================================
   Sub-Components
   ============================================================ */

function DeviceIcon({ type, className }: { type: string; className?: string }) {
  const meta = TYPE_META[type] || TYPE_META.other;
  const Icon = meta.icon;
  return <Icon className={cn('h-6 w-6', meta.color, className)} />;
}

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation('devices');
  const meta = STATUS_META[status] || STATUS_META.unknown;
  const Icon = meta.icon;
  const pulse = status === 'adopting' || status === 'provisioning';
  return (
    <span className={cn(
      'inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold',
      meta.bg, meta.text, meta.border,
      pulse && 'animate-pulse',
    )}>
      <Icon className="h-3.5 w-3.5" />
      {t(`DeviceDetailPage.statuses.${meta.labelKey}`)}
    </span>
  );
}


/* ============================================================
   Gauge Ring · used for CPU / Memory
   ============================================================ */

function GaugeRing({ value, label, size = 80 }: { value: number | null; label: string; size?: number }) {
  const pct = value != null ? Math.min(Math.round(value), 100) : 0;
  const r = (size - 10) / 2;
  const c = 2 * Math.PI * r;
  const offset = c - (pct / 100) * c;
  const color = value == null ? 'hsl(var(--muted-foreground))' : pct > 90 ? 'hsl(var(--destructive))' : pct > 70 ? 'hsl(var(--warning))' : 'hsl(var(--success))';

  return (
    <div className="flex flex-col items-center gap-1.5">
      <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
        <svg aria-hidden="true" width={size} height={size} className="-rotate-90">
          <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="currentColor" strokeWidth={5}
            className="text-muted" />
          {value != null && (
            <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={5}
              strokeDasharray={c} strokeDashoffset={offset} strokeLinecap="round"
              className="transition-all duration-700" />
          )}
        </svg>
        <span className="absolute text-lg font-bold tabular-nums">
          {value != null ? `${formatPercent(pct)}` : '-'}
        </span>
      </div>
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
    </div>
  );
}


/* ============================================================
   Detail Row · key/value pair
   ============================================================ */

function DetailRow({ label, value, mono, copyable }: {
  label: string; value: string | number | null | undefined; mono?: boolean; copyable?: boolean;
}) {
  const { t } = useTranslation('devices');
  const { copy, state: copyState } = useCopyToClipboard();
  const display = value != null && value !== '' ? String(value) : '-';
  const isEmpty = display === '-';
  const CopyIcon = copyState === 'copied' ? Check : copyState === 'failed' ? X : Copy;
  const copyHint =
    copyState === 'copied'
      ? t('CopyButton.copied', { ns: 'common' })
      : copyState === 'failed'
        ? t('CopyButton.failedHint', { ns: 'common' })
        : t('DeviceDetailPage.detailRow.clickToCopy');

  return (
    <div className="flex items-center justify-between gap-3 py-2.5 border-b border-border last:border-0">
      <dt className="text-sm text-muted-foreground shrink-0">{label}</dt>
      {/* wrap-anywhere, not truncate: a truncated UUID still widened the card past a phone screen
          (its min-content stayed full width), and an id is only useful whole. */}
      <dd className={cn(
        'text-sm text-right min-w-0 max-w-[60%] wrap-anywhere',
        mono && !isEmpty && 'font-mono',
        isEmpty && 'text-muted-foreground',
      )}>
        {copyable && !isEmpty ? (
          <TooltipProvider delayDuration={200}>
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  className={cn(
                    // As high as the row, to be hit with a finger.
                    '-my-2.5 inline-flex items-center gap-1.5 py-2.5 text-right hover:text-primary transition-colors',
                    copyState === 'copied' && 'text-success',
                    copyState === 'failed' && 'text-destructive',
                  )}
                  data-copy-state={copyState}
                  onClick={() => void copy(display)}
                >
                  <span className="min-w-0 wrap-anywhere">{display}</span>
                  <CopyIcon className={cn('h-3 w-3 shrink-0', copyState === 'idle' && 'opacity-40')} aria-hidden="true" />
                </button>
              </TooltipTrigger>
              <TooltipContent><p className="text-xs">{copyHint}</p></TooltipContent>
            </Tooltip>
            <span className="sr-only" role="status" aria-live="polite">
              {copyState === 'idle' ? '' : copyHint}
            </span>
          </TooltipProvider>
        ) : display}
      </dd>
    </div>
  );
}


/* ============================================================
   Utility Functions
   ============================================================ */

function formatUptime(seconds: number | null, t: TFunction): string {
  if (!seconds) return '-';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return t('DeviceDetailPage.uptime.dhm', { d, h, m });
  if (h > 0) return t('DeviceDetailPage.uptime.hm', { h, m });
  return t('DeviceDetailPage.uptime.m', { m });
}

function formatDate(ts: string | null): string {
  if (!ts) return '-';
  return new Date(ts).toLocaleString(formatLocale(), {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function formatRelative(ts: string | null, t: TFunction): string {
  if (!ts) return t('DeviceDetailPage.relative.never');
  const diff = Date.now() - new Date(ts).getTime();
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return t('DeviceDetailPage.relative.justNow');
  if (mins < 60) return t('DeviceDetailPage.relative.minutesAgo', { n: mins });
  const hrs = Math.floor(diff / 3_600_000);
  if (hrs < 24) return t('DeviceDetailPage.relative.hoursAgo', { n: hrs });
  const days = Math.floor(diff / 86_400_000);
  return t('DeviceDetailPage.relative.daysAgo', { n: days });
}


/* ============================================================
   Management URL Helper
   ============================================================ */

function getManagementUrl(device: Device): string | null {
  const { device_type, id, external_id } = device;

  // Parse external_id pattern  "type:uuid"
  const extUuid = external_id?.split(':')[1] ?? null;

  switch (device_type) {
    case 'nvr':
      return extUuid ? `/cameras/nvrs/${extUuid}` : null;
    case 'camera':
      return extUuid ? `/cameras/${extUuid}` : null;
    case 'switch':
      return `/switches/${id}`;
    case 'access_point':
      return `/access-points/${id}`;
    case 'voip_phone':
      return extUuid ? `/voip/phones/${extUuid}` : '/voip/phones';
    case 'pbx':
      return extUuid ? `/voip/pbx/${extUuid}` : '/voip/pbx';
    case 'firewall':
    case 'gateway':
      return '/firewall';
    default:
      return null;
  }
}

function getManagementLabel(deviceType: string, t: TFunction): string {
  switch (deviceType) {
    case 'nvr':           return t('DeviceDetailPage.manage.nvr');
    case 'camera':        return t('DeviceDetailPage.manage.camera');
    case 'switch':        return t('DeviceDetailPage.manage.switch');
    case 'access_point':  return t('DeviceDetailPage.manage.accessPoint');
    case 'voip_phone':    return t('DeviceDetailPage.manage.phone');
    case 'pbx':           return t('DeviceDetailPage.manage.pbx');
    case 'firewall':      return t('DeviceDetailPage.manage.firewall');
    case 'gateway':       return t('DeviceDetailPage.manage.gateway');
    default:              return t('DeviceDetailPage.manage.default');
  }
}


/* ============================================================
   Main Component
   ============================================================ */

const VALID_DEVICE_TABS = new Set(['overview', 'network', 'ports', 'system']);

export default function DeviceDetailPage() {
  const { t } = useTranslation('devices');
  const { deviceId, tab } = useParams<{ deviceId: string; tab?: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const activeTab = tab && VALID_DEVICE_TABS.has(tab) ? tab : 'overview';

  const setActiveTab = useCallback((value: string) => {
    navigate(
      value === 'overview' ? `/devices/${deviceId}` : `/devices/${deviceId}/${value}`,
      { replace: true },
    );
  }, [deviceId, navigate]);

  // ---- Fetch device ----
  const { data: device, isLoading, isError, error, refetch, isFetching, dataUpdatedAt } = useQuery<Device>({
    queryKey: ['device', deviceId],
    queryFn: async () => {
      const r = await devicesApi.getById(deviceId!);
      return r.data;
    },
    enabled: !!deviceId,
    refetchInterval: 15_000,
  });
  useDocumentTitle(device?.name);
  usePageSite(device?.site_id);

  const { toast } = useToast();
  // The server's own rules (devices.py); the credentials to choose from are a read of their own (credentials.py).
  const restart = restartPermission(device ?? {});
  const mayRestartOthers = useMayWrite('device:reboot');
  const mayReboot = useMayWrite(restart.permission, null, restart.need);
  const mayUpdate = useMayWrite('device:update');
  const mayDelete = useMayWrite('device:delete');
  const mayAdopt = useMayWrite('device:admin');
  const mayListCredentials = useMayWrite('settings:read');
  // The recorder's own page, which its link leads to.
  const mayReadRecorders = useMayRead('cameras.nvr');
  const [credDialogOpen, setCredDialogOpen] = useState(false);
  const [selectedCredId, setSelectedCredId] = useState<string>('');
  const [editDialogOpen, setEditDialogOpen] = useState(false);
  // Reboot fired straight from the header with no confirmation. The backend's
  // confirm=true gate was the only thing between a mis-click and a rebooted
  // device, and the client never sent it -- so the button 400'd, which hid the
  // missing dialog. Both halves are fixed together.
  const [rebootDialogOpen, setRebootDialogOpen] = useState(false);
  const [removeDialogOpen, setRemoveDialogOpen] = useState(false);
  const [editForm, setEditForm] = useState({
    name: '',
    location: '',
    floor: '',
    room: '',
    notes: '',
  });

  // ---- Reboot mutation ----
  const rebootMutation = useMutation({
    mutationFn: () => deviceControlApi.reboot(deviceId!),
    onSuccess: () => {
      toast({
        title: t('DeviceDetailPage.toast.rebootSent'),
        description: t('DeviceDetailPage.toast.rebootSentDescription'),
      });
      queryClient.invalidateQueries({ queryKey: ['device', deviceId] });
      queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
    onError: (err: unknown) => {
      toast({
        title: t('common:error'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const adoptMutation = useMutation({
    mutationFn: () => deviceControlApi.adopt(deviceId!),
    onSuccess: () => {
      toast({ title: t('DeviceDetailPage.toast.adoptSent'), description: t('DeviceDetailPage.toast.adoptSentDescription') });
    },
    onError: (err: unknown) => {
      toast({ title: t('common:error'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
    // Also after a refusal: somebody else may have had it adopted meanwhile.
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['device', deviceId] });
      queryClient.invalidateQueries({ queryKey: ['devices'] });
    },
  });

  // ---- Ports (the device itself only carries the counts) ----
  const portsQuery = useQuery({
    queryKey: ['device', deviceId, 'ports'],
    queryFn: async () => (await networkApi.ports.listByDevice(deviceId!)).data,
    enabled: !!deviceId && activeTab === 'ports',
    staleTime: 0,
    refetchInterval: 30_000,
  });

  // ---- Credentials (for the assign-credential dialog) ----
  const credentialsQuery = useQuery({
    queryKey: ['credentials', 'for-assign'],
    queryFn: async () => {
      const r = await credentialsApi.list();
      return r.data ?? [];  // backend returns a bare array
    },
    enabled: credDialogOpen,
  });
  const credentials = credentialsQuery.data ?? [];

  const assignCredMutation = useMutation({
    mutationFn: async () => {
      return devicesApi.update(deviceId!, {
        credential_id: selectedCredId || null,
      });
    },
    onSuccess: () => {
      toast({ title: t('DeviceDetailPage.toast.credentialUpdated') });
      setCredDialogOpen(false);
      queryClient.invalidateQueries({ queryKey: ['device', deviceId] });
    },
    onError: (err: unknown) => {
      toast({
        title: t('DeviceDetailPage.toast.updateFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  // ---- Edit device mutation ----
  const editMutation = useMutation({
    mutationFn: async () => {
      return devicesApi.update(deviceId!, {
        name: editForm.name.trim(),
        location: editForm.location.trim() || null,
        floor: editForm.floor.trim() || null,
        room: editForm.room.trim() || null,
        notes: editForm.notes.trim() || null,
      });
    },
    onSuccess: () => {
      toast({ title: t('common:changesSaved') });
      setEditDialogOpen(false);
      queryClient.invalidateQueries({ queryKey: ['device', deviceId] });
      forgetDeviceLists(queryClient);
    },
    onError: (err: unknown) => {
      toast({
        title: t('DeviceDetailPage.toast.updateFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  // ---- Remove device mutation ----
  const removeMutation = useMutation({
    mutationFn: () => devicesApi.delete(deviceId!),
    onSuccess: () => {
      toast({ title: t('common:nameDeleted', { name: device?.name ?? '' }) });
      forgetDeviceLists(queryClient);
      setRemoveDialogOpen(false);
      navigate('/devices');
    },
    onError: (err: unknown) => {
      toast({
        title: t('common:error'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const openEditDialog = useCallback(() => {
    if (!device) return;
    setEditForm({
      name: device.name ?? '',
      location: device.location ?? '',
      floor: device.floor ?? '',
      room: device.room ?? '',
      notes: device.notes ?? '',
    });
    setEditDialogOpen(true);
  }, [device]);


  // ---- Loading state ----
  if (isLoading) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-4">
          <Skeleton className="h-10 w-10 rounded-lg" />
          <div className="space-y-2">
            <Skeleton className="h-6 w-64" />
            <Skeleton className="h-4 w-40" />
          </div>
        </div>
        <div className="grid gap-4 md:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-28" />)}
        </div>
        <Skeleton className="h-96" />
      </div>
    );
  }

  // ---- Error state ----
  // A refresh that failed keeps the page, with a note; only a 404 says that it is gone.
  if (!device || isNotFoundError(error)) {
    return (
      <div role="alert" className="flex flex-col items-center justify-center py-20 text-center">
        <div className="flex h-16 w-16 items-center justify-center rounded-full bg-destructive/10 mb-4">
          <AlertCircle className="h-8 w-8 text-destructive" />
        </div>
        <h1 className="text-xl font-semibold">{t('DeviceDetailPage.error.title')}</h1>
        <p className="text-muted-foreground mt-1 max-w-sm">{getApiErrorMessage(error, t('DeviceDetailPage.error.notFound'))}</p>
        <div className="flex gap-2 mt-6">
          <Button asChild variant="outline"><Link to="/devices">
            <ArrowLeft className="mr-2 h-4 w-4" /> {t('DeviceDetailPage.error.backToInventory')}
          </Link></Button>
          {!isNotFoundError(error) && (
            <Button onClick={() => refetch()} busy={isFetching}>
              <RefreshCw className={cn('mr-2 h-4 w-4', isFetching && 'animate-spin')} /> {t('DeviceDetailPage.error.retry')}
            </Button>
          )}
        </div>
      </div>
    );
  }

  const typeMeta = TYPE_META[device.device_type] || TYPE_META.other;
  const portUsagePct = device.port_count > 0 ? Math.round((device.active_port_count / device.port_count) * 100) : null;
  // Counted by the server for one device too since beta.4 (devices.py, get_device), so 0 is a number.
  const clientCount = device.client_count ?? '-';
  const cpuNow = runningFigure(device, device.cpu_usage_percent);
  const connectionType = device.connection_type
    ? t(`DeviceDetailPage.connectionTypes.${device.connection_type}`, { defaultValue: humanizeValue(device.connection_type) })
    : null;

  return (
    <TooltipProvider delayDuration={300}>
      <div className="space-y-6">
        <StaleReadBanner show={isError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

        {/* ──── Header ────
            Stacks on narrow screens: the one-row layout pushed Sync, Reboot
            and the menu past the right edge at 390px, where they were clipped
            and unreachable. */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-3 min-w-0">
            <Button asChild
              variant="ghost"
              size="icon"
              className="shrink-0"

              aria-label={t('DeviceDetailPage.actions.back')}
              title={t('DeviceDetailPage.actions.back')}
            ><Link to="/devices">
              <ArrowLeft className="h-5 w-5" />
            </Link></Button>
            <div className={cn(
              'flex h-12 w-12 shrink-0 items-center justify-center rounded-xl',
              device.status === 'online' ? 'bg-success/10' : device.status === 'offline' ? 'bg-destructive/10' : 'bg-muted',
            )}>
              <DeviceIcon type={device.device_type} className="h-6 w-6" />
            </div>
            <div className="min-w-0">
              {/* h1: this is the page title (the page had no h1 at all). */}
              <h1 className="text-xl font-semibold flex flex-wrap items-center gap-2">
                <span className="min-w-0 wrap-anywhere">{device.name}</span>
                <StatusBadge status={device.status} />
                {!device.is_managed && (
                  <Badge variant="outline" className="bg-warning/10 text-warning border-warning/20">
                    {t('DeviceDetailPage.badge.unmanaged')}
                  </Badge>
                )}
              </h1>
              <p className="text-sm text-muted-foreground break-words">
                {t(`DeviceDetailPage.deviceTypes.${typeMeta.labelKey}`)}
                {device.manufacturer && ` · ${typeLabel(device.manufacturer)}`}
                {device.model && ` · ${device.model}`}
                {device.ip_address && ` · ${device.ip_address}`}
              </p>
            </div>
          </div>

          {/* Actions · refresh/utility left, primary rightmost */}
          <div className="flex flex-wrap items-center gap-2 sm:justify-end">
            <Button
              variant="outline" size="sm"
              onClick={() => void queryClient.invalidateQueries({ queryKey: ['device', deviceId] })}
              busy={isFetching}
            >
              <RefreshCw className={cn('mr-2 h-4 w-4', isFetching && 'animate-spin')} />
              {t('common:refresh')}
            </Button>
            <Button
              variant="outline" size="sm"
              onClick={() => setRebootDialogOpen(true)}
              disabled={!mayReboot || !!restartOff(device) || rebootMutation.isPending}
            >
              {rebootMutation.isPending
                ? <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                : <Power className="mr-2 h-4 w-4" />
              }
              {t('DeviceDetailPage.actions.reboot')}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="outline"
                  size="icon"
                  className="h-9 w-9"
                  aria-label={t('DeviceDetailPage.actions.more')}
                  title={t('DeviceDetailPage.actions.more')}
                >
                  <MoreHorizontal className="h-4 w-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuItem onClick={openEditDialog} disabled={!mayUpdate}>
                  <Edit className="mr-2 h-4 w-4" /> {t('DeviceDetailPage.menu.editDevice')}
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={!mayUpdate || !mayListCredentials}
                  onClick={() => {
                    setSelectedCredId(device.credential_id || '');
                    setCredDialogOpen(true);
                  }}
                >
                  <KeyRound className="mr-2 h-4 w-4" />
                  {device.credential_id ? t('DeviceDetailPage.menu.changeCredential') : t('DeviceDetailPage.menu.assignCredential')}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  className="text-destructive focus:text-destructive"
                  disabled={!mayDelete}
                  onClick={() => setRemoveDialogOpen(true)}
                >
                  <Trash2 className="mr-2 h-4 w-4" /> {t('DeviceDetailPage.menu.removeDevice')}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            {(() => {
              const mgmtUrl = device.device_type === 'nvr' && !mayReadRecorders ? null : getManagementUrl(device);
              return mgmtUrl ? (
                <Button asChild variant="default" size="sm" className="gap-1.5"><Link to={mgmtUrl}>
                  <ExternalLink className="h-4 w-4" />
                  {getManagementLabel(device.device_type, t)}
                </Link></Button>
              ) : null;
            })()}
          </div>
        </div>

        <ViewOnlyNote show={!mayReboot && !mayUpdate && !mayDelete} />
        {mayRestartOthers && !mayReboot && (
          <p className="text-sm text-muted-foreground">{t('DeviceDetailPage.restartNeedsAdmin')}</p>
        )}
        {mayReboot && restartOff(device) && (
          <p className="text-sm text-muted-foreground">{t(`DevicesPage.actions.${restartOff(device)}`)}</p>
        )}

        {/* ──── Lifecycle / provenance banner ──── */}
        {device.can_be_adopted && (
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-warning/20 bg-warning/10 p-3 text-sm">
            <Info className="h-4 w-4 shrink-0 text-warning" />
            <div className="min-w-0 flex-1 basis-60">
              <div className="font-medium text-warning">
                {t(`DeviceDetailPage.banner.canBeAdopted.${device.status === 'adoption_failed' ? 'failed' : 'waiting'}`)}
              </div>
              {/* The server's words: why the last adoption failed, or why no rule adopts it. */}
              {device.lifecycle_error && <div className="break-words text-xs">{device.lifecycle_error}</div>}
              <div className="text-xs text-muted-foreground">{t('DeviceDetailPage.banner.canBeAdopted.description')}</div>
              {!mayAdopt && <div className="text-xs text-muted-foreground">{t('DevicesPage.actions.restartNeedsAdmin')}</div>}
            </div>
            <Button size="sm" disabled={!mayAdopt || adoptMutation.isPending} onClick={() => adoptMutation.mutate()}>
              {adoptMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {t('DeviceDetailPage.actions.adopt')}
            </Button>
          </div>
        )}
        {device.status === 'adopting' && !device.can_be_adopted && (
          <div className="flex items-start gap-3 rounded-lg border border-info/20 bg-info/10 p-3 text-sm">
            <RefreshCw className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-info" />
            <div>
              <div className="font-medium text-info">
                {t('DeviceDetailPage.banner.adoptionInProgress.title')}
              </div>
              <div className="text-xs text-muted-foreground">
                {device.controller_id
                  ? t('DeviceDetailPage.banner.adoptionInProgress.withController')
                  : t('DeviceDetailPage.banner.adoptionInProgress.noController')}
              </div>
            </div>
          </div>
        )}
        {!device.controller_id
          && device.discovery_method
          && ['auto_adopt', 'agent', 'bulk_adopt'].includes(device.discovery_method)
          && device.status === 'online' && (
          <div className="flex items-start gap-3 rounded-lg border border-success/20 bg-success/10 p-3 text-sm">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-success" />
            <div>
              <div className="font-medium text-success">
                {t('DeviceDetailPage.banner.agentDiscovery.title')}
              </div>
              <div className="text-xs text-muted-foreground">
                {t('DeviceDetailPage.banner.agentDiscovery.description')}
              </div>
            </div>
          </div>
        )}


        {/* ──── Quick Stats ──── */}
        <div className="grid gap-4 grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardContent noOffset className="pb-4">
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-medium text-muted-foreground">{t('DeviceDetailPage.stats.uptime')}</span>
                <Clock className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-lg font-semibold tabular-nums">{formatUptime(runningFigure(device, device.uptime_seconds), t)}</p>
              <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.stats.sinceLastReboot')}</p>
            </CardContent>
          </Card>
          <Card>
            <CardContent noOffset className="pb-4">
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-medium text-muted-foreground">{t('DeviceDetailPage.stats.activePorts')}</span>
                <Network className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-lg font-semibold tabular-nums">
                {device.port_count > 0 ? `${device.active_port_count} / ${device.port_count}` : '-'}
              </p>
              {device.port_count > 0 && <Progress value={portUsagePct ?? 0} className="mt-1.5 h-1" />}
            </CardContent>
          </Card>
          <Card>
            <CardContent noOffset className="pb-4">
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-medium text-muted-foreground">CPU</span>
                <Cpu className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-lg font-semibold tabular-nums">
                {cpuNow != null ? formatPercent(Math.round(cpuNow)) : '-'}
              </p>
              {cpuNow != null && <Progress value={cpuNow} className="mt-1.5 h-1" />}
            </CardContent>
          </Card>
          <Card>
            <CardContent noOffset className="pb-4">
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs font-medium text-muted-foreground">{t('DeviceDetailPage.stats.connectedClients')}</span>
                <Activity className="h-4 w-4 text-muted-foreground" />
              </div>
              <p className="text-lg font-semibold tabular-nums">{clientCount}</p>
              <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.stats.activeConnections')}</p>
            </CardContent>
          </Card>
        </div>


        {/* ──── Tabbed Content ──── */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
          <TabsList>
            <TabsTrigger value="overview" className="gap-2">
              <Info className="h-4 w-4" />
              {t('DeviceDetailPage.tabs.overview')}
            </TabsTrigger>
            <TabsTrigger value="network" className="gap-2">
              <Globe className="h-4 w-4" />
              {t('DeviceDetailPage.tabs.network')}
            </TabsTrigger>
            {device.port_count > 0 && (
              <TabsTrigger value="ports" className="gap-2">
                <Cable className="h-4 w-4" />
                {t('DeviceDetailPage.tabs.ports')}<TabCount>{device.port_count}</TabCount>
              </TabsTrigger>
            )}
            <TabsTrigger value="system" className="gap-2">
              <Settings className="h-4 w-4" />
              {t('DeviceDetailPage.tabs.system')}
            </TabsTrigger>
          </TabsList>


          {/* ── Overview Tab ── */}
          <TabsContent value="overview">
            <div className="grid gap-6 lg:grid-cols-2">
              {/* Identity */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{t('DeviceDetailPage.identity.title')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl>
                    <DetailRow label={t('DeviceDetailPage.identity.name')} value={device.name} />
                    <DetailRow label={t('DeviceDetailPage.identity.type')} value={t(`DeviceDetailPage.deviceTypes.${typeMeta.labelKey}`)} />
                    <DetailRow label={t('DeviceDetailPage.identity.manufacturer')} value={device.manufacturer ? typeLabel(device.manufacturer) : null} />
                    <DetailRow label={t('DeviceDetailPage.identity.model')} value={device.model} />
                    <DetailRow label={t('DeviceDetailPage.identity.serialNumber')} value={device.serial_number} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.identity.macAddress')} value={device.mac_address} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.identity.firmware')} value={device.firmware_version} mono />
                  </dl>
                </CardContent>
              </Card>

              {/* Location & Management */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{t('DeviceDetailPage.location.title')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl>
                    <DetailRow label={t('DeviceDetailPage.location.status')} value={t(`DeviceDetailPage.statuses.${(STATUS_META[device.status] || STATUS_META.unknown).labelKey}`)} />
                    <DetailRow label={t('DeviceDetailPage.location.managed')} value={device.is_managed ? t('DeviceDetailPage.common.yes') : t('DeviceDetailPage.common.no')} />
                    <DetailRow label={t('DeviceDetailPage.location.active')} value={device.is_active ? t('DeviceDetailPage.common.yes') : t('DeviceDetailPage.common.no')} />
                    <DetailRow label={t('DeviceDetailPage.location.location')} value={device.location} />
                    <DetailRow label={t('DeviceDetailPage.location.floor')} value={device.floor} />
                    <DetailRow label={t('DeviceDetailPage.location.room')} value={device.room} />
                    <DetailRow label={t('DeviceDetailPage.location.lastSeen')} value={device.last_seen ? `${formatRelative(device.last_seen, t)} · ${formatDate(device.last_seen)}` : null} />
                    <DetailRow label={t('DeviceDetailPage.location.notes')} value={device.notes} />
                  </dl>
                </CardContent>
              </Card>
            </div>
          </TabsContent>


          {/* ── Network Tab ── */}
          <TabsContent value="network">
            <div className="grid gap-6 lg:grid-cols-2">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{t('DeviceDetailPage.networkConfig.title')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl>
                    <DetailRow label={t('DeviceDetailPage.networkConfig.ipAddress')} value={device.ip_address} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.networkConfig.macAddress')} value={device.mac_address} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.networkConfig.connectionType')} value={connectionType} />
                    <DetailRow label={t('DeviceDetailPage.networkConfig.vlanId')} value={device.vlan_id} mono />
                    <DetailRow label={t('DeviceDetailPage.networkConfig.controllerId')} value={device.controller_id} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.networkConfig.siteId')} value={device.site_id} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.networkConfig.externalId')} value={device.external_id} mono copyable />
                  </dl>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{t('DeviceDetailPage.portSummary.title')}</CardTitle>
                </CardHeader>
                <CardContent>
                  {device.port_count > 0 ? (
                    <div className="space-y-4">
                      <div className="flex items-center gap-4">
                        <div className="flex-1">
                          <div className="flex justify-between text-sm mb-1">
                            <span className="text-muted-foreground">{t('DeviceDetailPage.portSummary.utilization')}</span>
                            <span className="font-mono tabular-nums font-medium">{formatPercent(portUsagePct)}</span>
                          </div>
                          <Progress value={portUsagePct ?? 0} className="h-2" />
                        </div>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4 text-center">
                        <div>
                          <p className="text-2xl font-bold tabular-nums">{device.port_count}</p>
                          <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.portSummary.total')}</p>
                        </div>
                        <div>
                          <p className="text-2xl font-bold tabular-nums text-success">{device.active_port_count}</p>
                          <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.portSummary.active')}</p>
                        </div>
                        <div>
                          <p className="text-2xl font-bold tabular-nums text-muted-foreground">{device.port_count - device.active_port_count}</p>
                          <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.portSummary.unused')}</p>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="text-center py-8 text-muted-foreground">
                      <Cable className="h-8 w-8 mx-auto mb-2 opacity-30" />
                      <p className="text-sm">{t('DeviceDetailPage.portSummary.noData')}</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>


          {/* ── Ports Tab (only when port_count > 0) ── */}
          {device.port_count > 0 && (
            <TabsContent value="ports">
              <Card>
                <CardHeader>
                  <CardTitle>{t('DeviceDetailPage.portManagement.title')}</CardTitle>
                  <CardDescription>
                    {t('DeviceDetailPage.portManagement.description', { count: device.port_count,
                      active: device.active_port_count,
                      total: device.port_count,
                      pct: portUsagePct,
                    })}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {!portsQuery.data ? (
                    portsQuery.isError
                      ? <ErrorState variant="compact" error={portsQuery.error} onRetry={() => void portsQuery.refetch()} />
                      : <Skeleton className="h-24 w-full" />
                  ) : (
                  /* Visual port grid */
                  <div className="p-4 rounded-lg bg-muted/50 mb-4">
                    <div className="flex flex-wrap gap-1.5">
                      {portsQuery.data.map((port) => {
                        const state = portState(port.status);
                        const name = t('DeviceDetailPage.portManagement.portTooltip', {
                          n: port.port_number, state: t(`DeviceDetailPage.portManagement.${state}`),
                        });
                        return (
                          <Tooltip key={port.port_number}>
                            <TooltipTrigger asChild>
                              <div tabIndex={0} role="img" aria-label={name} className={cn(
                                'flex h-8 w-8 items-center justify-center rounded text-xs font-medium transition-colors',
                                PORT_STATE[state],
                              )}>
                                {port.port_number}
                              </div>
                            </TooltipTrigger>
                            <TooltipContent>
                              <p className="text-xs">{name}</p>
                            </TooltipContent>
                          </Tooltip>
                        );
                      })}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-3 text-xs text-muted-foreground">
                      {(['active', 'inactive', 'disabled', 'unknown'] as const)
                        .filter((state) => state === 'active' || state === 'inactive' || portsQuery.data.some((port) => portState(port.status) === state))
                        .map((state) => (
                          <span key={state} className="flex items-center gap-1.5">
                            <div className={cn('h-3 w-3 rounded', PORT_STATE[state])} /> {t(`DeviceDetailPage.portManagement.${state}`)}
                          </span>
                        ))}
                    </div>
                  </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>
          )}


          {/* ── System Tab ── */}
          <TabsContent value="system">
            <div className="grid gap-6 lg:grid-cols-2">
              {/* Health Gauges */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{t('DeviceDetailPage.systemHealth.title')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center justify-around py-4">
                    <GaugeRing value={cpuNow} label={t('DeviceDetailPage.systemHealth.cpu')} size={96} />
                    <GaugeRing value={runningFigure(device, device.memory_usage_percent)} label={t('DeviceDetailPage.systemHealth.memory')} size={96} />
                  </div>
                  <Separator className="my-4" />
                  <div className="grid grid-cols-2 gap-4 text-center">
                    <div>
                      <p className="text-lg font-bold tabular-nums">{formatUptime(runningFigure(device, device.uptime_seconds), t)}</p>
                      <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.systemHealth.uptime')}</p>
                    </div>
                    <div>
                      <p className="text-lg font-bold tabular-nums">{clientCount}</p>
                      <p className="text-xs text-muted-foreground">{t('DeviceDetailPage.systemHealth.connectedClients')}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* Timestamps & Metadata */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{t('DeviceDetailPage.metadata.title')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl>
                    <DetailRow label={t('DeviceDetailPage.metadata.deviceId')} value={device.id} mono copyable />
                    <DetailRow label={t('DeviceDetailPage.metadata.created')} value={formatDate(device.created_at)} />
                    <DetailRow label={t('DeviceDetailPage.metadata.lastUpdated')} value={formatDate(device.updated_at)} />
                    <DetailRow label={t('DeviceDetailPage.metadata.lastSeen')} value={formatDate(device.last_seen)} />
                    <DetailRow label={t('DeviceDetailPage.metadata.connectionType')} value={connectionType} />
                    <DetailRow label={t('DeviceDetailPage.metadata.vlan')} value={device.vlan_id} mono />
                  </dl>
                  {Object.keys(device.capabilities ?? {}).length > 0 && (
                    <>
                      <Separator className="my-4" />
                      <h3 className="text-sm font-medium mb-2">{t('DeviceDetailPage.metadata.capabilities')}</h3>
                      <div className="flex flex-wrap gap-1.5">
                        {Object.keys(device.capabilities ?? {}).map(cap => (
                          <Badge key={cap} variant="secondary" className="text-xs">
                            {keyLabel(cap)}
                          </Badge>
                        ))}
                      </div>
                    </>
                  )}
                  {Object.keys(device.metadata ?? {}).length > 0 && (
                    <>
                      <Separator className="my-4" />
                      <h3 className="text-sm font-medium mb-2">{t('DeviceDetailPage.metadata.metadataHeading')}</h3>
                      <ObjectView value={device.metadata} />
                    </>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>
        </Tabs>
      </div>

      {/* ──── Assign / change credential dialog ──── */}
      <Dialog open={credDialogOpen} onOpenChange={setCredDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {device.credential_id ? t('DeviceDetailPage.credDialog.titleChange') : t('DeviceDetailPage.credDialog.titleAssign')}
            </DialogTitle>
            <DialogDescription>
              {t('DeviceDetailPage.credDialog.description', { name: device.name })}
            </DialogDescription>
          </DialogHeader>
          <div className="py-2">
            <Select value={selectedCredId} onValueChange={setSelectedCredId}>
              <SelectTrigger aria-label={t('DeviceDetailPage.credDialog.credentialLabel')}>
                <SelectValue placeholder={t('DeviceDetailPage.credDialog.selectPlaceholder')} />
              </SelectTrigger>
              <SelectContent>
                {credentials.map((c: any) => (
                  <SelectItem key={c.id} value={c.id}>
                    {c.name}
                    {c.username ? ` (${c.username})` : ''}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <FailedRead read={credentialsQuery} className="mt-2" />
            {credentialsQuery.data?.length === 0 && (
              <p className="mt-2 text-xs text-muted-foreground">
                {t('DeviceDetailPage.credDialog.noCredentials')}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCredDialogOpen(false)}>
              {t('DeviceDetailPage.credDialog.cancel')}
            </Button>
            <Button
              onClick={() => assignCredMutation.mutate()}
              disabled={assignCredMutation.isPending || !selectedCredId}
            >
              {assignCredMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <KeyRound className="mr-2 h-4 w-4" />
              )}
              {t('DeviceDetailPage.credDialog.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ──── Edit device dialog ──── */}
      <Dialog open={editDialogOpen} onOpenChange={setEditDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('DeviceDetailPage.menu.editDevice')}</DialogTitle>
            <DialogDescription>{device.name}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); editMutation.mutate(); }}>
          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <Label htmlFor="edit-device-name">{t('DeviceDetailPage.identity.name')}<RequiredMark /></Label>
              <Input required
                id="edit-device-name"
                value={editForm.name}
                onChange={(e) => setEditForm((f) => ({ ...f, name: e.target.value }))}
              />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <Label htmlFor="edit-device-floor">{t('DeviceDetailPage.location.floor')}</Label>
                <Input
                  id="edit-device-floor"
                  value={editForm.floor}
                  onChange={(e) => setEditForm((f) => ({ ...f, floor: e.target.value }))}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="edit-device-room">{t('DeviceDetailPage.location.room')}</Label>
                <Input
                  id="edit-device-room"
                  value={editForm.room}
                  onChange={(e) => setEditForm((f) => ({ ...f, room: e.target.value }))}
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="edit-device-location">{t('DeviceDetailPage.location.location')}</Label>
              <Input
                id="edit-device-location"
                value={editForm.location}
                onChange={(e) => setEditForm((f) => ({ ...f, location: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="edit-device-notes">{t('DeviceDetailPage.location.notes')}</Label>
              <Textarea
                id="edit-device-notes"
                rows={3}
                value={editForm.notes}
                onChange={(e) => setEditForm((f) => ({ ...f, notes: e.target.value }))}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditDialogOpen(false)}>
              {t('common:cancel')}
            </Button>
            <Button
              type="submit"
              disabled={editMutation.isPending || !editForm.name.trim()}
            >
              {editMutation.isPending ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Edit className="mr-2 h-4 w-4" />
              )}
              {t('common:save')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ──── Remove device confirmation ──── */}
      <AlertDialog open={rebootDialogOpen} onOpenChange={setRebootDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('DeviceDetailPage.actions.reboot')}</AlertDialogTitle>
            <AlertDialogDescription>
              <span className="block break-words font-medium text-foreground">{device.name}</span>
              {t('DevicesPage.bulkReboot.confirm', { count: 1, n: 1 })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common:cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                setRebootDialogOpen(false);
                rebootMutation.mutate();
              }}
            >
              {t('DeviceDetailPage.actions.reboot')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={removeDialogOpen} pending={removeMutation.isPending} onOpenChange={setRemoveDialogOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('DeviceDetailPage.menu.removeDevice')}</AlertDialogTitle>
            <AlertDialogDescription>
              <span className="block break-words font-medium text-foreground">{device.name}</span>
              {t('DevicesPage.bulkDelete.confirmDescription', { count: 1, n: 1 })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common:cancel')}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive hover:bg-destructive/90 text-destructive-foreground"
              disabled={removeMutation.isPending}
              onClick={(e) => {
                e.preventDefault();
                removeMutation.mutate();
              }}
            >
              {removeMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {t('common:delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </TooltipProvider>
  );
}
