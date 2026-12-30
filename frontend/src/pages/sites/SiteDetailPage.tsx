// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Enterprise Site Detail Page
 * ==========================================
 *
 * Single pane of glass for a remote site:
 * Overview, Network (subnets), VPN, Agent, Devices, Settings
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useMemo, useCallback, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useParams, useNavigate, Navigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient, type UseQueryResult } from '@tanstack/react-query';
import { sitesApi, devicesApi, vpnApi, agentsApi, getApiErrorMessage } from '@/lib/api';
import type { SiteVPNConfig, SiteVPNConfigList, AgentSummary, BrainVPNDiscovery, BrainVPNServer, VPNPreflightResult, VPNDeviceReachability } from '@/lib/api/types';
import { everyController } from '@/lib/api/everyRow';
import {
  ArrowLeft,
  RefreshCw,
  Edit,
  Trash2,
  Building2,
  MapPin,
  Server,
  Wifi,
  Activity,
  CheckCircle,
  XCircle,
  AlertCircle,
  Copy,
  Check,
  X,
  Settings,
  MoreHorizontal,
  Shield,
  Eye,
  ExternalLink,
  Loader2,
  Globe,
  Network,
  Bot,
  Plus,
  Signal,
  Star,
  Search,
  Download,
  Unplug,
  Upload,
  Zap,
  Router,
  WifiOff,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import type { TFunction } from 'i18next';
import { PageHeader } from '@/components/layout';
import { useMayRead, useMayWrite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Skeleton } from '@/components/ui/skeleton';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { addedEntries, addressOk, netProblem } from '@/lib/netInput';
import { Label, RequiredMark } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { AgentSchedulesPanel } from '@/components/agent/AgentSchedulesPanel';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormControl, FormField, FormItem, FormLabel, FormMessage } from '@/components/ui/form';
import { z } from 'zod';
import { DataTable, DataTableColumn } from '@/components/ui/data-table';
import { useToast } from '@/hooks/use-toast';
import { DATE_FORMATS, TIME_FORMATS, useConfirm } from '@/hooks';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { ErrorState, FailedRead, StaleReadBanner, ReadProblem } from '@/components/ui/empty-state';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { AgentRegisterCommands } from '@/components/agent/AgentRegisterCommands';
import { cn } from '@/lib/utils';
import { isNotFoundError } from '@/lib/api/errors';
import { deviceCounts } from '@/lib/deviceCounts';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { vendorLabel, typeLabel } from '@/components/ui/type-badge';
import { vpnTypeLabel } from '@/lib/vpnType';
import { formatPercent } from '@/lib/number';


/* ============================================================
   Types
   ============================================================ */

interface Site {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  address: string | null;
  city: string | null;
  country: string | null;
  timezone: string;
  time_format: string;
  date_format: string;
  is_active: boolean;
  organization_id: string;
  settings: Record<string, unknown>;
  subnets: SubnetEntry[];
  gateway_ip: string | null;
  controller_count: number;
  device_count: number;
  online_device_count: number;
  unknown_device_count?: number;
  created_at: string;
  updated_at: string;
}

interface SubnetEntry {
  cidr: string;
  name: string;
  vlan_id?: number | null;
  description?: string;
}

interface Device {
  id: string;
  name: string;
  device_type: string;
  status: string;
  ip_address: string | null;
  mac_address: string | null;
  model: string | null;
  manufacturer: string | null;
  firmware_version: string | null;
  is_active: boolean;
  last_seen: string | null;
  updated_at: string;
}


/* ============================================================
   Sub-Components
   ============================================================ */

function DetailRow({ label, value, mono, copyable }: {
  label: string; value: string | number | null | undefined; mono?: boolean; copyable?: boolean;
}) {
  const { t } = useTranslation('sites');
  const { copy, state: copyState } = useCopyToClipboard();
  const display = value != null && value !== '' ? String(value) : '-';
  const isEmpty = display === '-';
  const CopyIcon = copyState === 'copied' ? Check : copyState === 'failed' ? X : Copy;
  const copyHint =
    copyState === 'copied'
      ? t('SiteDetailPage.common.copied')
      : copyState === 'failed'
        ? t('CopyButton.failedHint', { ns: 'common' })
        : t('SiteDetailPage.common.clickToCopy');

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
                    'inline-flex items-center gap-1.5 text-right hover:text-primary transition-colors',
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

function StatusBadge({ active }: { active: boolean }) {
  const { t } = useTranslation('sites');
  return (
    <Badge
      variant="outline"
      className={cn(
        'gap-1 text-xs font-medium',
        active
          ? 'border-success/30 bg-success/10 text-success'
          : 'border-muted-foreground/30 bg-muted-foreground/10 text-muted-foreground',
      )}
    >
      {active ? <CheckCircle className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
      {active ? t('SiteDetailPage.common.active') : t('SiteDetailPage.common.inactive')}
    </Badge>
  );
}

function DeviceStatusDot({ status }: { status: string }) {
  const color = status === 'online' ? 'bg-success' : status === 'offline' ? 'bg-destructive' : status === 'unknown' ? 'bg-muted-foreground' : 'bg-warning';
  return <span className={cn('inline-block h-2 w-2 shrink-0 rounded-full', color)} />;
}

function formatDate(ts: string | null): string {
  if (!ts) return '-';
  return new Date(ts).toLocaleString(formatLocale(), {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

type TFn = (key: string, opts?: Record<string, unknown>) => string;

function formatRelative(ts: string | null | undefined, t: TFn): string {
  if (!ts) return t('SiteDetailPage.relative.never');
  const diff = Date.now() - new Date(ts).getTime();
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return t('SiteDetailPage.relative.justNow');
  if (mins < 60) return t('SiteDetailPage.relative.minutesAgo', { n: mins });
  const hrs = Math.floor(diff / 3_600_000);
  if (hrs < 24) return t('SiteDetailPage.relative.hoursAgo', { n: hrs });
  const days = Math.floor(diff / 86_400_000);
  if (days < 30) return t('SiteDetailPage.relative.daysAgo', { n: days });
  return formatDateTime(new Date(ts), 'date');
}

const VPN_STATUS_COLORS: Record<string, string> = {
  connected: 'border-success/30 bg-success/10 text-success',
  disconnected: 'border-muted-foreground/30 bg-muted-foreground/10 text-muted-foreground',
  connecting: 'border-warning/30 bg-warning/10 text-warning',
  error: 'border-destructive/30 bg-destructive/10 text-destructive',
  not_configured: 'border-muted-foreground/30 bg-muted-foreground/10 text-muted-foreground',
};

/**
 * The state of a site's stored VPN. The server keeps "not_configured" for one that was saved by hand until its first
 * test: it is configured, and nobody has looked at it.
 */
const siteVpnStatusText = (t: TFunction, status: string) =>
  status === 'not_configured' ? t('sites:SiteDetailPage.vpn.neverChecked') : statusText(t, status);

const AGENT_STATUS_COLORS: Record<string, string> = {
  online: 'border-success/30 bg-success/10 text-success',
  offline: 'border-muted-foreground/30 bg-muted-foreground/10 text-muted-foreground',
  connecting: 'border-warning/30 bg-warning/10 text-warning',
  error: 'border-destructive/30 bg-destructive/10 text-destructive',
  maintenance: 'border-info/30 bg-info/10 text-info',
};


/* ============================================================
   Main Component
   ============================================================ */

const VALID_TABS = new Set(['overview', 'network', 'vpn', 'agent', 'devices', 'settings']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Whether the server lets this account change a site (sites.py): the permission, and an "admin" level at the site. */
const useMayChangeSite = (siteId?: string) => useMayWrite('site:update', siteId, 'admin');

export default function SiteDetailPage() {
  const { siteId, tab } = useParams<{ siteId: string; tab?: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { t } = useTranslation('sites');

  const validSiteId = !!(siteId && UUID_RE.test(siteId));
  // A viewer may not read agents (agents.py): then the page asks for none and has no part about them.
  const mayReadAgents = useMayRead('agent:read');
  const activeTab = tab && VALID_TABS.has(tab) && (tab !== 'agent' || mayReadAgents) ? tab : 'overview';
  // A site admin changes the site and does not delete it.
  const mayDeleteSite = useMayWrite('site:delete', siteId, 'admin');
  const mayChangeSite = useMayChangeSite(siteId);
  // The other tabs change more than the site: its VPN (vpn.py) and its agents (agents.py).
  const mayWriteVpn = useMayWrite('vpn:write', siteId);
  const mayWriteAgents = useMayWrite('agent:write', siteId);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [editMode, setEditMode] = useState(false);
  // What was typed in the settings form. Kept here because the form is unmounted while another tab is open.
  const [settingsDraft, setSettingsDraft] = useState<SiteSettingsDraft>({});
  useEffect(() => {
    // Another site in the same page: its settings are not these.
    setEditMode(false);
    setSettingsDraft({});
  }, [siteId]);

  const setActiveTab = useCallback((value: string) => {
    navigate(
      value === 'overview' ? `/sites/${siteId}` : `/sites/${siteId}/${value}`,
      { replace: true },
    );
  }, [siteId, navigate]);

  // ── Fetch site ────────────────────────────────────────────
  const { data: site, isLoading, isError, error, refetch, isFetching, dataUpdatedAt } = useQuery<Site>({
    queryKey: ['site', siteId],
    queryFn: async () => {
      const r = await sitesApi.getById(siteId!);
      return r.data;
    },
    enabled: validSiteId,
    refetchInterval: 30_000,
  });

  // ── Fetch devices for this site ───────────────────────────
  const { data: devicePage, isLoading: devicesLoading, error: devicesError, refetch: refetchDevices } = useQuery<{ items: Device[]; total: number }>({
    queryKey: ['site-devices', siteId],
    queryFn: async () => {
      const r = await devicesApi.getAll({ site_id: siteId, per_page: 100 });
      const items: Device[] = r.data.items ?? r.data ?? [];
      return { items, total: r.data.total ?? items.length };
    },
    enabled: !!siteId,
    refetchInterval: 30_000,
  });

  // ── Fetch VPN config for this site ────────────────────────
  // Devices per status, the read of the Devices page: the site's own reply has only a total and an online count.
  const { data: deviceStats } = useQuery<{ by_status?: Record<string, number> }>({
    queryKey: ['devices', 'stats', { siteId }],
    queryFn: async () => (await devicesApi.getStats(siteId)).data,
    enabled: !!siteId,
  });

  const vpnRead = useQuery<SiteVPNConfig | null>({
    queryKey: ['site-vpn', siteId],
    queryFn: async () => {
      try {
        const r = await vpnApi.getSiteConfig(siteId!);
        return r.data;
      } catch (err: unknown) {
        // 404 means no VPN config · that's expected, return null
        if (err && typeof err === 'object' && 'response' in err) {
          const axiosErr = err as { response?: { status?: number } };
          if (axiosErr.response?.status === 404) return null;
        }
        throw err; // Re-throw non-404 errors so React Query surfaces them
      }
    },
    enabled: !!siteId,
    refetchInterval: 30_000,
  });
  const { data: vpnConfig, isLoading: vpnLoading, isError: vpnError } = vpnRead;

  // ── Fetch agents for this site ────────────────────────────
  const { data: agentList, isLoading: agentsLoading, error: agentsReadError, refetch: refetchAgents } = useQuery<AgentSummary[]>({
    queryKey: ['site-agents', siteId],
    queryFn: async () => {
      const r = await agentsApi.getForSite(siteId!);
      return r.data ?? [];
    },
    enabled: !!siteId && mayReadAgents,
    refetchInterval: 15_000,
  });
  const agents = agentList ?? [];
  // A list read before the failure is still shown; without one the read failed, and "no agents" would be a guess.
  const agentsError = agentList ? null : agentsReadError;

  // ── Update mutation ───────────────────────────────────────
  const updateMutation = useMutation({
    mutationFn: (data: Record<string, unknown>) => sitesApi.update(siteId!, data),
    onSuccess: (_res, data) => {
      // Shown at once; the read below brings the rest.
      queryClient.setQueryData<Site>(['site', siteId], (old) => old && ({ ...old, ...data }));
      queryClient.invalidateQueries({ queryKey: ['site', siteId] });
      queryClient.invalidateQueries({ queryKey: ['sites'] });
      toast({ title: t('SiteDetailPage.toasts.siteUpdated') });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.toasts.updateFailed')), variant: 'destructive' });
    },
  });

  // ── Delete mutation ───────────────────────────────────────
  const deleteMutation = useMutation({
    mutationFn: () => sitesApi.delete(siteId!),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sites'] });
      navigate('/sites');
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.toasts.deleteFailed')), variant: 'destructive' });
    },
  });

  // ── Device table columns ──────────────────────────────────
  const deviceColumns: DataTableColumn<Device>[] = useMemo(() => [
    {
      id: 'name', header: t('SiteDetailPage.deviceTable.device'), accessorFn: (d: Device) => d.name,
      cell: (d: Device) => (
        <Link to={`/devices/${d.id}`} className="flex items-center gap-3 text-left hover:underline">
          <div className="min-w-0">
            <div className="flex items-center gap-2 font-medium">
              <DeviceStatusDot status={d.status} />
              {d.name}
            </div>
            <div className="text-xs text-muted-foreground">
              {t(`SiteDetailPage.deviceTypes.${d.device_type}`, { defaultValue: typeLabel(d.device_type) })}
              {d.manufacturer && ` \u00b7 ${vendorLabel(d.manufacturer)}`}
            </div>
          </div>
        </Link>
      ),
    },
    {
      id: 'status', header: t('SiteDetailPage.deviceTable.status'), accessorKey: 'status' as keyof Device,
      cell: (d: Device) => (
        <Badge variant="outline" className={cn('text-xs',
          d.status === 'online' ? 'border-success/30 bg-success/10 text-success' :
          d.status === 'offline' ? 'border-destructive/30 bg-destructive/10 text-destructive' :
          d.status === 'unknown' ? 'border-muted-foreground/30 bg-muted-foreground/10 text-muted-foreground' :
          'border-warning/30 bg-warning/10 text-warning',
        )}>
          {t(`SiteDetailPage.statuses.${d.status}`, { defaultValue: statusText(t, d.status) })}
        </Badge>
      ),
    },
    {
      id: 'ip', header: t('SiteDetailPage.deviceTable.ipAddress'), accessorKey: 'ip_address' as keyof Device,
      cell: (d: Device) => <span className="font-mono text-sm">{d.ip_address ?? '-'}</span>,
    },
    {
      id: 'model', header: t('SiteDetailPage.deviceTable.model'), accessorKey: 'model' as keyof Device,
      cell: (d: Device) => <span className="text-sm text-muted-foreground">{d.model ?? '-'}</span>,
    },
    {
      id: 'lastSeen', header: t('SiteDetailPage.deviceTable.lastSeen'),
      // Not `updated_at`: that is the last change of the record, not of the device.
      accessorFn: (d: Device) => d.last_seen,
      cell: (d: Device) => <span className="text-xs text-muted-foreground">{formatRelative(d.last_seen, t)}</span>,
    },
  ], [t]);


  // Guard: reject malformed siteId (path traversal, injection)
  if (!validSiteId) {
    return <Navigate to="/sites" replace />;
  }

  // ── Loading state ─────────────────────────────────────────
  if (isLoading) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-4">
          <Skeleton className="h-10 w-10 rounded-lg" />
          <div className="space-y-2"><Skeleton className="h-6 w-64" /><Skeleton className="h-4 w-40" /></div>
        </div>
        <div className="grid gap-4 md:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-28" />)}
        </div>
        <Skeleton className="h-96" />
      </div>
    );
  }

  // ── Error state ───────────────────────────────────────────
  // A refresh that failed keeps the page, with a note; only a 404 says that it is gone.
  if (!site || isNotFoundError(error)) {
    return (
      <div role="alert" className="flex flex-col items-center justify-center py-20 text-center">
        <div className="flex h-16 w-16 items-center justify-center rounded-full bg-destructive/10 mb-4">
          <AlertCircle className="h-8 w-8 text-destructive" />
        </div>
        <h1 className="text-xl font-semibold">{t('SiteDetailPage.errors.loadFailedTitle')}</h1>
        <p className="text-muted-foreground mt-1 max-w-sm">
          {getApiErrorMessage(error, t('SiteDetailPage.errors.loadFailedDesc'))}
        </p>
        <div className="flex gap-2 mt-6">
          <Button asChild variant="outline"><Link to="/sites">
            <ArrowLeft className="mr-2 h-4 w-4" /> {t('SiteDetailPage.actions.backToSites')}
          </Link></Button>
          {!isNotFoundError(error) && (
            <Button onClick={() => refetch()} busy={isFetching}>
              <RefreshCw className={cn('mr-2 h-4 w-4', isFetching && 'animate-spin')} /> {t('SiteDetailPage.actions.retry')}
            </Button>
          )}
        </div>
      </div>
    );
  }

  // A device that only a scan found is "unknown": nobody asked it, so it is neither online nor offline and does not count
  // in the health.
  const { unknown: unknownCount, notOnline: notOnlineCount, known: knownCount, health } = deviceCounts({
    ...site, unknown_device_count: site.unknown_device_count ?? deviceStats?.by_status?.unknown,
  });
  const healthPct = Math.round((health ?? 0) * 100);
  const location = [site.address, site.city, site.country].filter(Boolean).join(', ');
  const onlineAgent = agents.find(a => a.status === 'online');
  const vpnConnected = vpnConfig?.status === 'connected';

  return (
    <TooltipProvider delayDuration={300}>
      <div className="space-y-6">


        {/* ---- Header ---- */}
        <PageHeader
          icon={Building2}
          title={site.name}
          description={[
            location || site.slug,
            site.timezone,
            site.subnets.length > 0 ? t('SiteDetailPage.header.subnetCount', { count: site.subnets.length }) : null,
          ].filter(Boolean).join(' \u00b7 ')}
          breadcrumbs={
            <Link to="/sites"

              className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> {t('SiteDetailPage.actions.backToSites')}
            </Link>
          }
          actions={
            <>
              <StatusBadge active={site.is_active} />
              {vpnConnected && (
                <Badge variant="outline" className="gap-1 text-xs border-success/30 bg-success/10 text-success">
                  <Globe className="h-3 w-3" /> VPN
                </Badge>
              )}
              {onlineAgent && (
                <Badge variant="outline" className="gap-1 text-xs border-info/30 bg-info/10 text-info">
                  <Bot className="h-3 w-3" /> {t('SiteDetailPage.tabs.agent')}
                </Badge>
              )}
              {/* Reads this site's data again; it does not sync any controller. */}
              <Button
                variant="outline"
                size="sm"
                onClick={() => queryClient.invalidateQueries({ predicate: (q) => q.queryKey.includes(siteId) })}
                busy={isFetching}
              >
                <RefreshCw className={cn('mr-2 h-4 w-4', isFetching && 'animate-spin')} />
                {t('common:refresh')}
              </Button>
              <Button variant="outline" size="sm" disabled={!mayChangeSite} onClick={() => { setActiveTab('settings'); setEditMode(true); }}>
                <Edit className="mr-2 h-4 w-4" /> {t('SiteDetailPage.actions.edit')}
              </Button>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button aria-label={t('common:moreActions')} variant="outline" size="icon" className="h-9 w-9"><MoreHorizontal className="h-4 w-4" /></Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-52">
                  <DropdownMenuItem onClick={() => navigate(`/devices?site=${siteId}`)}>
                    <Eye className="mr-2 h-4 w-4" /> {t('SiteDetailPage.actions.viewAllDevices')}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem className="text-destructive focus:text-destructive" disabled={!mayDeleteSite} onClick={() => setDeleteOpen(true)}>
                    <Trash2 className="mr-2 h-4 w-4" /> {t('SiteDetailPage.actions.deleteSite')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </>
          }
        />
        <StaleReadBanner show={isError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

        <ViewOnlyNote show={!mayChangeSite && !mayWriteVpn && !mayWriteAgents} />
        {!mayChangeSite && (mayWriteVpn || mayWriteAgents) && (
          <p className="text-sm text-muted-foreground">{t('SiteDetailPage.siteLocked')}</p>
        )}

        {/* ---- Quick Stats ---- */}
        <StatsGrid
          columns={4}
          stats={[
            { title: t('SiteDetailPage.stats.controllers'), value: site.controller_count, icon: Server, variant: 'primary' },
            { title: t('SiteDetailPage.stats.devices'), value: site.device_count, icon: Wifi, variant: 'info' },
            { title: t('SiteDetailPage.stats.online'), value: site.online_device_count, icon: Activity, variant: 'success' },
            {
              title: t('SiteDetailPage.stats.health'),
              value: knownCount > 0 ? `${formatPercent(healthPct)}` : '-',
              icon: Shield,
              variant: knownCount === 0 ? 'default' : healthPct >= 90 ? 'success' : healthPct >= 70 ? 'warning' : 'destructive',
              description: [
                notOnlineCount > 0 && t('SiteDetailPage.stats.devicesNotOnline', { count: notOnlineCount }),
                unknownCount > 0 && t('SiteDetailPage.stats.devicesUnknown', { count: unknownCount }),
              ].filter(Boolean).join(' · ') || undefined,
            },
          ]}
        />


        {/* ---- Tabs ---- */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList>
            <TabsTrigger value="overview" className="gap-1.5">
              <Building2 className="h-4 w-4" /> {t('SiteDetailPage.tabs.overview')}
            </TabsTrigger>
            <TabsTrigger value="network" className="gap-1.5">
              <Network className="h-4 w-4" /> {t('SiteDetailPage.tabs.network')}
              {site.subnets.length > 0 && (
                <Badge variant="secondary" className="ml-1 px-1.5 py-0 text-xs tabular-nums">{site.subnets.length}</Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="vpn" className="gap-1.5">
              <Globe className="h-4 w-4" /> {t('SiteDetailPage.tabs.vpn')}
              {vpnConnected && (
                <>
                  <span className="ml-1 h-2 w-2 rounded-full bg-success" title={t('statusValues.connected', { ns: 'common' })} />
                  <span className="sr-only">{t('statusValues.connected', { ns: 'common' })}</span>
                </>
              )}
            </TabsTrigger>
            {mayReadAgents && (
              <TabsTrigger value="agent" className="gap-1.5">
                <Bot className="h-4 w-4" /> {t('SiteDetailPage.tabs.agent')}
                {onlineAgent && (
                  <>
                    <span className="ml-1 h-2 w-2 rounded-full bg-success" title={t('statusValues.online', { ns: 'common' })} />
                    <span className="sr-only">{t('statusValues.online', { ns: 'common' })}</span>
                  </>
                )}
              </TabsTrigger>
            )}
            <TabsTrigger value="devices" className="gap-1.5">
              <Wifi className="h-4 w-4" /> {t('SiteDetailPage.tabs.devices')}
              {site.device_count > 0 && (
                <Badge variant="secondary" className="ml-1 px-1.5 py-0 text-xs tabular-nums">{site.device_count}</Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="settings" className="gap-1.5">
              <Settings className="h-4 w-4" /> {t('SiteDetailPage.tabs.settings')}
            </TabsTrigger>
          </TabsList>


          {/* --- Overview Tab --- */}
          <TabsContent value="overview" className="space-y-6">
            <div className="grid gap-6 lg:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Building2 className="h-4 w-4 text-primary" /> {t('SiteDetailPage.overview.siteInformation')}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="divide-y-0">
                    <DetailRow label={t('SiteDetailPage.fields.name')} value={site.name} />
                    <DetailRow label={t('SiteDetailPage.fields.slug')} value={site.slug} mono copyable />
                    <DetailRow label={t('SiteDetailPage.fields.id')} value={site.id} mono copyable />
                    <DetailRow label={t('SiteDetailPage.fields.gatewayIp')} value={site.gateway_ip} mono copyable />
                    <DetailRow label={t('SiteDetailPage.fields.status')} value={site.is_active ? t('SiteDetailPage.common.active') : t('SiteDetailPage.common.inactive')} />
                    <DetailRow label={t('SiteDetailPage.fields.subnets')} value={site.subnets.length > 0 ? site.subnets.map(s => s.cidr).join(', ') : null} mono />
                    <DetailRow label={t('SiteDetailPage.fields.description')} value={site.description} />
                  </dl>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <MapPin className="h-4 w-4 text-primary" /> {t('SiteDetailPage.overview.locationAndTime')}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="divide-y-0">
                    <DetailRow label={t('SiteDetailPage.fields.address')} value={site.address} />
                    <DetailRow label={t('SiteDetailPage.fields.city')} value={site.city} />
                    <DetailRow label={t('SiteDetailPage.fields.country')} value={site.country} />
                    <DetailRow label={t('SiteDetailPage.fields.timezone')} value={site.timezone} />
                    <DetailRow label={t('SiteDetailPage.fields.timeFormat')} value={site.time_format} />
                    <DetailRow label={t('SiteDetailPage.fields.dateFormat')} value={site.date_format} />
                    <DetailRow label={t('SiteDetailPage.fields.created')} value={formatDate(site.created_at)} />
                    <DetailRow label={t('SiteDetailPage.fields.updated')} value={formatDate(site.updated_at)} />
                  </dl>
                </CardContent>
              </Card>
            </div>

            {/* Connectivity Status Summary */}
            <div className="grid gap-6 lg:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Globe className="h-4 w-4 text-primary" /> {t('SiteDetailPage.overview.vpnStatus')}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {vpnLoading ? <Skeleton className="h-16" /> : vpnError && !vpnConfig ? (
                    // A failed read is not "No VPN configured".
                    <p className="text-sm text-muted-foreground py-4 text-center" role="alert">{t('common:StatsGrid.unavailable')}</p>
                  ) : vpnConfig ? (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-muted-foreground">{t('SiteDetailPage.vpn.provider')}</span>
                        <span className="text-sm font-medium">{vpnTypeLabel(vpnConfig.vpn_type)}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-muted-foreground">{t('SiteDetailPage.fields.status')}</span>
                        <Badge variant="outline" className={cn('text-xs', VPN_STATUS_COLORS[vpnConfig.status] ?? '')}>
                          {siteVpnStatusText(t, vpnConfig.status)}
                        </Badge>
                      </div>
                      {vpnConfig.last_health_check && (
                        <div className="flex items-center justify-between">
                          <span className="text-sm text-muted-foreground">{t('SiteDetailPage.vpn.lastCheck')}</span>
                          <span className="text-xs text-muted-foreground">{formatRelative(vpnConfig.last_health_check, t)}</span>
                        </div>
                      )}
                      <Button variant="outline" size="sm" className="w-full mt-2" onClick={() => setActiveTab('vpn')}>
                        {t('SiteDetailPage.actions.configureVpn')}
                      </Button>
                    </div>
                  ) : (
                    <div className="text-center py-4">
                      <Unplug className="h-8 w-8 text-muted-foreground mx-auto mb-2" />
                      <p className="text-sm text-muted-foreground">{t('SiteDetailPage.overview.noVpnConfigured')}</p>
                      <Button variant="outline" size="sm" className="mt-3" onClick={() => setActiveTab('vpn')}>
                        {t('SiteDetailPage.actions.setupVpn')}
                      </Button>
                    </div>
                  )}
                </CardContent>
              </Card>

              {mayReadAgents && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Bot className="h-4 w-4 text-primary" /> {t('SiteDetailPage.overview.agentStatus')}
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    {agentsLoading ? <Skeleton className="h-16" /> : agentsError ? (
                      <p className="text-sm text-muted-foreground py-4 text-center" role="alert">{t('common:StatsGrid.unavailable')}</p>
                    ) : agents.length > 0 ? (
                      <div className="space-y-3">
                        {agents.slice(0, 2).map(agent => (
                          <div key={agent.id} className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <span className={cn('h-2 w-2 shrink-0 rounded-full',
                                agent.status === 'online' ? 'bg-success' : agent.status === 'error' ? 'bg-destructive' : 'bg-muted-foreground'
                              )} />
                              <span className="text-sm font-medium">{agent.name}</span>
                            </div>
                            <Badge variant="outline" className={cn('text-xs', AGENT_STATUS_COLORS[agent.status] ?? '')}>
                              {statusText(t, agent.status)}
                            </Badge>
                          </div>
                        ))}
                        {agents.length > 2 && (
                          <p className="text-xs text-muted-foreground">{t('common:ConfirmDialog.moreItems', { count: agents.length - 2 })}</p>
                        )}
                        <Button variant="outline" size="sm" className="w-full mt-2" onClick={() => setActiveTab('agent')}>
                          {t('SiteDetailPage.actions.manageAgents')}
                        </Button>
                      </div>
                    ) : (
                      <div className="text-center py-4">
                        <Bot className="h-8 w-8 text-muted-foreground mx-auto mb-2" />
                        <p className="text-sm text-muted-foreground">{t('SiteDetailPage.overview.noAgentsDeployed')}</p>
                        <Button variant="outline" size="sm" className="mt-3" onClick={() => setActiveTab('agent')}>
                          {t('SiteDetailPage.actions.deployAgent')}
                        </Button>
                      </div>
                    )}
                  </CardContent>
                </Card>
              )}
            </div>

            {/* Device Health Summary */}
            {site.device_count > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Activity className="h-4 w-4 text-primary" /> {t('SiteDetailPage.overview.deviceHealthSummary')}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center gap-6">
                    <div className="flex-1">
                      <div className="flex justify-between gap-3 text-sm mb-2">
                        <span className="text-muted-foreground">{t('SiteDetailPage.overview.devicesOnlineRatio', { count: site.device_count, online: site.online_device_count, total: site.device_count })}</span>
                        <span className={cn('font-medium',
                          knownCount === 0 ? 'text-muted-foreground' : healthPct >= 90 ? 'text-success' : healthPct >= 70 ? 'text-warning' : 'text-destructive',
                        )}>{knownCount > 0 ? formatPercent(healthPct) : '-'}</span>
                      </div>
                      <div className="h-2.5 w-full overflow-hidden rounded-full bg-muted">
                        <div className={cn('h-full rounded-full transition-all duration-500',
                          healthPct >= 90 ? 'bg-success' : healthPct >= 70 ? 'bg-warning' : 'bg-destructive',
                        )} style={{ width: `${healthPct}%` }} />
                      </div>
                    </div>
                    <div className="flex gap-6 text-sm">
                      <div className="text-center">
                        <div className="text-lg font-bold text-success tabular-nums">{site.online_device_count}</div>
                        <div className="text-xs text-muted-foreground">{t('SiteDetailPage.stats.online')}</div>
                      </div>
                      <div className="text-center">
                        <div className={cn('text-lg font-bold tabular-nums', notOnlineCount > 0 ? 'text-warning' : 'text-muted-foreground')}>{notOnlineCount}</div>
                        <div className="text-xs text-muted-foreground">{t('SiteDetailPage.stats.notOnline')}</div>
                      </div>
                      {unknownCount > 0 && (
                        <div className="text-center">
                          <div className="text-lg font-bold text-muted-foreground tabular-nums">{unknownCount}</div>
                          <div className="text-xs text-muted-foreground">{t('SiteDetailPage.stats.unknown')}</div>
                        </div>
                      )}
                    </div>
                  </div>
                </CardContent>
              </Card>
            )}
          </TabsContent>


          {/* --- Network Tab --- */}
          <TabsContent value="network" className="space-y-6">
            <SiteNetworkTab
              site={site}
              siteId={siteId!}
              onUpdate={(data) => updateMutation.mutateAsync(data)}
              isPending={updateMutation.isPending}
              agents={agents}
              toast={toast}
            />
          </TabsContent>


          {/* --- VPN Tab --- */}
          <TabsContent value="vpn" className="space-y-6">
            <SiteVPNTab
              siteId={siteId!}
              vpnConfig={vpnConfig}
              vpnLoading={vpnLoading}
              vpnRead={vpnRead}
              toast={toast}
            />
          </TabsContent>


          {/* --- Agent Tab --- */}
          <TabsContent value="agent" className="space-y-6">
            <SiteAgentTab
              siteId={siteId!}
              siteName={site.name}
              agents={agents}
              agentsLoading={agentsLoading}
              agentsError={agentsError}
              onRetryAgents={() => refetchAgents()}
              toast={toast}
            />
            <AgentSchedulesPanel siteId={siteId} />
          </TabsContent>


          {/* --- Devices Tab --- */}
          <TabsContent value="devices" className="space-y-4">
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <CardTitle className="min-w-0 wrap-anywhere text-base">
                    {t('SiteDetailPage.devices.titleAt', { name: site.name })}
                    <Badge variant="secondary" className="ml-2 tabular-nums">{site.device_count}</Badge>
                  </CardTitle>
                  <Button asChild variant="outline" size="sm"><Link to={`/devices?site=${siteId}`}>
                    <ExternalLink className="mr-2 h-3.5 w-3.5" /> {t('SiteDetailPage.actions.fullInventory')}
                  </Link></Button>
                </div>
              </CardHeader>
              <CardContent className="pt-0">
                {devicesLoading ? (
                  <div className="space-y-3 py-4">
                    {Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-12 w-full" />)}
                  </div>
                ) : devicesError && !devicePage ? (
                  <ErrorState error={devicesError} onRetry={() => refetchDevices()} />
                ) : (
                  <>
                    <ListCapNote shown={devicePage?.items.length ?? 0} total={devicePage?.total} className="mb-3" />
                    <DataTable embedded columns={deviceColumns} data={devicePage?.items ?? []} getRowId={(d) => d.id}
                      itemName={t('SiteDetailPage.devices.itemName')} onRowClick={(d) => navigate(`/devices/${d.id}`)}
                      rowHref={(d) => `/devices/${d.id}`} />
                  </>
                )}
              </CardContent>
            </Card>
          </TabsContent>


          {/* --- Settings Tab --- */}
          <TabsContent value="settings" className="space-y-6">
            <SiteSettingsForm site={site} editMode={editMode} setEditMode={setEditMode}
              draft={settingsDraft} setDraft={setSettingsDraft}
              onSave={(data) => updateMutation.mutate(data, {
                onSuccess: () => { setEditMode(false); setSettingsDraft({}); },
              })}
              isPending={updateMutation.isPending} />
          </TabsContent>
        </Tabs>


        {/* ---- Delete Confirmation ---- */}
        <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t('SiteDetailPage.deleteDialog.title', { name: site.name })}</AlertDialogTitle>
              <AlertDialogDescription>
                {t('SiteDetailPage.deleteDialog.description')}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t('SiteDetailPage.common.cancel')}</AlertDialogCancel>
              <AlertDialogAction className="bg-destructive text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50" onClick={() => deleteMutation.mutate()} disabled={deleteMutation.isPending}>
                {deleteMutation.isPending ? t('SiteDetailPage.deleteDialog.deleting') : t('SiteDetailPage.actions.deleteSite')}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

      </div>
    </TooltipProvider>
  );
}


/* ============================================================
   Network Tab · Subnet management + reachability
   ============================================================ */

const subnetName = (subnet: SubnetEntry) => (subnet.name ? `${subnet.cidr} (${subnet.name})` : subnet.cidr);

function SiteNetworkTab({ site, siteId, onUpdate, isPending, agents, toast }: {
  site: Site; siteId: string;
  /** Rejects when the server refuses the change (the page has already shown why). */
  onUpdate: (data: Record<string, unknown>) => Promise<unknown>;
  isPending: boolean;
  agents: AgentSummary[];
  toast: ReturnType<typeof useToast>['toast'];
}) {
  const { t } = useTranslation('sites');
  const mayChangeSite = useMayChangeSite(siteId);
  // The scan is a task for the agent (agents.py).
  const mayScan = useMayWrite('agent:write', siteId);
  const confirmAction = useConfirm();
  const [showAddSubnet, setShowAddSubnet] = useState(false);
  const [editGateway, setEditGateway] = useState(false);
  const [gatewayIp, setGatewayIp] = useState(site.gateway_ip ?? '');
  const queryClient = useQueryClient();

  // IPv4 or IPv6, as the server takes them; addressOk judges the numbers.
  const CIDR_RE = /^[\da-f.:]*[.:][\da-f.:]*\/\d{1,3}$/i;
  const IP_RE = /^[\da-f.:]*[.:][\da-f.:]*$/i;

  // Subnet form schema. CIDR validated via regex; vlan_id optional 1-4094.
  const subnetSchema = z
    .object({
      cidr: z.string().min(1, t('SiteDetailPage.network.validation.cidrRequired')).refine(addressOk, 'Not a valid IP address or network.'),
      name: z.string(),
      vlan_id: z.string(),
      description: z.string(),
    })
    .superRefine((data, ctx) => {
      if (!CIDR_RE.test(data.cidr.trim())) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['cidr'],
          message: t('SiteDetailPage.network.validation.cidrInvalid'),
        });
      }
      if (data.vlan_id) {
        const n = Number(data.vlan_id);
        if (!Number.isInteger(n) || n < 1 || n > 4094) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['vlan_id'],
            message: t('SiteDetailPage.network.validation.vlanRange'),
          });
        }
      }
    });
  type SubnetFormValues = z.infer<typeof subnetSchema>;
  const subnetDefaults: SubnetFormValues = { cidr: '', name: '', vlan_id: '', description: '' };

  const handleRemoveSubnet = (idx: number) => {
    onUpdate({ subnets: site.subnets.filter((_, i) => i !== idx) }).catch(() => {});
  };

  const handleSaveGateway = async () => {
    const ip = gatewayIp.trim();
    if (ip && !(IP_RE.test(ip) && addressOk(ip))) {
      toast({ title: t('SiteDetailPage.network.invalidIpTitle'), description: t('SiteDetailPage.network.invalidIpDesc'), variant: 'destructive' });
      return;
    }
    try {
      await onUpdate({ gateway_ip: ip || null });
    } catch {
      return; // refused: the typed address stays in the field
    }
    setEditGateway(false);
  };

  // Scan trigger via agent
  const scanMutation = useMutation({
    mutationFn: async () => {
      const onlineAgent = agents.find(a => a.status === 'online');
      if (!onlineAgent) throw new Error(t('SiteDetailPage.network.errors.noOnlineAgent'));
      const targets = site.subnets.map(s => s.cidr);
      if (targets.length === 0) throw new Error(t('SiteDetailPage.network.errors.noSubnetsToScan'));
      return agentsApi.createTask(onlineAgent.id, {
        task_type: 'scan_network',
        // The agent reads the kind of scan here; it never read a list of methods.
        task_data: { scan_type: 'quick', targets },
        priority: 3,
      });
    },
    onSuccess: () => {
      toast({ title: t('SiteDetailPage.network.scanStartedTitle'), description: t('SiteDetailPage.network.scanStartedDesc') });
      queryClient.invalidateQueries({ queryKey: ['site-agents', siteId] });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.network.scanFailedTitle'), description: getApiErrorMessage(err, t('SiteDetailPage.network.scanFailedDesc')), variant: 'destructive' });
    },
  });

  const onlineAgent = agents.find(a => a.status === 'online');

  return (
    <>
      {/* Gateway IP */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="text-base flex items-center gap-2">
              <Signal className="h-4 w-4 text-primary" /> {t('SiteDetailPage.network.siteGateway')}
            </CardTitle>
            {!editGateway && (
              <Button variant="outline" size="sm" disabled={!mayChangeSite} onClick={() => setEditGateway(true)}>
                <Edit className="mr-2 h-4 w-4" /> {t('SiteDetailPage.actions.edit')}
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {editGateway ? (
            <div className="flex items-end gap-3">
              <div className="flex-1">
                <Label>{t('SiteDetailPage.fields.gatewayIp')}</Label>
                <CheckedInput check="address" aria-label={t('SiteDetailPage.fields.gatewayIp')} value={gatewayIp} onChange={(e) => setGatewayIp(e.target.value)}
                  placeholder={t('SiteDetailPage.network.gatewayIpPlaceholder')} className="font-mono" />
              </div>
              <Button onClick={handleSaveGateway} disabled={isPending || netProblem('address', gatewayIp)}>{t('SiteDetailPage.common.save')}</Button>
              <Button variant="outline" onClick={() => { setEditGateway(false); setGatewayIp(site.gateway_ip ?? ''); }}>{t('SiteDetailPage.common.cancel')}</Button>
            </div>
          ) : (
            <div className="flex items-center gap-3">
              <span className="font-mono text-sm">{site.gateway_ip || t('SiteDetailPage.network.notConfigured')}</span>
              {site.gateway_ip && (
                <Badge variant="outline" className="text-xs border-border">
                  {site.subnets.length > 0 ? t('SiteDetailPage.network.routeToSubnets') : t('SiteDetailPage.network.noSubnets')}
                </Badge>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Subnets */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-base flex items-center gap-2">
              <Network className="h-4 w-4 text-primary" /> {t('SiteDetailPage.network.subnets')}
              <Badge variant="secondary" className="tabular-nums">{site.subnets.length}</Badge>
            </CardTitle>
            <div className="flex flex-wrap gap-2">
              {onlineAgent && site.subnets.length > 0 && (
                <Button variant="outline" size="sm" onClick={() => scanMutation.mutate()} disabled={!mayScan || scanMutation.isPending}>
                  <Search className={cn('mr-2 h-4 w-4', scanMutation.isPending && 'animate-spin')} />
                  {t('SiteDetailPage.network.scanAllSubnets')}
                </Button>
              )}
              <Button size="sm" disabled={!mayChangeSite} onClick={() => setShowAddSubnet(true)}>
                <Plus className="mr-2 h-4 w-4" /> {t('SiteDetailPage.network.addSubnet')}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {site.subnets.length === 0 ? (
            <div className="text-center py-8">
              <Network className="h-10 w-10 text-muted-foreground mx-auto mb-3" />
              <p className="text-sm font-medium">{t('SiteDetailPage.network.emptyTitle')}</p>
              <p className="text-xs text-muted-foreground mt-1">{t('SiteDetailPage.network.emptyDesc')}</p>
              <Button variant="outline" size="sm" className="mt-4" disabled={!mayChangeSite} onClick={() => setShowAddSubnet(true)}>
                <Plus className="mr-2 h-4 w-4" /> {t('SiteDetailPage.network.addFirstSubnet')}
              </Button>
            </div>
          ) : (
            <div className="space-y-2">
              {site.subnets.map((subnet, idx) => (
                <div key={subnet.cidr} className="flex items-center justify-between p-3 rounded-lg border border-border hover:bg-accent">
                  <div className="flex items-center gap-4">
                    <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/10">
                      <Network className="h-4 w-4 text-primary" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-medium">{subnet.cidr}</span>
                        {subnet.name && <Badge variant="secondary" className="text-xs">{subnet.name}</Badge>}
                        {subnet.vlan_id && <Badge variant="outline" className="text-xs">VLAN {subnet.vlan_id}</Badge>}
                      </div>
                      {subnet.description && <p className="text-xs text-muted-foreground mt-0.5">{subnet.description}</p>}
                    </div>
                  </div>
                  <Button variant="ghost" size="icon" className="h-8 w-8 text-destructive/80 hover:text-destructive"
                    aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.network.removeSubnetAction'), name: subnetName(subnet) })}
                    disabled={!mayChangeSite}
                    onClick={async () => {
                      const ok = await confirmAction({
                        title: t('SiteDetailPage.network.confirmRemoveSubnet'),
                        description: t('SiteDetailPage.network.removeSubnetBody'),
                        items: [subnetName(subnet)],
                        confirmLabel: t('SiteDetailPage.network.removeSubnetAction'),
                        destructive: true,
                      });
                      if (!ok) return;
                      handleRemoveSubnet(idx);
                    }}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Add Subnet Dialog */}
      <FormDialog<SubnetFormValues>
        open={showAddSubnet}
        onOpenChange={setShowAddSubnet}
        title={t('SiteDetailPage.network.addSubnet')}
        description={t('SiteDetailPage.network.addSubnetDesc')}
        schema={subnetSchema}
        defaultValues={subnetDefaults}
        submitLabel={t('SiteDetailPage.network.addSubnet')}
        onSubmit={async (values) => {
          const entry: SubnetEntry = {
            cidr: values.cidr.trim(),
            name: values.name.trim(),
            vlan_id: values.vlan_id ? Number(values.vlan_id) : null,
            description: values.description.trim(),
          };
          // A refusal rejects: the dialog stays open and shows the reason.
          await onUpdate({ subnets: [...site.subnets, entry] });
          setShowAddSubnet(false);
        }}
      >
        {(form) => (
          <>
            <FormField
              control={form.control}
              name="cidr"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('SiteDetailPage.network.form.cidr')}</FormLabel>
                  <FormControl>
                    <Input verbatim spellCheck={false} aria-required="true" placeholder="192.168.1.0/24" className="font-mono" {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <div className="grid grid-cols-2 gap-3">
              <FormField
                control={form.control}
                name="name"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('SiteDetailPage.fields.name')}</FormLabel>
                    <FormControl>
                      <Input placeholder={t('SiteDetailPage.network.form.namePlaceholder')} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
              <FormField
                control={form.control}
                name="vlan_id"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>{t('SiteDetailPage.network.form.vlanId')}</FormLabel>
                    <FormControl>
                      <Input type="number" placeholder="1" min={1} max={4094} {...field} />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>
            <FormField
              control={form.control}
              name="description"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>{t('SiteDetailPage.fields.description')}</FormLabel>
                  <FormControl>
                    <Input placeholder={t('SiteDetailPage.network.form.descriptionPlaceholder')} {...field} />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
          </>
        )}
      </FormDialog>
    </>
  );
}


/* ============================================================
   VPN Tab · Site VPN configuration (Freedom of choice)
   Supports: Brain VPN (firewall built-in), Tailscale, WireGuard,
   OpenVPN, Netbird, ZeroTier, IPsec · any combination
   ============================================================ */

const BRAIN_TYPES = new Set(['opnsense', 'pfsense', 'mikrotik', 'openwrt']);

const vpnConfigName = (cfg: SiteVPNConfig) =>
  [vpnTypeLabel(cfg.vpn_type), cfg.vpn_endpoint || cfg.tailscale_hostname || cfg.netbird_peer_id || cfg.zerotier_network_id]
    .filter(Boolean).join(' \u00b7 ');

/**
 * The plain text fields of the VPN form, with their label. Emptied, they go out as null ("clear it"); leaving them out
 * means "keep it". No secret and no column that needs a value belongs here.
 */
const CLEARABLE_VPN_FIELDS = {
  health_check_ip: 'healthCheckIp',
  tailscale_node: 'form.tailscaleNode',
  tailscale_hostname: 'form.tailscaleHostname',
  wireguard_interface: 'form.interface',
  vpn_endpoint: 'endpoint',
  openvpn_config_path: 'form.configPath',
  netbird_peer_id: 'form.peerId',
  netbird_group: 'form.group',
  zerotier_network_id: 'form.zerotierNetworkId',
} as const;
type ClearableVpnField = keyof typeof CLEARABLE_VPN_FIELDS;
type SiteVPNPatch = Omit<Partial<SiteVPNConfig>, ClearableVpnField> & { [K in ClearableVpnField]?: string | null };

function SiteVPNTab({ siteId, vpnConfig, vpnLoading, vpnRead, toast }: {
  siteId: string;
  vpnConfig: SiteVPNConfig | null | undefined;
  vpnLoading: boolean;
  vpnRead: UseQueryResult<SiteVPNConfig | null>;
  toast: ReturnType<typeof useToast>['toast'];
}) {
  const { t } = useTranslation('sites');
  // The server's own rule for every change on this tab (vpn.py). Testing and discovering are reads.
  const mayWriteVpn = useMayWrite('vpn:write', siteId);
  const confirmAction = useConfirm();
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [showOvpnImport, setShowOvpnImport] = useState(false);
  const [brainDiscovery, setBrainDiscovery] = useState<BrainVPNDiscovery | null>(null);
  const [discoveringBrain, setDiscoveringBrain] = useState<string | null>(null);
  const [importingServer, setImportingServer] = useState<string | null>(null);
  const [syncingController, setSyncingController] = useState<string | null>(null);

  const [form, setForm] = useState({
    vpn_type: vpnConfig?.vpn_type ?? 'tailscale',
    enabled: vpnConfig?.enabled ?? true,
    tailscale_node: vpnConfig?.tailscale_node ?? '',
    tailscale_hostname: vpnConfig?.tailscale_hostname ?? '',
    wireguard_interface: vpnConfig?.wireguard_interface ?? '',
    vpn_endpoint: vpnConfig?.vpn_endpoint ?? '',
    health_check_ip: vpnConfig?.health_check_ip ?? '',
    remote_subnets: (vpnConfig?.remote_subnets ?? []).join(', '),
    local_subnets: (vpnConfig?.local_subnets ?? []).join(', '),
    openvpn_config_path: vpnConfig?.openvpn_config_path ?? '',
    netbird_peer_id: vpnConfig?.netbird_peer_id ?? '',
    netbird_group: vpnConfig?.netbird_group ?? '',
    zerotier_network_id: vpnConfig?.zerotier_network_id ?? '',
  });

  useEffect(() => {
    if (vpnConfig && !editing) {
      setForm({
        vpn_type: vpnConfig.vpn_type ?? 'tailscale',
        enabled: vpnConfig.enabled ?? true,
        tailscale_node: vpnConfig.tailscale_node ?? '',
        tailscale_hostname: vpnConfig.tailscale_hostname ?? '',
        wireguard_interface: vpnConfig.wireguard_interface ?? '',
        vpn_endpoint: vpnConfig.vpn_endpoint ?? '',
        health_check_ip: vpnConfig.health_check_ip ?? '',
        remote_subnets: (vpnConfig.remote_subnets ?? []).join(', '),
        local_subnets: (vpnConfig.local_subnets ?? []).join(', '),
        openvpn_config_path: vpnConfig.openvpn_config_path ?? '',
        netbird_peer_id: vpnConfig.netbird_peer_id ?? '',
        netbird_group: vpnConfig.netbird_group ?? '',
        zerotier_network_id: vpnConfig.zerotier_network_id ?? '',
      });
    }
  }, [vpnConfig, editing]);

  // Fetch brain-capable controllers at this site
  const { data: controllersRes } = useQuery({
    queryKey: ['controllers', 'of-site', siteId],
    queryFn: async () => ({ data: await everyController<{ id: string; controller_type: string; name?: string }>(siteId) }),
  });
  const brainControllers = useMemo(() => {
    type CtrlItem = { id: string; controller_type: string; name?: string; [k: string]: unknown };
    const raw = controllersRes?.data;
    const all: CtrlItem[] = (raw && typeof raw === 'object' && 'items' in raw ? (raw as { items: CtrlItem[] }).items : raw) ?? [];
    return (Array.isArray(all) ? all : []).filter((c) => BRAIN_TYPES.has(c.controller_type));
  }, [controllersRes]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const payload: SiteVPNPatch = {
        vpn_type: form.vpn_type,
        enabled: form.enabled,
        health_check_ip: form.health_check_ip || null,
        remote_subnets: form.remote_subnets ? form.remote_subnets.split(',').map(s => s.trim()).filter(Boolean) : [],
        local_subnets: form.local_subnets ? form.local_subnets.split(',').map(s => s.trim()).filter(Boolean) : [],
      };
      if (form.vpn_type === 'tailscale') {
        payload.tailscale_node = form.tailscale_node || null;
        payload.tailscale_hostname = form.tailscale_hostname || null;
      } else if (form.vpn_type === 'wireguard') {
        payload.wireguard_interface = form.wireguard_interface || null;
        payload.vpn_endpoint = form.vpn_endpoint || null;
      } else if (form.vpn_type === 'openvpn') {
        payload.openvpn_config_path = form.openvpn_config_path || null;
      } else if (form.vpn_type === 'netbird') {
        payload.netbird_peer_id = form.netbird_peer_id || null;
        payload.netbird_group = form.netbird_group || null;
      } else if (form.vpn_type === 'zerotier') {
        payload.zerotier_network_id = form.zerotier_network_id || null;
      }
      const { data } = await vpnApi.updateSiteConfig(siteId, payload as Partial<SiteVPNConfig>);
      // The server answers with the stored configuration: a field it was asked to clear and still holds was not cleared.
      return (Object.keys(CLEARABLE_VPN_FIELDS) as ClearableVpnField[]).filter((f) => payload[f] === null && data?.[f]);
    },
    onSuccess: (kept) => {
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
      queryClient.invalidateQueries({ queryKey: ['vpnPreflight', siteId] });
      if (kept.length > 0) {
        toast({
          title: t('SiteDetailPage.vpn.toasts.notClearedTitle'),
          description: t('SiteDetailPage.vpn.toasts.notClearedDesc', {
            fields: kept.map((f) => t(`SiteDetailPage.vpn.${CLEARABLE_VPN_FIELDS[f]}`)).join(', '),
          }),
          variant: 'destructive',
        });
      } else {
        toast({ title: t('SiteDetailPage.vpn.toasts.saved') });
      }
      setEditing(false);
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.saveFailed')), variant: 'destructive' });
    },
  });

  // A test saves what it finds, so the server asks for "write" at the site next to vpn:read.
  const mayTest = useMayWrite('vpn:read', siteId, 'write');
  const testMutation = useMutation({
    // The primary configuration without an id.
    mutationFn: (configId?: string) => vpnApi.testSiteVPN(siteId, configId),
    onSuccess: (res) => {
      // Backend POST /vpn/sites/{id}/test returns `vpn_connected` (not `reachable`).
      // `checked: false`: there was nothing to look at, so `vpn_connected` says nothing. Servers before 27.01 send neither.
      const data = res.data as { checked?: boolean; vpn_connected?: boolean; latency_ms?: number | null; error?: string | null };
      if (data?.checked === false) {
        toast({ title: t('SiteDetailPage.vpn.toasts.testNotChecked'), description: data.error || t('SiteDetailPage.vpn.toasts.testNotCheckedDesc') });
      } else if (data?.vpn_connected) {
        toast({
          title: t('SiteDetailPage.vpn.toasts.testPassed'),
          description: data.latency_ms != null ? t('SiteDetailPage.vpn.toasts.latency', { ms: data.latency_ms }) : undefined,
        });
      } else {
        toast({ title: t('SiteDetailPage.vpn.toasts.testFailed'), description: data?.error || t('SiteDetailPage.vpn.toasts.siteNotReachable'), variant: 'destructive' });
      }
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.vpn.toasts.testError'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.connectivityFailed')), variant: 'destructive' });
    },
  });

  // Brain VPN discovery
  const handleDiscoverBrain = async (controllerId: string) => {
    setDiscoveringBrain(controllerId);
    try {
      const res = await vpnApi.brain.discoverServers(controllerId);
      setBrainDiscovery(res.data);
    } catch (err: unknown) {
      toast({ title: t('SiteDetailPage.vpn.toasts.discoveryFailed'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.couldNotReachBrain')), variant: 'destructive' });
    } finally {
      setDiscoveringBrain(null);
    }
  };

  // Brain VPN import
  const handleImportBrainVPN = async (controllerId: string, vpnType: string, server: BrainVPNServer) => {
    if (importingServer) return; // prevent double-click
    setImportingServer(server.id);
    try {
      const res = await vpnApi.brain.importConfig(controllerId, {
        vpn_type: vpnType,
        vpn_server_id: server.id,
        site_id: siteId,
      });
      toast({ title: t('SiteDetailPage.vpn.toasts.imported'), description: res.data.message });
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
      setBrainDiscovery(null);
    } catch (err: unknown) {
      toast({ title: t('SiteDetailPage.vpn.toasts.importFailed'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.importConfigFailed')).slice(0, 200), variant: 'destructive' });
    } finally {
      setImportingServer(null);
    }
  };

  // Brain subnet sync
  const handleSyncBrainSubnets = async (controllerId: string) => {
    if (syncingController) return; // prevent double-click
    setSyncingController(controllerId);
    try {
      const res = await vpnApi.brain.syncSubnets(controllerId);
      toast({ title: t('SiteDetailPage.vpn.toasts.subnetsSynced'), description: res.data.message });
      queryClient.invalidateQueries({ queryKey: ['site', siteId] });
    } catch (err: unknown) {
      toast({ title: t('SiteDetailPage.vpn.toasts.syncFailed'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.syncSubnetsFailed')).slice(0, 200), variant: 'destructive' });
    } finally {
      setSyncingController(null);
    }
  };

  // OpenVPN config import. Errors propagate to FormDialog's banner.
  const ovpnImportMutation = useMutation({
    mutationFn: (values: { config_content: string; config_id?: string }) =>
      vpnApi.importOpenVPNConfig({ site_id: siteId, ...values }),
    onSuccess: (res) => {
      toast({ title: t('SiteDetailPage.vpn.toasts.ovpnImported'), description: t('SiteDetailPage.vpn.toasts.ovpnEndpoint', { endpoint: res.data.vpn_endpoint, port: res.data.port }) });
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
      setShowOvpnImport(false);
    },
  });

  const ovpnSchema = z.object({
    config_content: z.string().min(1, t('SiteDetailPage.vpn.validation.pasteConfig')).max(102400, t('SiteDetailPage.vpn.validation.configTooLarge')),
    config_id: z.union([z.string().uuid(), z.literal('')]),
  });
  type OvpnFormValues = z.infer<typeof ovpnSchema>;

  // ── Multi-VPN Per Site ──────────────────────────────
  const [showAddConfig, setShowAddConfig] = useState(false);
  const [addConfigForm, setAddConfigForm] = useState({ vpn_type: 'tailscale', enabled: true });

  const configsRead = useQuery<SiteVPNConfigList>({
    queryKey: ['siteVpnConfigs', siteId],
    queryFn: async () => {
      const r = await vpnApi.siteConfigs.list(siteId);
      return r.data;
    },
    enabled: !!siteId,
  });
  const multiConfigs = configsRead.data;

  const createSiteConfig = useMutation({
    mutationFn: (data: Partial<SiteVPNConfig>) => vpnApi.siteConfigs.create(siteId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      toast({ title: t('SiteDetailPage.vpn.toasts.configAdded') });
      setShowAddConfig(false);
      setAddConfigForm({ vpn_type: 'tailscale', enabled: true });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.createConfigFailed')), variant: 'destructive' });
    },
  });

  const deleteSiteConfig = useMutation({
    mutationFn: (configId: string) => vpnApi.siteConfigs.remove(siteId, configId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      toast({ title: t('SiteDetailPage.vpn.toasts.configRemoved') });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.removeConfigFailed')), variant: 'destructive' });
    },
  });

  const setPrimaryConfig = useMutation({
    mutationFn: (configId: string) => vpnApi.siteConfigs.setPrimary(siteId, configId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
      queryClient.invalidateQueries({ queryKey: ['site-vpn', siteId] });
      toast({ title: t('SiteDetailPage.vpn.toasts.primaryUpdated') });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.vpn.toasts.setPrimaryFailed')), variant: 'destructive' });
    },
  });

  // ── VPN Preflight · auto-polls every 60s ──────────────────
  const { data: preflightData, isLoading: preflightLoading } = useQuery<VPNPreflightResult>({
    queryKey: ['vpnPreflight', siteId],
    queryFn: async () => {
      const r = await vpnApi.preflight.site(siteId);
      return r.data;
    },
    enabled: !!siteId,
    refetchInterval: 60000,
  });

  // ── Device Reachability · manual fetch only ──────────────
  const [reachabilityOpen, setReachabilityOpen] = useState(false);
  const reachabilityQuery = useQuery<{ site_id: string; devices: VPNDeviceReachability[] }>({
    queryKey: ['vpnReachability', siteId],
    queryFn: async () => {
      const r = await vpnApi.getSiteReachability(siteId);
      return r.data;
    },
    enabled: false,
  });
  const {
    data: reachabilityData,
    isLoading: reachabilityLoading,
    isFetching: reachabilityFetching,
    refetch: refetchReachability,
  } = reachabilityQuery;

  if (vpnLoading) return <Skeleton className="h-64" />;

  const problem = <ReadProblem read={vpnRead} message={t('SiteDetailPage.vpn.loadFailedTitle')} className="mb-4" />;
  if (vpnRead.isLoadingError) return problem;

  // The server answers 404 (null here) for a site without one. A stored one that was never tested has the status
  // "not_configured", and the page went on saying "No VPN configured" after it was saved, without the Test button.
  const configured = !!vpnConfig;

  return (
    <>
      {problem}
      {/* ── VPN Preflight Indicator ─────────────────────────── */}
      <div className="mb-2">
        {preflightLoading ? (
          <div className="flex items-center gap-2 px-4 py-2.5 rounded-lg border border-border bg-muted">
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
            <span className="text-sm text-muted-foreground">{t('SiteDetailPage.vpn.preflight.checking')}</span>
          </div>
        ) : preflightData?.skipped && preflightData.error ? (
          // A tunnel whose state nothing on the server can see: skipped with the reason, which is not "no VPN".
          <div className="flex items-start gap-2 px-4 py-2.5 rounded-lg border border-border bg-muted">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
            <div className="min-w-0">
              <p className="text-sm text-muted-foreground">{t('SiteDetailPage.vpn.preflight.notChecked')}</p>
              <p className="break-words text-xs text-muted-foreground">{preflightData.error}</p>
            </div>
            {preflightData.vpn_type && (
              <Badge variant="outline" className="ml-auto text-xs border-border bg-muted text-muted-foreground">{vpnTypeLabel(preflightData.vpn_type)}</Badge>
            )}
          </div>
        ) : preflightData?.skipped ? (
          <div className="flex items-center gap-2 px-4 py-2.5 rounded-lg border border-border bg-muted">
            <Globe className="h-4 w-4 text-muted-foreground" />
            <span className="text-sm text-muted-foreground">{t('SiteDetailPage.vpn.preflight.directAccess')}</span>
            <Badge variant="outline" className="ml-auto text-xs border-border bg-muted text-muted-foreground">{t('SiteDetailPage.vpn.preflight.skipped')}</Badge>
          </div>
        ) : preflightData?.reachable ? (
          <div className="flex items-center gap-2 px-4 py-2.5 rounded-lg border border-success/30 bg-success/5">
            <Wifi className="h-4 w-4 text-success" />
            <span className="text-sm font-medium text-success">
              {preflightData.latency_ms != null
                ? t('SiteDetailPage.vpn.preflight.connectedWithLatency', { ms: formatUnit(preflightData.latency_ms, 'millisecond') })
                : t('SiteDetailPage.vpn.preflight.connected')}
            </span>
            <Badge variant="outline" className="ml-auto text-xs border-success/30 bg-success/10 text-success">
              {preflightData.vpn_type ? vpnTypeLabel(preflightData.vpn_type) : t('SiteDetailPage.vpn.preflight.active')}
            </Badge>
          </div>
        ) : preflightData ? (
          <div className="flex items-start gap-2 px-4 py-2.5 rounded-lg border border-destructive/30 bg-destructive/5">
            <WifiOff className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
            <div className="min-w-0">
              <p className="text-sm font-medium text-destructive">{t('SiteDetailPage.vpn.preflight.unreachable')}</p>
              {preflightData.error && <p className="break-words text-xs text-muted-foreground">{preflightData.error}</p>}
            </div>
            <Badge variant="outline" className="ml-auto text-xs border-destructive/30 bg-destructive/10 text-destructive">{t('SiteDetailPage.vpn.preflight.unreachableBadge')}</Badge>
          </div>
        ) : null}
      </div>

      {/* ── Multi-VPN Configurations ──────────────────── */}
      {!vpnRead.isError && <ReadProblem read={configsRead} message={t('SiteDetailPage.vpn.loadFailedTitle')} className="mb-4" />}
      {multiConfigs && multiConfigs.total >= 1 && (
        <Card>
          <CardHeader className="pb-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Globe className="h-4 w-4 text-primary" /> {t('SiteDetailPage.vpn.configurations')}
                <Badge variant="secondary" className="text-xs tabular-nums">{multiConfigs.total}</Badge>
              </CardTitle>
              <Button variant="outline" size="sm" disabled={!mayWriteVpn} onClick={() => setShowAddConfig(true)}>
                <Plus className="mr-1.5 h-3.5 w-3.5" /> {t('SiteDetailPage.vpn.addVpnConfig')}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {multiConfigs.configs.map((cfg) => (
                <div
                  key={cfg.id}
                  className={cn(
                    'flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg border',
                    cfg.is_primary
                      ? 'border-primary/30 bg-primary/5 dark:bg-primary/10'
                      : 'bg-muted',
                  )}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    {cfg.is_primary && (
                      <Star className="h-4 w-4 text-amber-500 fill-amber-500 shrink-0" /* the primary marker, not a state */ />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium">{vpnTypeLabel(cfg.vpn_type)}</span>
                        <Badge variant="outline" className={cn('text-xs', VPN_STATUS_COLORS[cfg.status] ?? '')}>
                          {siteVpnStatusText(t, cfg.status)}
                        </Badge>
                        {cfg.is_primary && (
                          <Badge variant="secondary" className="text-xs">{t('SiteDetailPage.vpn.primary')}</Badge>
                        )}
                        {!cfg.enabled && (
                          <Badge variant="outline" className="text-xs border-border text-muted-foreground">{t('SiteDetailPage.vpn.disabled')}</Badge>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground mt-0.5 break-words">
                        {cfg.vpn_endpoint || cfg.tailscale_hostname || cfg.netbird_peer_id || cfg.zerotier_network_id || t('SiteDetailPage.vpn.noEndpointConfigured')}
                        {cfg.vpn_source === 'brain_import' && ` \u00b7 ${t('SiteDetailPage.vpn.viaBrain')}`}
                        {/* The state above is the one of that test, not of now. */}
                        {cfg.last_health_check && ` \u00b7 ${t('SiteDetailPage.vpn.lastCheck')}: ${formatRelative(cfg.last_health_check, t)}`}
                      </p>
                    </div>
                  </div>
                  {!cfg.is_primary && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={t('SiteDetailPage.vpn.testConfig', { name: vpnTypeLabel(cfg.vpn_type) })}
                        onClick={() => cfg.id && testMutation.mutate(cfg.id)}
                        disabled={!mayTest || testMutation.isPending}
                      >
                        <Zap className={cn('mr-1 h-3.5 w-3.5', testMutation.isPending && testMutation.variables === cfg.id && 'animate-spin')} /> {t('SiteDetailPage.vpn.test')}
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.setPrimary'), name: vpnConfigName(cfg) })}
                        onClick={() => cfg.id && setPrimaryConfig.mutate(cfg.id)}
                        disabled={!mayWriteVpn || setPrimaryConfig.isPending}
                      >
                        <Star className="mr-1 h-3.5 w-3.5" /> {t('SiteDetailPage.vpn.setPrimary')}
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive hover:bg-destructive/10"
                        aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.removeConfigAction'), name: vpnConfigName(cfg) })}
                        onClick={async () => {
                          if (!cfg.id) return;
                          const ok = await confirmAction({
                            title: t('SiteDetailPage.vpn.confirmRemoveConfig'),
                            description: t('SiteDetailPage.vpn.removeConfigBody'),
                            items: [vpnConfigName(cfg)],
                            confirmLabel: t('SiteDetailPage.vpn.removeConfigAction'),
                            destructive: true,
                          });
                          if (!ok) return;
                          deleteSiteConfig.mutate(cfg.id);
                        }}
                        disabled={!mayWriteVpn || deleteSiteConfig.isPending}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Add VPN Config Dialog ──────────────────────── */}
      {showAddConfig && (
        <Card className="border-dashed border-primary/40">
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{t('SiteDetailPage.vpn.addConfigTitle')}</CardTitle>
            <CardDescription>{t('SiteDetailPage.vpn.addConfigDesc')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.vpn.provider')}</Label>
                <Select value={addConfigForm.vpn_type} onValueChange={(v) => setAddConfigForm({ ...addConfigForm, vpn_type: v })}>
                  <SelectTrigger autoFocus aria-label={t('SiteDetailPage.vpn.provider')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="tailscale">Tailscale</SelectItem>
                    <SelectItem value="wireguard">WireGuard</SelectItem>
                    <SelectItem value="openvpn">OpenVPN</SelectItem>
                    <SelectItem value="netbird">NetBird</SelectItem>
                    <SelectItem value="zerotier">ZeroTier</SelectItem>
                    <SelectItem value="ipsec">IPsec</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex items-center gap-4">
                <Label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={addConfigForm.enabled}
                    onChange={(e) => setAddConfigForm({ ...addConfigForm, enabled: e.target.checked })}
                    className="rounded border-border"
                  />
                  {t('SiteDetailPage.vpn.enabled')}
                </Label>
              </div>
              <div className="flex justify-end gap-2 pt-1">
                <Button variant="outline" size="sm" onClick={() => setShowAddConfig(false)}>{t('SiteDetailPage.common.cancel')}</Button>
                <Button
                  size="sm"
                  onClick={() => createSiteConfig.mutate({
                    vpn_type: addConfigForm.vpn_type,
                    enabled: addConfigForm.enabled,
                    // Not a choice: nothing reads it any more, and a server before 27.01 that is not told takes "on"
                    // as leave to connect every connection of the organization that somebody disconnected.
                    auto_connect: false,
                  })}
                  disabled={createSiteConfig.isPending}
                >
                  {createSiteConfig.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />}
                  {t('SiteDetailPage.vpn.createConfig')}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Brain VPN Gateway ────────────────────────────────── */}
      {brainControllers.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex items-center gap-2">
              <Router className="h-4 w-4 text-primary" /> {t('SiteDetailPage.vpn.brain.title')}
            </CardTitle>
            <CardDescription>
              {t('SiteDetailPage.vpn.brain.description')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {brainControllers.map((ctrl: any) => (
                <div key={ctrl.id} className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border bg-muted">
                  <div className="flex min-w-0 items-center gap-3">
                    <div className="h-9 w-9 rounded-lg bg-primary/10 flex items-center justify-center">
                      <Shield className="h-4 w-4 text-primary" />
                    </div>
                    <div>
                      <p className="text-sm font-medium">{ctrl.name}</p>
                      <p className="text-xs text-muted-foreground wrap-anywhere">{vendorLabel(ctrl.controller_type)} &middot; {ctrl.host}</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button variant="outline" size="sm" onClick={() => handleSyncBrainSubnets(ctrl.id)}
                      aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.brain.syncSubnets'), name: ctrl.name })}
                      disabled={!mayWriteVpn || syncingController === ctrl.id}>
                      {syncingController === ctrl.id
                        ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                        : <Network className="mr-1.5 h-3.5 w-3.5" />}
                      {t('SiteDetailPage.vpn.brain.syncSubnets')}
                    </Button>
                    <Button size="sm" onClick={() => handleDiscoverBrain(ctrl.id)}
                      aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.brain.discoverVpn'), name: ctrl.name })}
                      disabled={discoveringBrain === ctrl.id}>
                      {discoveringBrain === ctrl.id
                        ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                        : <Search className="mr-1.5 h-3.5 w-3.5" />}
                      {t('SiteDetailPage.vpn.brain.discoverVpn')}
                    </Button>
                  </div>
                </div>
              ))}

              {/* Brain discovery results */}
              {brainDiscovery && (
                <div className="mt-3 space-y-3 p-3 rounded-lg border border-primary/20 bg-primary/5">
                  <div className="flex items-center justify-between">
                    <p className="text-sm font-medium">{t('SiteDetailPage.vpn.brain.serversOn', { name: brainDiscovery.controller_name })}</p>
                    <Button aria-label={t('common:close')} variant="ghost" size="sm" onClick={() => setBrainDiscovery(null)}>
                      <XCircle className="h-4 w-4" />
                    </Button>
                  </div>
                  {brainDiscovery.openvpn.length === 0 && brainDiscovery.wireguard.length === 0 && brainDiscovery.ipsec.length === 0 && (
                    <p className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.brain.noServersFound')}</p>
                  )}
                  {brainDiscovery.openvpn.map((srv) => (
                    <div key={srv.id} className="flex items-center justify-between p-2 rounded border bg-card">
                      <div>
                        <p className="text-xs font-medium">{t('SiteDetailPage.vpn.brain.openvpnLabel', { description: srv.description })}</p>
                        <p className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.brain.protocolPort', { protocol: srv.protocol?.toUpperCase(), port: srv.port })}</p>
                      </div>
                      <Button size="sm" variant="outline" disabled={!mayWriteVpn || importingServer === srv.id}
                        aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.brain.import'), name: srv.description })}
                        onClick={() => handleImportBrainVPN(brainDiscovery.controller_id, 'openvpn', srv)}>
                        {importingServer === srv.id ? <Loader2 className="mr-1.5 h-3 w-3 animate-spin" /> : <Download className="mr-1.5 h-3 w-3" />} {t('SiteDetailPage.vpn.brain.import')}
                      </Button>
                    </div>
                  ))}
                  {brainDiscovery.wireguard.map((srv) => (
                    <div key={srv.id} className="flex items-center justify-between p-2 rounded border bg-card">
                      <div>
                        <p className="text-xs font-medium">{t('SiteDetailPage.vpn.brain.wireguardLabel', { name: srv.name })}</p>
                        <p className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.brain.port', { port: srv.listen_port })}</p>
                      </div>
                      <Button size="sm" variant="outline" disabled={!mayWriteVpn || importingServer === srv.id}
                        aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.brain.import'), name: srv.name })}
                        onClick={() => handleImportBrainVPN(brainDiscovery.controller_id, 'wireguard', srv)}>
                        {importingServer === srv.id ? <Loader2 className="mr-1.5 h-3 w-3 animate-spin" /> : <Download className="mr-1.5 h-3 w-3" />} {t('SiteDetailPage.vpn.brain.import')}
                      </Button>
                    </div>
                  ))}
                  {brainDiscovery.ipsec.map((srv) => (
                    <div key={srv.id} className="flex items-center justify-between p-2 rounded border bg-card">
                      <div>
                        <p className="text-xs font-medium">{t('SiteDetailPage.vpn.brain.ipsecLabel', { description: srv.description })}</p>
                        <p className="text-xs text-muted-foreground">{srv.remote_gateway}</p>
                      </div>
                      <Button size="sm" variant="outline" disabled={!mayWriteVpn || importingServer === srv.id}
                        aria-label={t('SiteDetailPage.common.actionOn', { action: t('SiteDetailPage.vpn.brain.import'), name: srv.description })}
                        onClick={() => handleImportBrainVPN(brainDiscovery.controller_id, 'ipsec', srv)}>
                        {importingServer === srv.id ? <Loader2 className="mr-1.5 h-3 w-3 animate-spin" /> : <Download className="mr-1.5 h-3 w-3" />} {t('SiteDetailPage.vpn.brain.import')}
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── VPN Status / Config Card ─────────────────────────── */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <CardTitle className="text-base flex items-center gap-2">
                <Globe className="h-4 w-4 text-primary" /> {t('SiteDetailPage.vpn.connection')}
                {vpnConfig?.vpn_source === 'brain_import' && (
                  <Badge variant="outline" className="text-xs ml-1">{t('SiteDetailPage.vpn.viaBrain')}</Badge>
                )}
              </CardTitle>
              <CardDescription>{t('SiteDetailPage.vpn.connectionDesc')}</CardDescription>
            </div>
            <div className="flex flex-wrap gap-2">
              {configured && (
                <Button variant="outline" size="sm" onClick={() => testMutation.mutate(undefined)} disabled={!mayTest || testMutation.isPending}>
                  <Zap className={cn('mr-2 h-4 w-4', testMutation.isPending && !testMutation.variables && 'animate-spin')} />
                  {t('SiteDetailPage.vpn.test')}
                </Button>
              )}
              <Button variant="outline" size="sm" disabled={!mayWriteVpn} onClick={() => setShowOvpnImport(true)}>
                <Upload className="mr-2 h-4 w-4" /> {t('SiteDetailPage.vpn.importOvpn')}
              </Button>
              {configured && (
                <Button variant="outline" size="sm" disabled={!mayWriteVpn} onClick={() => setShowAddConfig(true)}>
                  <Plus className="mr-2 h-4 w-4" /> {t('SiteDetailPage.vpn.addVpn')}
                </Button>
              )}
              {!editing && (
                <Button variant="outline" size="sm" disabled={!mayWriteVpn} onClick={() => setEditing(true)}>
                  <Edit className="mr-2 h-4 w-4" /> {configured ? t('SiteDetailPage.actions.edit') : t('SiteDetailPage.vpn.setup')}
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {!editing && configured ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <span className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.provider')}</span>
                  <p className="text-sm font-medium">{vpnTypeLabel(vpnConfig!.vpn_type)}</p>
                </div>
                <div>
                  <span className="text-xs text-muted-foreground">{t('SiteDetailPage.fields.status')}</span>
                  <div className="mt-0.5">
                    <Badge variant="outline" className={cn('text-xs', VPN_STATUS_COLORS[vpnConfig!.status] ?? '')}>
                      {siteVpnStatusText(t, vpnConfig!.status)}
                    </Badge>
                  </div>
                </div>
                {vpnConfig!.tailscale_hostname && (
                  <div>
                    <span className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.tailscaleHostname')}</span>
                    <p className="text-sm font-mono">{vpnConfig!.tailscale_hostname}</p>
                  </div>
                )}
                {vpnConfig!.vpn_endpoint && (
                  <div>
                    <span className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.endpoint')}</span>
                    <p className="text-sm font-mono">{vpnConfig!.vpn_endpoint}{vpnConfig!.vpn_port ? `:${vpnConfig!.vpn_port}` : ''}</p>
                  </div>
                )}
                {vpnConfig!.health_check_ip && (
                  <div>
                    <span className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.healthCheckIp')}</span>
                    <p className="text-sm font-mono">{vpnConfig!.health_check_ip}</p>
                  </div>
                )}
                {vpnConfig!.last_health_check && (
                  <div>
                    <span className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.lastHealthCheck')}</span>
                    <p className="text-sm">{formatRelative(vpnConfig!.last_health_check, t)}</p>
                  </div>
                )}
              </div>
              {(vpnConfig!.remote_subnets?.length ?? 0) > 0 && (
                <div>
                  <span className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.advertisedSubnets')}</span>
                  <div className="flex flex-wrap gap-1.5 mt-1">
                    {vpnConfig!.remote_subnets!.map((s) => (
                      <Badge key={s} variant="outline" className="font-mono text-xs">{s}</Badge>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : !editing && !configured ? (
            <div className="text-center py-8">
              <Globe className="h-12 w-12 text-muted-foreground mx-auto mb-3" />
              <h3 className="text-lg font-semibold">{t('SiteDetailPage.vpn.noVpnTitle')}</h3>
              <p className="text-sm text-muted-foreground mt-1 max-w-md mx-auto">
                {t('SiteDetailPage.vpn.noVpnDesc')}
              </p>
              <div className="flex flex-wrap justify-center gap-2 mt-4">
                {brainControllers.length > 0 && (
                  <Button variant="outline" onClick={() => handleDiscoverBrain(brainControllers[0].id)}>
                    <Router className="mr-2 h-4 w-4" /> {t('SiteDetailPage.vpn.connectViaBrain')}
                  </Button>
                )}
                <Button disabled={!mayWriteVpn} onClick={() => setEditing(true)}>
                  <Globe className="mr-2 h-4 w-4" /> {t('SiteDetailPage.vpn.manualSetup')}
                </Button>
                <Button variant="outline" disabled={!mayWriteVpn} onClick={() => setShowOvpnImport(true)}>
                  <Upload className="mr-2 h-4 w-4" /> {t('SiteDetailPage.vpn.importOvpn')}
                </Button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid gap-4">
                <div className="grid gap-2">
                  <Label>{t('SiteDetailPage.vpn.provider')}</Label>
                  <Select value={form.vpn_type} onValueChange={(v) => setForm({ ...form, vpn_type: v })}>
                    <SelectTrigger aria-label={t('SiteDetailPage.vpn.provider')}><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="tailscale">Tailscale</SelectItem>
                      <SelectItem value="wireguard">WireGuard</SelectItem>
                      <SelectItem value="openvpn">OpenVPN</SelectItem>
                      <SelectItem value="netbird">NetBird</SelectItem>
                      <SelectItem value="zerotier">ZeroTier</SelectItem>
                      <SelectItem value="ipsec">IPsec</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {form.vpn_type === 'tailscale' && (
                  <div className="grid grid-cols-2 gap-3">
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.form.tailscaleNode')}</Label>
                      <Input verbatim aria-label={t('SiteDetailPage.vpn.form.tailscaleNode')} value={form.tailscale_node} onChange={(e) => setForm({ ...form, tailscale_node: e.target.value })}
                        placeholder="site-router" />
                    </div>
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.form.tailscaleHostname')}</Label>
                      <CheckedInput check="address" aria-label={t('SiteDetailPage.vpn.form.tailscaleHostname')} value={form.tailscale_hostname} onChange={(e) => setForm({ ...form, tailscale_hostname: e.target.value })}
                        placeholder="100.64.0.5" className="font-mono" />
                    </div>
                  </div>
                )}

                {form.vpn_type === 'wireguard' && (
                  <div className="grid grid-cols-2 gap-3">
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.form.interface')}</Label>
                      <Input verbatim aria-label={t('SiteDetailPage.vpn.form.interface')} value={form.wireguard_interface} onChange={(e) => setForm({ ...form, wireguard_interface: e.target.value })}
                        placeholder="wg0" className="font-mono" />
                    </div>
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.endpoint')}</Label>
                      <Input verbatim aria-label={t('SiteDetailPage.vpn.endpoint')} value={form.vpn_endpoint} onChange={(e) => setForm({ ...form, vpn_endpoint: e.target.value })}
                        placeholder="vpn.example.com:51820" className="font-mono" />
                    </div>
                  </div>
                )}

                {form.vpn_type === 'openvpn' && (
                  <div className="grid gap-3">
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.form.configPath')}</Label>
                      <Input verbatim aria-label={t('SiteDetailPage.vpn.form.configPath')} value={form.openvpn_config_path} onChange={(e) => setForm({ ...form, openvpn_config_path: e.target.value })}
                        placeholder="/etc/openvpn/site-a.conf" className="font-mono" />
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {t('SiteDetailPage.vpn.form.openvpnHint')}
                    </p>
                  </div>
                )}

                {form.vpn_type === 'netbird' && (
                  <div className="grid grid-cols-2 gap-3">
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.form.peerId')}</Label>
                      <Input verbatim aria-label={t('SiteDetailPage.vpn.form.peerId')} value={form.netbird_peer_id} onChange={(e) => setForm({ ...form, netbird_peer_id: e.target.value })}
                        placeholder="peer-xyz" className="font-mono" />
                    </div>
                    <div className="grid gap-2">
                      <Label>{t('SiteDetailPage.vpn.form.group')}</Label>
                      <Input verbatim aria-label={t('SiteDetailPage.vpn.form.group')} value={form.netbird_group} onChange={(e) => setForm({ ...form, netbird_group: e.target.value })}
                        placeholder="site-a-group" />
                    </div>
                  </div>
                )}

                {form.vpn_type === 'zerotier' && (
                  <div className="grid gap-2">
                    <Label>{t('SiteDetailPage.vpn.form.zerotierNetworkId')}</Label>
                    <Input verbatim aria-label={t('SiteDetailPage.vpn.form.zerotierNetworkId')} value={form.zerotier_network_id} onChange={(e) => setForm({ ...form, zerotier_network_id: e.target.value })}
                      placeholder="8056c2e21c000001" className="font-mono" maxLength={16} />
                    <p className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.form.zerotierHint')}</p>
                  </div>
                )}

                <div className="grid gap-2">
                  <Label>{t('SiteDetailPage.vpn.healthCheckIp')}</Label>
                  <CheckedInput check="address" aria-label={t('SiteDetailPage.vpn.healthCheckIp')} value={form.health_check_ip} onChange={(e) => setForm({ ...form, health_check_ip: e.target.value })}
                    placeholder={t('SiteDetailPage.vpn.form.healthCheckIpPlaceholder')} className="font-mono" />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="grid gap-2">
                    <Label>{t('SiteDetailPage.vpn.form.remoteSubnets')}</Label>
                    <CheckedInput check="networkList" aria-label={t('SiteDetailPage.vpn.form.remoteSubnets')} value={form.remote_subnets} onChange={(e) => setForm({ ...form, remote_subnets: e.target.value })}
                      placeholder="192.168.1.0/24, 192.168.2.0/24" className="font-mono text-xs" />
                  </div>
                  <div className="grid gap-2">
                    <Label>{t('SiteDetailPage.vpn.form.localSubnets')}</Label>
                    <CheckedInput check="networkList" aria-label={t('SiteDetailPage.vpn.form.localSubnets')} value={form.local_subnets} onChange={(e) => setForm({ ...form, local_subnets: e.target.value })}
                      placeholder="10.0.0.0/8" className="font-mono text-xs" />
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <Label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={form.enabled}
                      onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                      className="rounded border-border" />
                    {t('SiteDetailPage.vpn.vpnEnabled')}
                  </Label>
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <Button variant="outline" onClick={() => setEditing(false)}>{t('SiteDetailPage.common.cancel')}</Button>
                <Button onClick={() => saveMutation.mutate()} disabled={saveMutation.isPending || netProblem('address', form.health_check_ip) || netProblem('networkList', addedEntries(form.remote_subnets, vpnConfig?.remote_subnets)) || netProblem('networkList', addedEntries(form.local_subnets, vpnConfig?.local_subnets)) || netProblem('address', form.tailscale_hostname)}>
                  {saveMutation.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                  {t('SiteDetailPage.vpn.saveVpnConfig')}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ── OpenVPN Import Dialog ────────────────────────────── */}
      <FormDialog<OvpnFormValues>
        open={showOvpnImport}
        onOpenChange={setShowOvpnImport}
        title={t('SiteDetailPage.vpn.ovpnDialog.title')}
        description={t('SiteDetailPage.vpn.ovpnDialog.description')}
        schema={ovpnSchema}
        defaultValues={{ config_content: '', config_id: '' }}
        submitLabel={t('SiteDetailPage.vpn.ovpnDialog.submit')}
        contentClassName="sm:max-w-xl"
        onSubmit={async (values) => {
          await ovpnImportMutation.mutateAsync({
            config_content: values.config_content,
            config_id: values.config_id || undefined,
          });
        }}
      >
        {(form) => (
          <>
          <FormField
            control={form.control}
            name="config_id"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('SiteDetailPage.vpn.ovpnDialog.profileLabel')}</FormLabel>
                <Select value={field.value || 'automatic'} onValueChange={(value) => field.onChange(value === 'automatic' ? '' : value)}>
                  <FormControl><SelectTrigger><SelectValue /></SelectTrigger></FormControl>
                  <SelectContent>
                    <SelectItem value="automatic">{t('SiteDetailPage.vpn.ovpnDialog.automaticProfile')}</SelectItem>
                    {multiConfigs?.configs.filter((cfg) => cfg.vpn_type === 'openvpn' && cfg.vpn_source === 'manual').map((cfg) => (
                      <SelectItem key={cfg.id} value={cfg.id}>
                        {cfg.vpn_endpoint || 'OpenVPN'} · {cfg.id.slice(0, 8)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">{t('SiteDetailPage.vpn.ovpnDialog.profileHint')}</p>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="config_content"
            render={({ field }) => (
              <FormItem>
                <FormControl>
                  <textarea spellCheck={false}
                    aria-label={t('SiteDetailPage.vpn.ovpnDialog.contentLabel')}
                    maxLength={102400}
                    placeholder="client&#10;dev tun&#10;proto udp&#10;remote vpn.example.com 1194&#10;..."
                    className="w-full h-64 font-mono text-xs p-3 rounded-lg border bg-muted resize-none"
                    {...field}
                  />
                </FormControl>
                <p className="text-xs text-muted-foreground">
                  {t('SiteDetailPage.vpn.ovpnDialog.hint')}
                </p>
                <FormMessage />
              </FormItem>
            )}
          />
          </>
        )}
      </FormDialog>

      {/* ── Setup Guide (when not configured) ────────────────── */}
      {!configured && !editing && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('SiteDetailPage.vpn.methods.title')}</CardTitle>
            <CardDescription>{t('SiteDetailPage.vpn.methods.description')}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid sm:grid-cols-2 gap-4">
              <div className="p-3 rounded-lg border space-y-2">
                <div className="flex items-center gap-2">
                  <Router className="h-4 w-4 text-primary" />
                  <span className="text-sm font-medium">{t('SiteDetailPage.vpn.methods.brainTitle')}</span>
                  <Badge variant="outline" className="text-xs">{t('SiteDetailPage.vpn.methods.recommended')}</Badge>
                </div>
                <p className="text-xs text-muted-foreground">
                  {t('SiteDetailPage.vpn.methods.brainDesc')}
                </p>
              </div>
              <div className="p-3 rounded-lg border space-y-2">
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 text-blue-500" /> {/* VPN type colour, as on the VPN page */}
                  <span className="text-sm font-medium">Tailscale</span>
                </div>
                <p className="text-xs text-muted-foreground">
                  {t('SiteDetailPage.vpn.methods.tailscaleDesc')}
                </p>
              </div>
              <div className="p-3 rounded-lg border space-y-2">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-purple-500" />
                  <span className="text-sm font-medium">WireGuard</span>
                </div>
                <p className="text-xs text-muted-foreground">
                  {t('SiteDetailPage.vpn.methods.wireguardDesc')}
                </p>
              </div>
              <div className="p-3 rounded-lg border space-y-2">
                <div className="flex items-center gap-2">
                  <Network className="h-4 w-4 text-orange-500" />
                  <span className="text-sm font-medium">OpenVPN</span>
                </div>
                <p className="text-xs text-muted-foreground">
                  {t('SiteDetailPage.vpn.methods.openvpnDesc')}
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Device Reachability ─────────────────────────────── */}
      <Card>
        <CardHeader className="pb-3">
          <h2>
            <button
              aria-expanded={reachabilityOpen}
              className="flex items-center justify-between w-full text-left"
              onClick={() => setReachabilityOpen(!reachabilityOpen)}
            >
              <span className="flex items-center gap-2">
                <span className="text-base font-semibold leading-tight tracking-tight flex items-center gap-2">
                  <Signal className="h-4 w-4 text-primary" /> {t('SiteDetailPage.reachability.title')}
                </span>
                {reachabilityData?.devices && (
                  <Badge variant="secondary" className="tabular-nums text-xs">
                    {t('SiteDetailPage.reachability.reachableCount', { reachable: reachabilityData.devices.filter(d => d.reachable).length, total: reachabilityData.devices.length })}
                  </Badge>
                )}
              </span>
              {reachabilityOpen
                ? <ChevronDown className="h-4 w-4 text-muted-foreground" />
                : <ChevronRight className="h-4 w-4 text-muted-foreground" />}
            </button>
          </h2>
        </CardHeader>
        {reachabilityOpen && (
          <CardContent>
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <p className="text-xs text-muted-foreground">
                  {t('SiteDetailPage.reachability.description')}
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => refetchReachability()}
                  busy={reachabilityLoading || reachabilityFetching}
                >
                  {reachabilityFetching
                    ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                    : <RefreshCw className="mr-1.5 h-3.5 w-3.5" />}
                  {t('SiteDetailPage.reachability.check')}
                </Button>
              </div>

              {reachabilityFetching && !reachabilityData && (
                <Skeleton className="h-32" />
              )}

              {reachabilityData?.devices && reachabilityData.devices.length > 0 ? (
                <div className="rounded-lg border overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b bg-muted">
                        <th className="text-left px-3 py-2 font-medium text-xs text-muted-foreground">{t('SiteDetailPage.reachability.deviceName')}</th>
                        <th className="text-left px-3 py-2 font-medium text-xs text-muted-foreground">{t('SiteDetailPage.reachability.type')}</th>
                        <th className="text-left px-3 py-2 font-medium text-xs text-muted-foreground">{t('SiteDetailPage.reachability.ip')}</th>
                        <th className="text-center px-3 py-2 font-medium text-xs text-muted-foreground">{t('SiteDetailPage.fields.status')}</th>
                        <th className="text-right px-3 py-2 font-medium text-xs text-muted-foreground">{t('SiteDetailPage.reachability.latency')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {reachabilityData.devices.map((dev) => (
                        <tr key={dev.device_id} className="border-b last:border-0 hover:bg-accent">
                          <td className="px-3 py-2 font-medium">{dev.device_name}</td>
                          <td className="px-3 py-2 text-muted-foreground">
                            {t(`SiteDetailPage.deviceTypes.${dev.device_type}`, { defaultValue: typeLabel(dev.device_type) })}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs">{dev.ip ?? '-'}</td>
                          <td className="px-3 py-2 text-center">
                            {!dev.reachable && !dev.ip ? (
                              <span className="text-xs text-muted-foreground">{t('SiteDetailPage.reachability.notTested')}</span>
                            ) : dev.reachable ? (
                              <CheckCircle role="img" aria-label={t('SiteDetailPage.reachability.reachable')} className="h-4 w-4 text-success inline-block" />
                            ) : (
                              <TooltipProvider delayDuration={200}>
                                <Tooltip>
                                  <TooltipTrigger aria-label={t('SiteDetailPage.reachability.unreachable')}>
                                    <XCircle className="h-4 w-4 text-destructive inline-block" />
                                  </TooltipTrigger>
                                  {dev.error && (
                                    <TooltipContent side="left"><p className="text-xs max-w-xs">{dev.error}</p></TooltipContent>
                                  )}
                                </Tooltip>
                              </TooltipProvider>
                            )}
                          </td>
                          <td className="px-3 py-2 text-right font-mono text-xs text-muted-foreground">
                            {dev.latency_ms != null ? formatUnit(dev.latency_ms, 'millisecond') : '-'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : reachabilityData?.devices && reachabilityData.devices.length === 0 ? (
                <div className="text-center py-6 text-sm text-muted-foreground">
                  {t('SiteDetailPage.reachability.noDevices')}
                </div>
              ) : !reachabilityFetching && reachabilityQuery.isError ? (
                <FailedRead read={reachabilityQuery} />
              ) : !reachabilityFetching ? (
                <div className="text-center py-6 text-sm text-muted-foreground">
                  {t('SiteDetailPage.reachability.instruction')}
                </div>
              ) : null}
            </div>
          </CardContent>
        )}
      </Card>
    </>
  );
}


/* ============================================================
   Agent Tab · Agent management for this site
   ============================================================ */

function SiteAgentTab({ siteId, siteName, agents, agentsLoading, agentsError, onRetryAgents, toast }: {
  siteId: string; siteName: string;
  agents: AgentSummary[];
  agentsLoading: boolean;
  /** Why the list could not be read; null once there is one. */
  agentsError: unknown;
  onRetryAgents: () => void;
  toast: ReturnType<typeof useToast>['toast'];
}) {
  const { t } = useTranslation(['sites', 'agents']);
  // The server's own rules: agents.py for the approval, vpn.py for the WireGuard configuration.
  const mayApprove = useMayWrite('agent:admin', siteId);
  const mayRegister = useMayWrite('agent:create', siteId);
  const mayWriteVpn = useMayWrite('vpn:write', siteId);
  const queryClient = useQueryClient();
  const { copy } = useCopyToClipboard();
  const copyWithToast = async (text: string, successTitle: string) => {
    if (await copy(text)) {
      toast({ title: successTitle });
    } else {
      toast({
        title: t('CopyButton.failed', { ns: 'common' }),
        description: t('CopyButton.failedHint', { ns: 'common' }),
        variant: 'destructive',
      });
    }
  };
  const [showRegister, setShowRegister] = useState(false);
  const [agentName, setAgentName] = useState('');
  const [withWireGuard, setWithWireGuard] = useState(false);
  const [wgForm, setWgForm] = useState({ server_public_key: '', server_endpoint: '', agent_address: '' });
  const [regResult, setRegResult] = useState<{ name: string; wg_config?: string; wg_server_peer?: string } | null>(null);

  // The agent registers itself with the command shown next: an entry made here had an id and a key no agent can take.
  // Only the optional WireGuard configuration is made on the server.
  const wireGuardComplete = !!(wgForm.server_public_key && wgForm.server_endpoint && wgForm.agent_address);
  const registerMutation = useMutation({
    mutationFn: async () =>
      withWireGuard
        ? (await vpnApi.provisionAgentWireGuard({
            site_id: siteId,
            server_public_key: wgForm.server_public_key,
            server_endpoint: wgForm.server_endpoint,
            agent_address: wgForm.agent_address,
          })).data
        : null,
    onSuccess: (wg) => {
      setRegResult({
        name: agentName.trim() || `${siteName}-agent`,
        wg_config: wg?.agent_config, wg_server_peer: wg?.server_peer_block,
      });
      if (wg) queryClient.invalidateQueries({ queryKey: ['siteVpnConfigs', siteId] });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.agent.toasts.wireguardFailed')), variant: 'destructive' });
    },
  });

  const approveMutation = useMutation({
    mutationFn: (agentId: string) => agentsApi.approve(agentId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['site-agents', siteId] });
      toast({ title: t('SiteDetailPage.agent.toasts.approved') });
    },
    onError: (err: any) => {
      toast({ title: t('SiteDetailPage.common.error'), description: getApiErrorMessage(err, t('SiteDetailPage.agent.toasts.approveFailed')), variant: 'destructive' });
    },
  });

  if (agentsLoading) return <Skeleton className="h-64" />;

  return (
    <>
      {/* Agent List */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="text-base flex items-center gap-2">
                <Bot className="h-4 w-4 text-primary" /> {t('SiteDetailPage.agent.siteAgents')}
                {!agentsError && <Badge variant="secondary" className="tabular-nums">{agents.length}</Badge>}
              </CardTitle>
              <CardDescription>{t('SiteDetailPage.agent.siteAgentsDesc')}</CardDescription>
            </div>
            <Button size="sm" disabled={!mayRegister} onClick={() => { setShowRegister(true); setRegResult(null); setAgentName(''); }}>
              <Plus className="mr-2 h-4 w-4" /> {t('SiteDetailPage.agent.registerAgent')}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {agentsError ? (
            <ErrorState error={agentsError} onRetry={onRetryAgents} />
          ) : agents.length === 0 ? (
            <div className="text-center py-8">
              <Bot className="h-12 w-12 text-muted-foreground mx-auto mb-3" />
              <h3 className="text-lg font-semibold">{t('SiteDetailPage.agent.emptyTitle')}</h3>
              <p className="text-sm text-muted-foreground mt-1 max-w-md mx-auto">
                {t('SiteDetailPage.agent.emptyDesc')}
              </p>
              <Button className="mt-4" disabled={!mayRegister} onClick={() => { setShowRegister(true); setRegResult(null); setAgentName(''); }}>
                <Download className="mr-2 h-4 w-4" /> {t('SiteDetailPage.agent.deployFirstAgent')}
              </Button>
            </div>
          ) : (
            <div className="space-y-3">
              {agents.map(agent => (
                <div key={agent.id} className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-lg border border-border">
                  <div className="flex min-w-0 items-center gap-4">
                    <div className={cn('flex h-10 w-10 items-center justify-center rounded-lg',
                      agent.status === 'online' ? 'bg-success/10' :
                      agent.status === 'error' ? 'bg-destructive/10' :
                      'bg-muted',
                    )}>
                      <Bot className={cn('h-5 w-5',
                        agent.status === 'online' ? 'text-success' :
                        agent.status === 'error' ? 'text-destructive' : 'text-muted-foreground'
                      )} />
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-sm">{agent.name}</span>
                        <Badge variant="outline" className={cn('text-xs', AGENT_STATUS_COLORS[agent.status] ?? '')}>
                          {statusText(t, agent.status)}
                        </Badge>
                        {!agent.is_approved && (
                          <Badge variant="outline" className="text-xs border-warning/30 bg-warning/10 text-warning">
                            {t('SiteDetailPage.agent.pendingApproval')}
                          </Badge>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 text-xs text-muted-foreground mt-0.5">
                        <span>{t(`agents:AgentsPage.agentTypes.${agent.agent_type}`, { defaultValue: agent.agent_type })}</span>
                        {agent.last_ip && <span className="font-mono">{agent.last_ip}</span>}
                        {agent.last_heartbeat && <span>{t('SiteDetailPage.agent.lastSeen', { time: formatRelative(agent.last_heartbeat, t) })}</span>}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {!agent.is_approved && (
                      <Button disabled={!mayApprove || approveMutation.isPending} size="sm" variant="outline" onClick={() => approveMutation.mutate(agent.id)}>
                        <CheckCircle className="mr-2 h-4 w-4" /> {t('SiteDetailPage.agent.approve')}
                      </Button>
                    )}
                    <Button asChild aria-label={t('common:openNamed', { name: agent.name })} size="sm" variant="ghost"><Link to={`/agents/${agent.id}`}>
                      <ExternalLink className="h-4 w-4" />
                    </Link></Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Register Agent Dialog */}
      <Dialog open={showRegister} onOpenChange={(v) => { setShowRegister(v); if (!v) { setAgentName(''); setRegResult(null); setWithWireGuard(false); setWgForm({ server_public_key: '', server_endpoint: '', agent_address: '' }); } }}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t('SiteDetailPage.agent.registerDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('SiteDetailPage.agent.registerDialog.description', { name: siteName })}
            </DialogDescription>
          </DialogHeader>
          {!regResult ? (
            <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); registerMutation.mutate(); }}>
              <div className="grid gap-4 py-4">
                <div className="grid gap-2">
                  <Label>{t('SiteDetailPage.agent.agentName')}</Label>
                  <Input aria-label={t('SiteDetailPage.agent.agentName')} value={agentName} onChange={(e) => setAgentName(e.target.value)}
                    placeholder={`${siteName.toLowerCase().replace(/\s+/g, '-')}-agent`} />
                </div>

                {/* WireGuard auto-provisioning toggle */}
                <div className="flex items-center gap-2 pt-1">
                  <Label className="flex items-center gap-2 cursor-pointer">
                    <input type="checkbox" checked={withWireGuard} disabled={!mayWriteVpn}
                      onChange={(e) => setWithWireGuard(e.target.checked)}
                      className="rounded border-border" />
                    {t('SiteDetailPage.agent.registerDialog.generateWireguard')}
                  </Label>
                </div>

                {withWireGuard && (
                  <div className="space-y-3 p-3 rounded-lg border border-purple-500/20 bg-purple-500/5">
                    <p className="text-xs text-muted-foreground">
                      {t('SiteDetailPage.agent.registerDialog.wireguardHint')}
                    </p>
                    <div className="grid gap-2">
                      <Label className="text-xs">{t('SiteDetailPage.agent.registerDialog.serverPublicKey')}</Label>
                      <Input aria-label={t('SiteDetailPage.agent.registerDialog.serverPublicKey')} value={wgForm.server_public_key}
                        onChange={(e) => setWgForm({ ...wgForm, server_public_key: e.target.value })}
                        placeholder={t('SiteDetailPage.agent.registerDialog.serverPublicKeyPlaceholder')} className="font-mono text-xs" />
                    </div>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="grid gap-2">
                        <Label className="text-xs">{t('SiteDetailPage.agent.registerDialog.serverEndpoint')}</Label>
                        <Input verbatim aria-label={t('SiteDetailPage.agent.registerDialog.serverEndpoint')} value={wgForm.server_endpoint}
                          onChange={(e) => setWgForm({ ...wgForm, server_endpoint: e.target.value })}
                          placeholder="vpn.example.com:51820" className="font-mono text-xs" />
                      </div>
                      <div className="grid gap-2">
                        <Label className="text-xs">{t('SiteDetailPage.agent.registerDialog.agentVpnAddress')}</Label>
                        <CheckedInput check="address" aria-label={t('SiteDetailPage.agent.registerDialog.agentVpnAddress')} value={wgForm.agent_address}
                          onChange={(e) => setWgForm({ ...wgForm, agent_address: e.target.value })}
                          placeholder="10.100.0.5/32" className="font-mono text-xs" />
                      </div>
                    </div>
                  </div>
                )}
              </div>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setShowRegister(false)}>{t('SiteDetailPage.common.cancel')}</Button>
                <Button type="submit" disabled={registerMutation.isPending || (withWireGuard && !wireGuardComplete) || netProblem('address', wgForm.agent_address)}>
                  {registerMutation.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Plus className="mr-2 h-4 w-4" />}
                  {t('SiteDetailPage.agent.registerDialog.showCommand')}
                </Button>
              </DialogFooter>
            </form>
          ) : (
            <div className="space-y-4 py-4 max-h-[70vh] overflow-y-auto">
              <AgentRegisterCommands siteId={siteId} name={regResult.name} />
              <div className="space-y-3">
                {/* WireGuard config output */}
                {regResult.wg_config && (
                  <div className="pt-2 border-t border-border">
                    <div className="rounded-lg bg-destructive/10 border border-destructive/30 p-3 mb-2">
                      <p className="text-xs font-medium text-destructive">
                        {t('SiteDetailPage.agent.result.wgPrivateKeyWarning')}
                      </p>
                    </div>
                    <div className="flex items-center justify-between mb-2">
                      <Label className="text-xs text-muted-foreground">{t('SiteDetailPage.agent.result.wgAgentConfig')}</Label>
                      <Button size="sm" variant="outline" className="h-7 text-xs"
                        onClick={() => void copyWithToast(regResult.wg_config!, t('SiteDetailPage.agent.result.configCopied'))}>
                        <Copy className="mr-1.5 h-3 w-3" /> {t('SiteDetailPage.actions.copy')}
                      </Button>
                    </div>
                    <pre className="text-xs bg-muted p-3 rounded font-mono whitespace-pre-wrap wrap-anywhere">{regResult.wg_config}</pre>
                  </div>
                )}
                {regResult.wg_server_peer && (
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <Label className="text-xs text-muted-foreground">{t('SiteDetailPage.agent.result.addToServerConf')}</Label>
                      <Button size="sm" variant="outline" className="h-7 text-xs"
                        onClick={() => void copyWithToast(regResult.wg_server_peer!, t('SiteDetailPage.agent.result.peerBlockCopied'))}>
                        <Copy className="mr-1.5 h-3 w-3" /> {t('SiteDetailPage.actions.copy')}
                      </Button>
                    </div>
                    <pre className="text-xs bg-muted p-3 rounded font-mono whitespace-pre-wrap wrap-anywhere">{regResult.wg_server_peer}</pre>
                  </div>
                )}
              </div>
              <DialogFooter>
                <Button onClick={() => setShowRegister(false)}>{t('SiteDetailPage.common.done')}</Button>
              </DialogFooter>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Agent Setup Instructions */}
      {agents.length === 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('SiteDetailPage.agent.guide.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <ol className="space-y-3 text-sm">
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary text-xs font-bold">1</span>
                <span>{t('SiteDetailPage.agent.guide.step1')}</span>
              </li>
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary text-xs font-bold">2</span>
                <span>{t('SiteDetailPage.agent.guide.step2Before')} <Link to="/agents" className="text-primary underline">{t('SiteDetailPage.agent.guide.step2Link')}</Link></span>
              </li>
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary text-xs font-bold">3</span>
                <span>{t('SiteDetailPage.agent.guide.step3')}</span>
              </li>
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary text-xs font-bold">4</span>
                <span>{t('SiteDetailPage.agent.guide.step4')}</span>
              </li>
              <li className="flex gap-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary text-xs font-bold">5</span>
                <span>{t('SiteDetailPage.agent.guide.step5')}</span>
              </li>
            </ol>
          </CardContent>
        </Card>
      )}
    </>
  );
}


/* ============================================================
   Settings Form
   ============================================================ */

/** The settings form's values as the server holds them. */
function siteSettingsValues(site: Site) {
  // auto_adopt_known_vendors lives in site.settings, backend reads
  // it on every upsert_batch to decide whether to promote high-
  // confidence discoveries directly to managed devices.
  const s = (site.settings || {}) as Record<string, unknown>;
  return {
    name: site.name,
    description: site.description ?? '',
    address: site.address ?? '',
    city: site.city ?? '',
    country: site.country ?? '',
    timezone: site.timezone,
    time_format: site.time_format,
    date_format: site.date_format,
    is_active: site.is_active,
    gateway_ip: site.gateway_ip ?? '',
    auto_adopt_known_vendors: Boolean(s.auto_adopt_known_vendors),
    auto_adopt_min_confidence: Number(s.auto_adopt_min_confidence ?? 0.7),
  };
}
type SiteSettingsValues = ReturnType<typeof siteSettingsValues>;
type SiteSettingsDraft = Partial<SiteSettingsValues>;

function SiteSettingsForm({
  site, editMode, setEditMode, draft, setDraft, onSave, isPending,
}: {
  site: Site; editMode: boolean; setEditMode: (v: boolean) => void;
  /** Only what differs from the server, so an untouched field follows it (a gateway saved on the Network tab). */
  draft: SiteSettingsDraft; setDraft: (draft: SiteSettingsDraft) => void;
  onSave: (data: Record<string, unknown>) => void; isPending: boolean;
}) {
  const { t } = useTranslation('sites');
  const mayChangeSite = useMayChangeSite(site.id);
  const stored = siteSettingsValues(site);
  const form: SiteSettingsValues = { ...stored, ...draft };
  const setForm = (next: SiteSettingsValues) => {
    const changed = Object.entries(next).filter(([key, value]) => value !== stored[key as keyof SiteSettingsValues]);
    setDraft(Object.fromEntries(changed) as SiteSettingsDraft);
  };

  const handleCancel = () => {
    setDraft({});
    setEditMode(false);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    // Merge auto-adopt fields back into settings JSONB rather than
    // sending them as top-level columns, keeps the column count
    // stable as we accumulate more per-site behavior toggles.
    const nextSettings = {
      ...(site.settings || {}),
      auto_adopt_known_vendors: form.auto_adopt_known_vendors,
      auto_adopt_min_confidence: form.auto_adopt_min_confidence,
    };
    const { auto_adopt_known_vendors, auto_adopt_min_confidence, ...rest } = form;
    onSave({
      ...rest,
      gateway_ip: form.gateway_ip.trim() || null,
      settings: nextSettings,
    });
  };

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle className="text-base flex items-center gap-2">
            <Settings className="h-4 w-4 text-primary" /> {t('SiteDetailPage.settings.title')}
          </CardTitle>
          {!editMode && (
            <Button variant="outline" size="sm" disabled={!mayChangeSite} onClick={() => setEditMode(true)}>
              <Edit className="mr-2 h-4 w-4" /> {t('SiteDetailPage.actions.edit')}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <form onSubmit={handleSubmit}>
          <div className="grid gap-4">
            <div className="grid gap-2">
              <Label>{t('SiteDetailPage.fields.name')}<RequiredMark /></Label>
              <Input required aria-label={t('SiteDetailPage.fields.name')} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} disabled={!editMode} />
            </div>
            <div className="grid gap-2">
              <Label>{t('SiteDetailPage.fields.description')}</Label>
              <Textarea aria-label={t('SiteDetailPage.fields.description')} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} disabled={!editMode} rows={2} />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.city')}</Label>
                <Input aria-label={t('SiteDetailPage.fields.city')} value={form.city} onChange={(e) => setForm({ ...form, city: e.target.value })} disabled={!editMode} />
              </div>
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.country')}</Label>
                <Input aria-label={t('SiteDetailPage.fields.country')} value={form.country} onChange={(e) => setForm({ ...form, country: e.target.value })} disabled={!editMode} />
              </div>
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.timezone')}</Label>
                <Input aria-label={t('SiteDetailPage.fields.timezone')} value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })} disabled={!editMode} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.address')}</Label>
                <Input aria-label={t('SiteDetailPage.fields.address')} value={form.address} onChange={(e) => setForm({ ...form, address: e.target.value })} disabled={!editMode} />
              </div>
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.gatewayIp')}</Label>
                <CheckedInput check="address" aria-label={t('SiteDetailPage.fields.gatewayIp')} value={form.gateway_ip} onChange={(e) => setForm({ ...form, gateway_ip: e.target.value })}
                  disabled={!editMode} placeholder="192.168.1.1" className="font-mono" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.timeFormat')}</Label>
                <Select value={form.time_format} onValueChange={(v) => setForm({ ...form, time_format: v })} disabled={!editMode}>
                  <SelectTrigger aria-label={t('SiteDetailPage.fields.timeFormat')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {TIME_FORMATS.map((f) => <SelectItem key={f.code} value={f.code}>{f.code} ({f.example})</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2">
                <Label>{t('SiteDetailPage.fields.dateFormat')}</Label>
                <Select value={form.date_format} onValueChange={(v) => setForm({ ...form, date_format: v })} disabled={!editMode}>
                  <SelectTrigger aria-label={t('SiteDetailPage.fields.dateFormat')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {DATE_FORMATS.map((f) => <SelectItem key={f.code} value={f.code}>{f.code} ({f.example})</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              {/* No page reads these two: every date goes through formatLocale(). */}
              <p className="col-span-2 text-xs text-muted-foreground">{t('SiteDetailPage.settings.formatsHint')}</p>
            </div>
            {editMode && (
              <div className="flex items-center gap-2 pt-2">
                <Label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" checked={form.is_active}
                    onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
                    className="rounded border-border" />
                  {t('SiteDetailPage.settings.siteIsActive')}
                </Label>
              </div>
            )}

            {/* Discovery auto-adopt, opt-in per site. When on, every
                discovered host with a recognized vendor + driver match
                above the confidence threshold is promoted directly to
                the managed inventory, skipping the Adopt step. */}
            <div className="rounded border p-4 space-y-3 mt-2">
              <div className="font-medium text-sm">{t('SiteDetailPage.settings.autoAdopt.heading')}</div>
              <p className="text-xs text-warning">{t('SiteDetailPage.settings.autoAdopt.noConfidence')}</p>
              <Label className="flex items-start gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.auto_adopt_known_vendors}
                  onChange={(e) => setForm({
                    ...form,
                    auto_adopt_known_vendors: e.target.checked,
                  })}
                  disabled={!editMode}
                  className="mt-0.5 rounded border-border"
                />
                <span className="flex-1">
                  <div>{t('SiteDetailPage.settings.autoAdopt.toggleLabel')}</div>
                  <div className="text-xs text-muted-foreground font-normal">
                    {t('SiteDetailPage.settings.autoAdopt.toggleDesc')}
                  </div>
                </span>
              </Label>
              {form.auto_adopt_known_vendors && (
                <div className="grid gap-2 pl-6">
                  <Label className="text-xs">
                    {t('SiteDetailPage.settings.autoAdopt.minConfidence')}
                  </Label>
                  <IntegerInput aria-label={t('SiteDetailPage.settings.autoAdopt.minConfidence')}
                    decimal
                    min={0}
                    max={1}
                    step={0.05}
                    value={form.auto_adopt_min_confidence}
                    onValueChange={(n) => setForm({
                      ...form,
                      auto_adopt_min_confidence: n,
                    })}
                    disabled={!editMode}
                    className="font-mono w-32"
                  />
                  <div className="text-xs text-muted-foreground">
                    {t('SiteDetailPage.settings.autoAdopt.minConfidenceHint')}
                  </div>
                </div>
              )}
            </div>
          </div>
          {editMode && (
            <div className="flex justify-end gap-2 pt-6">
              <Button type="button" variant="outline" onClick={handleCancel}>{t('SiteDetailPage.common.cancel')}</Button>
              <Button type="submit" disabled={isPending || !form.name.trim() || netProblem('address', form.gateway_ip)}>
                {isPending ? <><Loader2 className="mr-2 h-4 w-4 animate-spin" />{t('SiteDetailPage.common.saving')}</> : t('SiteDetailPage.settings.saveChanges')}
              </Button>
            </div>
          )}
        </form>
      </CardContent>
    </Card>
  );
}

export { SiteDetailPage };
