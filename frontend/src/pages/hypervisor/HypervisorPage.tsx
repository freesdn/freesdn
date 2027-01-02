// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Hypervisor Module · Main Page
 * =======================================
 *
 * Proxmox VE cluster management with tabs:
 *   Dashboard · Nodes · Virtual Machines · Containers · Storage
 *   Tasks · Backup · Firewall · HA · Pools
 *
 * Requires a Proxmox controller to be registered first.
 * Controller is selected via a dropdown when multiple exist.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { openGuestConsole } from './openGuestConsole';
import { isDemoMode } from '@/demo/mode';
import { taskText } from './taskText';
import { Fragment, useState, useMemo, useCallback } from 'react';
import { useParams } from 'react-router-dom';
import { backupGuestType, newHypervisorRequestId, reviewedDiskBytes, reviewedGuestDigest } from '@/lib/api/hypervisor';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Server,
  Cpu,
  Monitor,
  Box,
  HardDrive,
  Activity,
  Play,
  Square,
  RotateCcw,
  Power,
  Pause,
  Camera,
  RefreshCw,
  CheckCircle,
  XCircle,
  Network,
  ChevronDown,
  ChevronRight,
  ListTodo,
  Copy,
  ArrowRightLeft,
  Expand,
  Terminal,
  Trash2,
  Pencil,
  Archive,
  Layers,
  MoreHorizontal,
  FileText,
  StopCircle,
  Undo2,
  PowerOff,
  Plus,
  Loader2,
  Upload,
  Thermometer,
  LayoutDashboard,
  Clock,
  Maximize2,
  Search,
  Filter,
} from 'lucide-react';

import { PendingChangesBadge } from '@/components/gateways/PendingChangesBadge';
import { FirewallPanel } from './components/FirewallPanel';
import { PendingChangesDrawer } from '@/components/gateways/PendingChangesDrawer';
import { useMayWrite, usePageSite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageTabs } from '@/components/layout';
import { MetricBar } from '@/components/ui/metric-bar';
import { EmptyState, ErrorState, FailedRead } from '@/components/ui/empty-state';
import { PageSkeleton } from '@/components/ui/page-skeleton';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { TabCount } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { DestructiveConfirmDialog } from '@/components/ui/destructive-confirm-dialog';
import { ClusterOperationDialog } from './components/dialogs/ClusterOperationDialog';
import { HARuleDialog } from './components/dialogs/HARuleDialog';
import type { ClusterOperationSpec, HypervisorHARule } from '@/lib/api/hypervisor';
import { CreateGuestDialog } from './components/dialogs/CreateGuestDialog';
import { DeleteGuestDialog } from './components/dialogs/DeleteGuestDialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import { useToast } from '@/hooks/use-toast';
import { useSiteStore } from '@/stores/siteStore';
import { useUIStore } from '@/stores';
import { hypervisorApi } from '@/lib/api';
import { formatLocale } from '@/lib/formatLocale';
// Tab components are lazy-loaded so the 182KB Hypervisor monolith
// doesn't pull all 14 tabs into the initial bundle. Each tab fetches
// its own chunk when ``activeTab`` switches to it; un-clicked tabs
// stay un-downloaded.
//
// Components that are NOT lazy:
//   - KioskMode (mounted in the alternate top-level render path
//     before tabs exist)
//   - GuestDetailDrawer (always-mounted overlay, rendered on every
//     guest row click)
//   - StackedResourceBar (visualization util used in dashboard cards
//     that always render)
//   - Dialog components in ./components/dialogs/* (must be ready
//     synchronously when an action button fires)
import { lazy, Suspense } from 'react';
import { getApiErrorMessage } from '@/lib/api/errors';
import { useStableRequestIds } from './components/stableRequestIds';
const MonitoringTab = lazy(() =>
  import('./components/MonitoringTab').then((m) => ({ default: m.MonitoringTab }))
);
import { KioskMode } from './components/KioskMode';
import { DashboardTab, FleetTab } from './components/DashboardPanels';
const BackupAgeTab = lazy(() =>
  import('./components/BackupAgeTab').then((m) => ({ default: m.BackupAgeTab }))
);
const TemplatesTab = lazy(() =>
  import('./components/TemplatesTab').then((m) => ({ default: m.TemplatesTab }))
);
const UpdatesTab = lazy(() =>
  import('./components/UpdatesTab').then((m) => ({ default: m.UpdatesTab }))
);
const CertificatesTab = lazy(() =>
  import('./components/CertificatesTab').then((m) => ({ default: m.CertificatesTab }))
);
const SubscriptionsTab = lazy(() =>
  import('./components/SubscriptionsTab').then((m) => ({ default: m.SubscriptionsTab }))
);
const SdnTab = lazy(() =>
  import('./components/SdnTab').then((m) => ({ default: m.SdnTab }))
);
const ReplicationTab = lazy(() =>
  import('./components/ReplicationTab').then((m) => ({ default: m.ReplicationTab }))
);
const ClusterLogTab = lazy(() =>
  import('./components/ClusterLogTab').then((m) => ({ default: m.ClusterLogTab }))
);
const CephTab = lazy(() =>
  import('./components/CephTab').then((m) => ({ default: m.CephTab }))
);
const PBSTab = lazy(() =>
  import('./components/PBSTab').then((m) => ({ default: m.PBSTab }))
);
import { GuestDetailDrawer } from './components/GuestDetailDrawer';
import { StackedResourceBar } from './components/StackedResourceBar';
import { EditConfigDialog } from './components/dialogs/EditConfigDialog';
import { BulkActionBar } from './components/dialogs/BulkActionBar';
import { TaskStopDialog } from './components/dialogs/TaskStopDialog';
import { BackupJobDialog } from './components/dialogs/BackupJobDialog';
import { StorageOperationDialog } from './components/dialogs/StorageOperationDialog';
import { UploadDialog, type UploadTarget } from './components/dialogs/UploadDialog';
import { AddHypervisorDialog } from './components/dialogs/AddHypervisorDialog';
import { diskHealth, diskSizeProblem, formatBytes, formatUptime, formatTimestamp, guestIdOk, guestKind, guestNameOk, pveSubscriptionLevel, resizableDisks, smartVerdict, snapshotNameOk } from './components/helpers';
import { statusBadge } from './components/StatusBadge';
import { vmKey, listedBulkTargets } from './components/types';
import type { BulkTarget } from './components/types';
import type {
  HypervisorDashboard,
  HypervisorNode,
  HypervisorVM,
  HypervisorStorage,
  HypervisorTask,
  HypervisorBackupJob,
  HypervisorSnapshot,
  HypervisorHAResource,
  HypervisorHAGroup,
  HypervisorResourcePool,
  FleetDashboard,
} from '@/lib/api';
import { formatDecimal, formatMeasure, formatPercent } from '@/lib/number';
import { pressable, PRESSABLE_ROW_FOCUS, PRESSABLE_FOCUS } from '@/lib/pressable';
import { cn, isBlank } from '@/lib/utils';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useKeptChoice } from '@/hooks/useKeptChoice';
import { useStillShown } from '@/hooks/useStillShown';
import { WindowScope } from '@/components/ui/window-scope';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { everyController } from '@/lib/api/everyRow';
import { useMayOperate } from './useMayOperate';
// ============================================================================
// EXTRACTED TAB COMPONENTS
// ============================================================================

const HEALTH_VARIANT = { passed: 'default', failed: 'destructive', unknown: 'secondary' } as const;
const SMART_VARIANT = { passed: 'default', failingNow: 'destructive', failedPast: 'secondary', unknown: 'secondary' } as const;

const TASK_LOG_PAGE = 500;
const TASK_LOG_PAGES = 10;

/** The server hands out 500 lines at a time at most, and the reason of a failure stands in the last one. */
async function readTaskLog(controllerId: string, node: string, upid: string) {
  const lines: { t: string }[] = [];
  for (let page = 0; page < TASK_LOG_PAGES; page += 1) {
    const { data } = await hypervisorApi.getTaskLog(controllerId, node, upid, lines.length, TASK_LOG_PAGE);
    lines.push(...data);
    if (data.length < TASK_LOG_PAGE) break;
  }
  return lines;
}

interface NodesTabProps {
  nodesLoading: boolean;
  nodesError: unknown;
  nodes: HypervisorNode[];
  refetchNodes: () => void;
  expandedNode: string | null;
  setExpandedNode: (node: string | null) => void;
  nodeDetailTab: 'overview' | 'services' | 'disks' | 'network' | 'vms' | 'containers' | 'sensors';
  setNodeDetailTab: (tab: 'overview' | 'services' | 'disks' | 'network' | 'vms' | 'containers' | 'sensors') => void;
  nodeServicesLoading: boolean;
  nodeServices: any[];
  nodeDisksLoading: boolean;
  nodeDisks: any[];
  nodeNetworkLoading: boolean;
  nodeNetworkIfaces: any[];
  nodeVMsLoading: boolean;
  nodeCTsLoading: boolean;
  controllerId: string;
  nodeVMs: any[];
  nodeContainers: any[];
  nodeSensorsLoading: boolean;
  nodeSensors: any[];
  /** A node read that failed, by tab: shown as the server's error, never as "none". */
  nodeReadErrors: Partial<Record<'services' | 'disks' | 'network' | 'vms' | 'containers' | 'sensors', unknown>>;
  nodeRebootMutation: { mutate: (node: string) => void };
  nodeShutdownMutation: { mutate: (node: string) => void };
  /** All VMs + containers for stacked resource bars */
  allGuests: HypervisorVM[];
  /** The VM or container list has no answer yet (loading or failed): its counts read "-", not 0. */
  vmsUnknown: boolean;
  ctsUnknown: boolean;
}

const NodesTab = ({
  nodesLoading, nodesError, nodes, refetchNodes,
  expandedNode, setExpandedNode, nodeDetailTab, setNodeDetailTab,
  nodeServicesLoading, nodeServices, nodeDisksLoading, nodeDisks,
  nodeNetworkLoading, nodeNetworkIfaces, nodeVMsLoading, nodeCTsLoading, nodeVMs, nodeContainers,
  nodeSensorsLoading, nodeSensors, nodeReadErrors,
  nodeRebootMutation, nodeShutdownMutation, allGuests, vmsUnknown, ctsUnknown,
  controllerId,
}: NodesTabProps) => {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  const [expandedDisk, setExpandedDisk] = useState<string | null>(null);
  const nodeQueryClient = useQueryClient();
  const retryNodeRead = (tab: 'services' | 'disks' | 'network' | 'vms' | 'containers' | 'sensors') => {
    void nodeQueryClient.refetchQueries({ queryKey: ['hypervisor', `node-${tab}`, controllerId, expandedNode] });
  };

  const { data: smartResp, isLoading: smartLoading, error: smartError, refetch: refetchSmart } = useQuery({
    queryKey: ['hypervisor', 'disk-smart', controllerId, expandedNode, expandedDisk],
    queryFn: () => hypervisorApi.getDiskSmart(controllerId, expandedNode!, expandedDisk!),
    enabled: !!controllerId && !!expandedNode && !!expandedDisk && nodeDetailTab === 'disks',
  });
  const smartData: any = smartResp?.data || {};
  const smartAttrs: any[] = smartData?.attributes || smartData?.attrs || [];

  if (nodesLoading) return <Skeleton className="h-64" />;
  if (nodesError) return <ErrorState error={nodesError} message={t('HypervisorPage.nodes.loadError')} onRetry={() => refetchNodes()} />;
  if (nodes.length === 0) return <EmptyState icon={Server} title={t('HypervisorPage.nodes.emptyTitle')} />;

  return (
    // grid-cols-1 bounds the track: an implicit auto column grew to the
    // untruncated CPU model and pushed the status badge and memory off a phone.
    <div className="grid grid-cols-1 gap-4">
      {nodes.map((node) => {
        const isExpanded = expandedNode === node.node;
        const nodeGuests = allGuests.filter((g) => g.node === node.node);
        const runningGuests = nodeGuests.filter((g) => g.status === 'running');
        const nodeQemu = nodeGuests.filter((g) => g.vm_type === 'qemu');
        const nodeLxc = nodeGuests.filter((g) => g.vm_type === 'lxc');
        const runningQemu = nodeQemu.filter((g) => g.status === 'running').length;
        const runningLxc = nodeLxc.filter((g) => g.status === 'running').length;
        const qemuRatio = vmsUnknown ? '-' : `${runningQemu}/${nodeQemu.length}`;
        const lxcRatio = ctsUnknown ? '-' : `${runningLxc}/${nodeLxc.length}`;
        // A node that is off, or that this login may not look into, comes with a 0 for every figure.
        const noFigures = !node.cpu_count && !node.memory_total;

        return (
          <Card key={node.node} className={isExpanded ? 'ring-1 ring-primary/30' : ''}>
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <div
                  className={cn('flex items-center gap-3 cursor-pointer flex-1 min-w-0', PRESSABLE_FOCUS)}
                  onClick={() => {
                    setExpandedNode(isExpanded ? null : node.node);
                    setNodeDetailTab('overview');
                  }} {...pressable(() => {
                    setExpandedNode(isExpanded ? null : node.node);
                    setNodeDetailTab('overview');
                  }, { expanded: isExpanded })}
                >
                  <ChevronDown className={`h-4 w-4 text-muted-foreground transition-transform shrink-0 ${isExpanded ? '' : '-rotate-90'}`} />
                  <Server className="h-5 w-5 text-muted-foreground shrink-0" />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <CardTitle className="text-base">{node.node}</CardTitle>
                      {pveSubscriptionLevel(node.subscription_level) && (
                        <Badge variant="outline" className="text-[10px] shrink-0">
                          {pveSubscriptionLevel(node.subscription_level)}
                        </Badge>
                      )}
                    </div>
                    <p title={node.cpu_model || t('HypervisorPage.nodes.unknownCpu')} className="text-xs text-muted-foreground truncate max-sm:whitespace-normal">
                      {node.cpu_model || t('HypervisorPage.nodes.unknownCpu')}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {/* Workload summary badges */}
                  <div className="hidden sm:flex items-center gap-1.5">
                    <Badge variant="secondary" className="text-[10px] gap-1 font-normal">
                      <Monitor className="h-3 w-3" /> {qemuRatio}
                    </Badge>
                    <Badge variant="secondary" className="text-[10px] gap-1 font-normal">
                      <Box className="h-3 w-3" /> {lxcRatio}
                    </Badge>
                  </div>
                  {statusBadge(node.status)}
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button aria-label={t('HypervisorPage.actions.menuFor', { name: node.node })} title={t('common:moreActions')} variant="ghost" size="sm" className="h-7 w-7 p-0">
                        <MoreHorizontal className="h-4 w-4" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem
                        onClick={() => nodeRebootMutation.mutate(node.node)}
                        disabled={!mayOperate || node.status !== 'online'}
                      >
                        <RotateCcw className="mr-2 h-3.5 w-3.5 text-info" /> {t('HypervisorPage.nodes.reboot')}
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        onClick={() => nodeShutdownMutation.mutate(node.node)}
                        disabled={!mayOperate || node.status !== 'online'}
                        className="text-destructive"
                      >
                        <PowerOff className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.nodes.shutdown')}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {/* Resource bars · always visible */}
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                <div>
                  <p className="text-xs text-muted-foreground mb-1">{noFigures ? t('HypervisorPage.stats.cpu') : t('HypervisorPage.nodes.cpuCores', { count: node.cpu_count })}</p>
                  <Progress value={node.cpu_percent} className="h-2" />
                  <p className="text-xs font-medium mt-1">{noFigures ? '-' : formatPercent(node.cpu_percent)}</p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground mb-1">{t('HypervisorPage.stats.memory')}</p>
                  <Progress value={node.memory_percent} className="h-2" />
                  <p className="text-xs font-medium mt-1">
                    {noFigures ? '-' : `${formatBytes(node.memory_used)} / ${formatBytes(node.memory_total)}`}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground mb-1">{t('HypervisorPage.stats.storage')}</p>
                  <Progress value={node.storage_percent} className="h-2" />
                  <p className="text-xs font-medium mt-1">
                    {noFigures ? '-' : `${formatBytes(node.storage_used)} / ${formatBytes(node.storage_total)}`}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground mb-1">{t('HypervisorPage.nodes.uptime')}</p>
                  <p className="text-sm font-medium">{formatUptime(node.uptime)}</p>
                </div>
                {/* Workload counts · mobile only (shown inline on desktop via header badges) */}
                <div className="sm:hidden">
                  <p className="text-xs text-muted-foreground mb-1">{t('HypervisorPage.nodes.guests')}</p>
                  <p className="text-sm font-medium">{qemuRatio} VM · {lxcRatio} CT</p>
                </div>
                {/* Desktop: PVE version + kernel in collapsed row */}
                <div className="hidden md:block">
                  <p className="text-xs text-muted-foreground mb-1">{t('HypervisorPage.nodes.version')}</p>
                  <p className="text-xs font-medium truncate" title={node.pve_version}>{node.pve_version || '-'}</p>
                </div>
              </div>

              {/* Stacked resource bars per node */}
              {runningGuests.length > 0 && (
                <div>
                  <StackedResourceBar
                    segments={runningGuests.map((g) => ({
                      label: g.name || `${g.vmid}`,
                      value: g.memory_used_mb * 1024 * 1024,
                      tone: g.vm_type === 'qemu' ? ('info' as const) : ('primary' as const),
                    }))}
                    total={node.memory_total}
                    label={t('HypervisorPage.nodes.memoryByGuest', { count: runningGuests.length })}
                  />
                </div>
              )}

              {isExpanded && (
                <div className="border-t pt-4">
                  <div className="flex gap-1 mb-3 overflow-x-auto pb-1">
                    {([
                      { key: 'overview', label: t('HypervisorPage.nodeDetail.overview'), icon: LayoutDashboard },
                      { key: 'vms', label: t('HypervisorPage.tabs.vms'), icon: Monitor, count: vmsUnknown ? undefined : nodeQemu.length },
                      { key: 'containers', label: t('HypervisorPage.tabs.containers'), icon: Box, count: ctsUnknown ? undefined : nodeLxc.length },
                      { key: 'services', label: t('HypervisorPage.nodeDetail.services'), icon: Activity },
                      { key: 'disks', label: t('HypervisorPage.nodeDetail.disks'), icon: HardDrive },
                      { key: 'network', label: t('HypervisorPage.nodeDetail.network'), icon: Network },
                      { key: 'sensors', label: t('HypervisorPage.nodeDetail.sensors'), icon: Thermometer },
                    ] as { key: typeof nodeDetailTab; label: string; icon: typeof Monitor; count?: number }[]).map(({ key, label, icon: Icon, count }) => (
                      <Button
                        aria-pressed={nodeDetailTab === key}
                        key={key}
                        variant={nodeDetailTab === key ? 'default' : 'ghost'}
                        size="sm"
                        className="h-7 text-xs shrink-0"
                        onClick={() => setNodeDetailTab(key)}
                      >
                        <Icon className="h-3 w-3 mr-1" />
                        {label}
                        {count !== undefined && <TabCount>{count}</TabCount>}
                      </Button>
                    ))}
                  </div>

                  {/* ── Overview tab ─────────────────────────────────── */}
                  {nodeDetailTab === 'overview' && (
                    <div className="space-y-4">
                      {/* System info row */}
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                        <div className="rounded-lg border p-3 space-y-1">
                          <p className="text-[10px] uppercase tracking-wider text-muted-foreground font-medium">{t('HypervisorPage.nodeDetail.processor')}</p>
                          <p className="text-sm font-medium">{node.cpu_model || t('HypervisorPage.common.unknown')}</p>
                          <p className="text-xs text-muted-foreground">{noFigures ? '-' : t('HypervisorPage.nodeDetail.coresUsed', { count: node.cpu_count, percent: formatDecimal(node.cpu_percent) })}</p>
                        </div>
                        <div className="rounded-lg border p-3 space-y-1">
                          <p className="text-[10px] uppercase tracking-wider text-muted-foreground font-medium">{t('HypervisorPage.stats.memory')}</p>
                          <p className="text-sm font-medium">{noFigures ? '-' : formatBytes(node.memory_total)}</p>
                          {!noFigures && <p className="text-xs text-muted-foreground">{t('HypervisorPage.nodeDetail.usedPercent', { value: formatBytes(node.memory_used), percent: formatDecimal(node.memory_percent) })}</p>}
                        </div>
                        <div className="rounded-lg border p-3 space-y-1">
                          <p className="text-[10px] uppercase tracking-wider text-muted-foreground font-medium">{t('HypervisorPage.nodeDetail.rootFilesystem')}</p>
                          <p className="text-sm font-medium">{noFigures ? '-' : formatBytes(node.storage_total)}</p>
                          {!noFigures && <p className="text-xs text-muted-foreground">{t('HypervisorPage.nodeDetail.usedPercent', { value: formatBytes(node.storage_used), percent: formatDecimal(node.storage_percent) })}</p>}
                        </div>
                      </div>

                      {/* Workload summary */}
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                        <div className="rounded-lg border p-3 text-center">
                          <Monitor className="h-4 w-4 mx-auto text-info mb-1" />
                          <p className="text-2xl font-bold">{vmsUnknown ? '-' : runningQemu}</p>
                          <p className="text-[10px] text-muted-foreground">{vmsUnknown ? t('HypervisorPage.tabs.vms') : t('HypervisorPage.nodeDetail.vmsRunning', { count: nodeQemu.length, total: nodeQemu.length, running: runningQemu })}</p>
                        </div>
                        <div className="rounded-lg border p-3 text-center">
                          <Box className="h-4 w-4 mx-auto text-primary mb-1" />
                          <p className="text-2xl font-bold">{ctsUnknown ? '-' : runningLxc}</p>
                          <p className="text-[10px] text-muted-foreground">{ctsUnknown ? t('HypervisorPage.tabs.containers') : t('HypervisorPage.nodeDetail.ctsRunning', { count: nodeLxc.length, total: nodeLxc.length, running: runningLxc })}</p>
                        </div>
                        <div className="rounded-lg border p-3 text-center">
                          <Clock className="h-4 w-4 mx-auto text-success mb-1" />
                          <p className="text-2xl font-bold">{formatUptime(node.uptime)}</p>
                          <p className="text-[10px] text-muted-foreground">{t('HypervisorPage.nodes.uptime')}</p>
                        </div>
                        <div className="rounded-lg border p-3 text-center">
                          <Cpu className="h-4 w-4 mx-auto text-warning mb-1" />
                          <p className="text-sm font-bold truncate" title={node.pve_version}>{node.pve_version || '-'}</p>
                          <p className="text-[10px] text-muted-foreground">{t('HypervisorPage.nodeDetail.pveVersion')}</p>
                        </div>
                      </div>

                      {/* Kernel + load average from sensors if available */}
                      {nodeSensors.length > 0 && (
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                          {nodeSensors.filter((s: any) => ['load1', 'load5', 'load15', 'kernel'].includes(s.key)).map((s: any) => (
                            <div key={s.name} className="rounded-lg border p-3">
                              <p className="text-[10px] uppercase tracking-wider text-muted-foreground font-medium">{s.name}</p>
                              <p className="text-sm font-medium truncate" title={String(s.value)}>{s.value}{s.unit ? ` ${s.unit}` : ''}</p>
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Top guests by resource */}
                      {runningGuests.length > 0 && (
                        <div>
                          <p className="text-xs font-medium text-muted-foreground mb-2 uppercase tracking-wider">{t('HypervisorPage.nodeDetail.topGuestsByMemory')}</p>
                          <div className="overflow-x-auto">
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead>{t('HypervisorPage.tableHeaders.name')}</TableHead>
                                <TableHead>{t('HypervisorPage.tableHeaders.type')}</TableHead>
                                <TableHead>{t('HypervisorPage.tableHeaders.status')}</TableHead>
                                <TableHead>{t('HypervisorPage.stats.cpu')}</TableHead>
                                <TableHead>{t('HypervisorPage.stats.memory')}</TableHead>
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {[...runningGuests]
                                .sort((a, b) => b.memory_used_mb - a.memory_used_mb)
                                .slice(0, 8)
                                .map((g) => (
                                  <TableRow key={`${g.vm_type}-${g.vmid}`}>
                                    <TableCell className="font-medium text-sm">
                                      <span className="font-mono text-xs text-muted-foreground mr-1.5">{g.vmid}</span>
                                      {g.name || '-'}
                                    </TableCell>
                                    <TableCell>
                                      <Badge variant="outline" className="text-[10px]">{guestKind(g.vm_type)}</Badge>
                                    </TableCell>
                                    <TableCell>{statusBadge(g.status)}</TableCell>
                                    <TableCell className="text-xs">{g.cpu_cores} vCPU</TableCell>
                                    <TableCell className="text-xs">{formatBytes(g.memory_used_mb * 1024 * 1024)} / {formatBytes(g.memory_mb * 1024 * 1024)}</TableCell>
                                  </TableRow>
                                ))}
                            </TableBody>
                          </Table>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {nodeDetailTab === 'services' && (
                    nodeServicesLoading ? <Skeleton className="h-32" /> : nodeReadErrors.services ? <ErrorState variant="compact" error={nodeReadErrors.services} onRetry={() => retryNodeRead('services')} /> : nodeServices.length === 0 ? (
                      <p className="text-sm text-muted-foreground">{t('HypervisorPage.nodeDetail.noServices')}</p>
                    ) : (
                      <div className="overflow-x-auto">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('HypervisorPage.nodeDetail.service')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.state')}</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.description')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {nodeServices.map((svc: any) => (
                            <TableRow key={svc.service || svc.name}>
                              <TableCell className="font-mono text-xs">{svc.service || svc.name}</TableCell>
                              <TableCell>
                                <Badge variant={svc.state === 'running' ? 'default' : 'secondary'} className="text-xs">
                                  {svc.state ? statusText(t, svc.state) : t('HypervisorPage.common.unknownLower')}
                                </Badge>
                              </TableCell>
                              <TableCell className="text-xs text-muted-foreground">{svc.desc || svc.description || '-'}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                      </div>
                    )
                  )}

                  {nodeDetailTab === 'disks' && (
                    nodeDisksLoading ? <Skeleton className="h-32" /> : nodeReadErrors.disks ? <ErrorState variant="compact" error={nodeReadErrors.disks} onRetry={() => retryNodeRead('disks')} /> : nodeDisks.length === 0 ? (
                      <p className="text-sm text-muted-foreground">{t('HypervisorPage.nodeDetail.noDisks')}</p>
                    ) : (
                      <div className="overflow-x-auto">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="w-[30px]" aria-label={t('common:details')} />
                            <TableHead>{t('HypervisorPage.nodeDetail.device')}</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.type')}</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.size')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.model')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.serial')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.health')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {nodeDisks.map((disk: any) => {
                            const devpath = disk.devpath || disk.name || '';
                            const isExpDisk = expandedDisk === devpath;
                            return (
                              <Fragment key={devpath}>
                                <TableRow
                                  className={cn('cursor-pointer', PRESSABLE_ROW_FOCUS)}
                                  onClick={() => setExpandedDisk(isExpDisk ? null : devpath)} {...pressable(() => setExpandedDisk(isExpDisk ? null : devpath), { role: null, label: devpath, expanded: isExpDisk })}
                                >
                                  <TableCell className="px-1">
                                    {isExpDisk
                                      ? <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                                      : <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />}
                                  </TableCell>
                                  <TableCell className="font-mono text-xs">{devpath}</TableCell>
                                  {/* The field is `disk_type` (DiskInfoResponse.disk_type); the generated
                                      type agrees. `disk.type` does not exist, so this
                                      column showed "-" for every disk. */}
                                  <TableCell className="text-xs">{disk.disk_type || '-'}</TableCell>
                                  <TableCell className="text-xs">{disk.size ? formatBytes(disk.size) : '-'}</TableCell>
                                  <TableCell className="text-xs text-muted-foreground">{disk.model || '-'}</TableCell>
                                  <TableCell className="font-mono text-xs text-muted-foreground">{disk.serial || '-'}</TableCell>
                                  <TableCell>
                                    <Badge variant={HEALTH_VARIANT[diskHealth(disk.health)]} className="text-xs" title={disk.health || undefined}>
                                      {t(`HypervisorPage.nodeDetail.diskHealth.${diskHealth(disk.health)}`)}
                                    </Badge>
                                  </TableCell>
                                </TableRow>
                                {isExpDisk && (
                                  <TableRow>
                                    <TableCell colSpan={7} className="bg-muted/30 px-4 py-3">
                                      {smartLoading ? (
                                        <Skeleton className="h-24" />
                                      ) : smartError ? (
                                        <ErrorState variant="compact" error={smartError} onRetry={() => void refetchSmart()} />
                                      ) : smartAttrs.length === 0 ? (
                                        <p className="text-xs text-muted-foreground">{t('HypervisorPage.nodeDetail.noSmart')}</p>
                                      ) : (
                                        <div>
                                          <p className="text-xs font-medium mb-2">{t('HypervisorPage.nodeDetail.smartAttributes')}</p>
                                          <Table>
                                            <TableHeader>
                                              <TableRow>
                                                <TableHead className="text-xs">ID</TableHead>
                                                <TableHead className="text-xs">{t('HypervisorPage.nodeDetail.attribute')}</TableHead>
                                                <TableHead className="text-xs">{t('HypervisorPage.nodeDetail.value')}</TableHead>
                                                <TableHead className="text-xs">{t('HypervisorPage.nodeDetail.worst')}</TableHead>
                                                <TableHead className="text-xs">{t('HypervisorPage.nodeDetail.threshold')}</TableHead>
                                                <TableHead className="text-xs">{t('HypervisorPage.nodeDetail.raw')}</TableHead>
                                                <TableHead className="text-xs">{t('HypervisorPage.tableHeaders.status')}</TableHead>
                                              </TableRow>
                                            </TableHeader>
                                            <TableBody>
                                              {smartAttrs.map((attr: any, idx: number) => {
                                                const val = attr.value ?? attr.normalized;
                                                const worst = attr.worst ?? '-';
                                                const thresh = attr.threshold ?? '-';
                                                const raw = attr.raw ?? attr.raw_value ?? '-';
                                                const verdict = smartVerdict(attr);
                                                return (
                                                  <TableRow key={attr.id ?? idx}>
                                                    <TableCell className="font-mono text-[10px]">{attr.id ?? idx}</TableCell>
                                                    <TableCell className="text-[10px]">{attr.name || attr.attribute || '-'}</TableCell>
                                                    <TableCell className="font-mono text-[10px]">{val ?? '-'}</TableCell>
                                                    <TableCell className="font-mono text-[10px]">{worst}</TableCell>
                                                    <TableCell className="font-mono text-[10px]">{thresh}</TableCell>
                                                    <TableCell className="font-mono text-[10px]">{raw}</TableCell>
                                                    <TableCell>
                                                      <Badge variant={SMART_VARIANT[verdict]} className="text-[10px]">
                                                        {t(`HypervisorPage.nodeDetail.smartVerdict.${verdict}`)}
                                                      </Badge>
                                                    </TableCell>
                                                  </TableRow>
                                                );
                                              })}
                                            </TableBody>
                                          </Table>
                                        </div>
                                      )}
                                    </TableCell>
                                  </TableRow>
                                )}
                              </Fragment>
                            );
                          })}
                        </TableBody>
                      </Table>
                      </div>
                    )
                  )}

                  {nodeDetailTab === 'network' && (
                    nodeNetworkLoading ? <Skeleton className="h-32" /> : nodeReadErrors.network ? <ErrorState variant="compact" error={nodeReadErrors.network} onRetry={() => retryNodeRead('network')} /> : nodeNetworkIfaces.length === 0 ? (
                      <p className="text-sm text-muted-foreground">{t('HypervisorPage.nodeDetail.noInterfaces')}</p>
                    ) : (
                      <div className="overflow-x-auto">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('HypervisorPage.nodeDetail.interface')}</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.type')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.address')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.gateway')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.bridgePorts')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodeDetail.active')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {nodeNetworkIfaces.map((iface: any) => (
                            <TableRow key={iface.iface || iface.name}>
                              <TableCell className="font-mono text-xs">{iface.iface || iface.name}</TableCell>
                              <TableCell className="text-xs">{iface.type || '-'}</TableCell>
                              <TableCell className="font-mono text-xs">
                                {iface.address ? `${iface.address}/${iface.netmask || iface.cidr || ''}` : iface.cidr || '-'}
                              </TableCell>
                              <TableCell className="font-mono text-xs">{iface.gateway || '-'}</TableCell>
                              <TableCell className="text-xs text-muted-foreground">
                                {iface.bridge_ports || iface.bond_slaves || '-'}
                              </TableCell>
                              <TableCell>
                                <Badge variant={iface.active ? 'default' : 'secondary'} className="text-xs">
                                  {statusText(t, iface.active ? 'up' : 'down')}
                                </Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                      </div>
                    )
                  )}

                  {(nodeDetailTab === 'vms' || nodeDetailTab === 'containers') && (() => {
                    const isVMs = nodeDetailTab === 'vms';
                    const list = isVMs ? nodeVMs : nodeContainers;
                    const loading = isVMs ? nodeVMsLoading : nodeCTsLoading;
                    const readError = isVMs ? nodeReadErrors.vms : nodeReadErrors.containers;
                    const typeLabel = isVMs ? t('HypervisorPage.common.virtualMachines') : t('HypervisorPage.common.containers');
                    const emptyIcon = isVMs ? Monitor : Box;
                    return loading ? <Skeleton className="h-32" /> : readError ? <ErrorState variant="compact" error={readError} onRetry={() => retryNodeRead(isVMs ? 'vms' : 'containers')} /> : list.length === 0 ? (
                      <EmptyState icon={emptyIcon} title={t('HypervisorPage.nodeDetail.noGuestsOnNode', { type: typeLabel })} />
                    ) : (
                      <div className="overflow-x-auto">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>VMID</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.name')}</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.status')}</TableHead>
                            <TableHead>{t('HypervisorPage.stats.cpu')}</TableHead>
                            <TableHead>{t('HypervisorPage.stats.memory')}</TableHead>
                            <TableHead>{t('HypervisorPage.tableHeaders.disk')}</TableHead>
                            <TableHead>{t('HypervisorPage.nodes.uptime')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {list.map((vm: any) => (
                            <TableRow key={vm.vmid}>
                              <TableCell className="font-mono text-xs">{vm.vmid}</TableCell>
                              <TableCell className="font-medium text-sm">{vm.name || '-'}</TableCell>
                              <TableCell>{statusBadge(vm.status)}</TableCell>
                              <TableCell className="text-xs">{vm.cpu_cores ? `${vm.cpu_cores} vCPU` : '-'}</TableCell>
                              <TableCell className="text-xs">
                                {vm.memory_mb ? formatBytes(vm.memory_mb * 1024 ** 2) : '-'}
                              </TableCell>
                              <TableCell className="text-xs">
                                {vm.disk_gb ? formatBytes(vm.disk_gb * 1024 ** 3) : '-'}
                              </TableCell>
                              <TableCell className="text-xs">
                                {vm.uptime ? formatUptime(vm.uptime) : '-'}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                      </div>
                    );
                  })()}

                  {nodeDetailTab === 'sensors' && (
                    nodeSensorsLoading ? <Skeleton className="h-32" /> : nodeReadErrors.sensors ? <ErrorState variant="compact" error={nodeReadErrors.sensors} onRetry={() => retryNodeRead('sensors')} /> : nodeSensors.length === 0 ? (
                      <p className="text-sm text-muted-foreground">{t('HypervisorPage.nodeDetail.noSensors')}</p>
                    ) : (
                      <div className="space-y-3">
                        <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3">
                          {nodeSensors.map((sensor: any, idx: number) => {
                            const name = sensor.name || sensor.label || t('HypervisorPage.nodeDetail.sensorIndex', { index: idx + 1 });
                            const value = sensor.value ?? sensor.current;
                            const unit = sensor.unit || '';
                            const isTemp = name.toLowerCase().includes('temp') || unit === '\u00b0C' || unit === 'C';
                            const numVal = typeof value === 'number' ? value : parseFloat(value);
                            const isHigh = isTemp && !isNaN(numVal) && numVal > 80;
                            const isWarn = isTemp && !isNaN(numVal) && numVal > 65;
                            return (
                              <div key={`${name}-${idx}`} className="border rounded-md p-2">
                                <p className="text-[10px] text-muted-foreground truncate" title={name}>
                                  {name}
                                </p>
                                <p className={`text-sm font-medium ${isHigh ? 'text-destructive' : isWarn ? 'text-warning' : ''}`}>
                                  {value == null ? '-' : unit ? formatMeasure(value, unit) : String(value)}
                                </p>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
};

interface VMTableProps {
  items: HypervisorVM[];
  loading: boolean;
  error: unknown;
  refetch: () => void;
  label: string;
  selectedVMs: Set<string>;
  setSelectedVMs: React.Dispatch<React.SetStateAction<Set<string>>>;
  toggleVMSelect: (key: string) => void;
  onVMAction: (params: { node: string; vmType: string; vmid: number; action: string }) => void;
  onDeleteVM: (params: { node: string; vmType: string; vmid: number }) => void;
  onSnapshot: (vm: HypervisorVM) => void;
  onSnapList: (vm: HypervisorVM) => void;
  onClone: (vm: HypervisorVM) => void;
  onMigrate: (vm: HypervisorVM) => void;
  onResize: (vm: HypervisorVM) => void;
  onBackup: (vm: HypervisorVM) => void;
  onEditConfig: (vm: HypervisorVM) => void;
  onConsole: (vm: HypervisorVM) => void;
  onRowClick?: (vm: HypervisorVM) => void;
  requestConfirm: (args: {
    title: string;
    description: string;
    confirmationText: string;
    confirmLabel: string;
    onConfirm: () => void;
  }) => void;
}

const VMTable = ({
  items, loading, error, refetch, label,
  selectedVMs, setSelectedVMs, toggleVMSelect,
  onVMAction, onDeleteVM, onSnapshot, onSnapList,
  onClone, onMigrate, onResize, onBackup, onEditConfig, onConsole,
  onRowClick, requestConfirm,
}: VMTableProps) => {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  if (loading) return <Skeleton className="h-64" />;
  if (error) return <ErrorState error={error} message={t('HypervisorPage.vmTable.loadError', { label })} onRetry={refetch} />;
  if (items.length === 0) return <EmptyState icon={Monitor} title={t('HypervisorPage.vmTable.emptyTitle', { label })} />;

  return (
    <div className="overflow-x-auto">
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="w-[40px]">
            <Checkbox disabled={!mayOperate} aria-label={t('common:DataTable.selectAllRows')}
              checked={items.length > 0 && items.every((vm) => selectedVMs.has(vmKey(vm)))}
              onCheckedChange={() => {
                const allSelected = items.every((vm) => selectedVMs.has(vmKey(vm)));
                setSelectedVMs((prev) => {
                  const next = new Set(prev);
                  items.forEach((vm) => {
                    const k = vmKey(vm);
                    if (allSelected) next.delete(k); else next.add(k);
                  });
                  return next;
                });
              }}
            />
          </TableHead>
          <TableHead>VMID</TableHead>
          <TableHead>{t('HypervisorPage.tableHeaders.name')}</TableHead>
          <TableHead>{t('HypervisorPage.tableHeaders.node')}</TableHead>
          <TableHead>{t('HypervisorPage.tableHeaders.status')}</TableHead>
          <TableHead>{t('HypervisorPage.stats.cpu')}</TableHead>
          <TableHead>{t('HypervisorPage.stats.memory')}</TableHead>
          <TableHead>{t('HypervisorPage.tableHeaders.disk')}</TableHead>
          <TableHead>{t('HypervisorPage.nodes.uptime')}</TableHead>
          <TableHead>{t('HypervisorPage.tableHeaders.tags')}</TableHead>
          <TableHead className="w-[100px]">{t('HypervisorPage.tableHeaders.actions')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((vm) => (
          <TableRow
            key={`${vm.node}-${vm.vmid}`}
            className={onRowClick ? cn('cursor-pointer', PRESSABLE_ROW_FOCUS) : ''}
            onClick={(e) => {
              // Don't trigger row click when clicking checkbox or dropdown
              const target = e.target as HTMLElement;
              if (target.closest('button') || target.closest('[role="checkbox"]') || target.closest('[data-radix-collection-item]')) return;
              onRowClick?.(vm);
            }}
            // Enter or Space on the focused row opens the guest, as a click does; until 2026-12-08 only a mouse could.
            {...pressable(onRowClick && (() => onRowClick(vm)), { role: null, label: vm.name })}
          >
            <TableCell>
              <Checkbox disabled={!mayOperate} aria-label={t('common:DataTable.selectRowNamed', { name: vm.name })}
                checked={selectedVMs.has(vmKey(vm))}
                onCheckedChange={() => toggleVMSelect(vmKey(vm))}
              />
            </TableCell>
            <TableCell className="font-mono text-xs">{vm.vmid}</TableCell>
            <TableCell className="font-medium">{vm.name}</TableCell>
            <TableCell className="text-muted-foreground text-xs">{vm.node}</TableCell>
            <TableCell>{statusBadge(vm.status)}</TableCell>
            <TableCell>
              <div className="flex items-center gap-2">
                <Progress value={vm.cpu_percent} className="h-1.5 w-16" />
                <span className="text-xs tabular-nums">{formatPercent(vm.cpu_percent)}</span>
              </div>
            </TableCell>
            <TableCell>
              <div className="flex items-center gap-2">
                <Progress value={vm.memory_percent} className="h-1.5 w-16" />
                <span className="text-xs tabular-nums">
                  {formatBytes(vm.memory_used_mb * 1048576)} / {formatBytes(vm.memory_mb * 1048576)}
                </span>
              </div>
            </TableCell>
            <TableCell className="text-xs tabular-nums">
              {vm.disk_gb > 0 ? `${formatDecimal(vm.disk_gb, 1)} GB` : '-'}
            </TableCell>
            <TableCell className="text-xs">{formatUptime(vm.uptime)}</TableCell>
            <TableCell>
              {vm.tags.length > 0 && (
                <div className="flex gap-1 flex-wrap">
                  {vm.tags.slice(0, 3).map((tag) => (
                    <Badge key={tag} variant="outline" className="text-[10px] px-1">
                      {tag}
                    </Badge>
                  ))}
                  {vm.tags.length > 3 && (
                    <Badge variant="outline" className="text-[10px] px-1" title={vm.tags.slice(3).join(', ')}>+{vm.tags.length - 3}</Badge>
                  )}
                </div>
              )}
            </TableCell>
            <TableCell>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button aria-label={t('HypervisorPage.actions.menuFor', { name: vm.name || vm.vmid })} title={t('common:moreActions')} variant="ghost" size="sm" className="h-7 px-2">
                    <ChevronDown className="h-3.5 w-3.5" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {vm.status === 'stopped' && (
                    <DropdownMenuItem disabled={!mayOperate} onClick={() => onVMAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'start' })}>
                      <Play className="mr-2 h-3.5 w-3.5 text-success" /> {t('HypervisorPage.vmActions.start')}
                    </DropdownMenuItem>
                  )}
                  {vm.status === 'running' && (
                    <>
                      <DropdownMenuItem disabled={!mayOperate} onClick={() => requestConfirm({
                        title: t('HypervisorPage.vmConfirm.shutdown.title', { kind: guestKind(vm.vm_type), vmid: vm.vmid }),
                        description: t('HypervisorPage.vmConfirm.shutdown.description', { name: vm.name, kind: guestKind(vm.vm_type), vmid: vm.vmid, node: vm.node }),
                        confirmationText: vm.name,
                        confirmLabel: t('HypervisorPage.vmActions.shutdown'),
                        onConfirm: () => onVMAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'shutdown' }),
                      })}>
                        <Power className="mr-2 h-3.5 w-3.5 text-warning" /> {t('HypervisorPage.vmActions.shutdown')}
                      </DropdownMenuItem>
                      <DropdownMenuItem disabled={!mayOperate} onClick={() => requestConfirm({
                        title: t('HypervisorPage.vmConfirm.reboot.title', { kind: guestKind(vm.vm_type), vmid: vm.vmid }),
                        description: t('HypervisorPage.vmConfirm.reboot.description', { name: vm.name, kind: guestKind(vm.vm_type), vmid: vm.vmid, node: vm.node }),
                        confirmationText: vm.name,
                        confirmLabel: t('HypervisorPage.vmActions.reboot'),
                        onConfirm: () => onVMAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'reboot' }),
                      })}>
                        <RotateCcw className="mr-2 h-3.5 w-3.5 text-info" /> {t('HypervisorPage.vmActions.reboot')}
                      </DropdownMenuItem>
                      {/* The server has no suspend for a container. */}
                      {vm.vm_type !== 'lxc' && (
                        <DropdownMenuItem disabled={!mayOperate} onClick={() => requestConfirm({
                          title: t('HypervisorPage.vmConfirm.suspend.title', { kind: guestKind(vm.vm_type), vmid: vm.vmid }),
                          description: t('HypervisorPage.vmConfirm.suspend.description', { name: vm.name, kind: guestKind(vm.vm_type), vmid: vm.vmid, node: vm.node }),
                          confirmationText: vm.name,
                          confirmLabel: t('HypervisorPage.vmActions.suspend'),
                          onConfirm: () => onVMAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'suspend' }),
                        })}>
                          <Pause className="mr-2 h-3.5 w-3.5 text-warning" /> {t('HypervisorPage.vmActions.suspend')}
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuItem disabled={!mayOperate} onClick={() => requestConfirm({
                        title: t('HypervisorPage.vmConfirm.forceStop.title', { kind: guestKind(vm.vm_type), vmid: vm.vmid }),
                        description: t('HypervisorPage.vmConfirm.forceStop.description', { name: vm.name, kind: guestKind(vm.vm_type), vmid: vm.vmid, node: vm.node }),
                        confirmationText: vm.name,
                        confirmLabel: t('HypervisorPage.vmActions.forceStop'),
                        onConfirm: () => onVMAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'stop' }),
                      })} className="text-destructive">
                        <Square className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.forceStopMenu')}
                      </DropdownMenuItem>
                    </>
                  )}
                  {vm.status === 'paused' && (
                    <DropdownMenuItem disabled={!mayOperate} onClick={() => onVMAction({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, action: 'resume' })}>
                      <Play className="mr-2 h-3.5 w-3.5 text-success" /> {t('HypervisorPage.vmActions.resume')}
                    </DropdownMenuItem>
                  )}

                  <DropdownMenuSeparator />

                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onSnapshot(vm)}>
                    <Camera className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.createSnapshot')}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => onSnapList(vm)}>
                    <FileText className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.snapshots')}
                  </DropdownMenuItem>

                  <DropdownMenuSeparator />

                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onClone(vm)}>
                    <Copy className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.clone')}
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onMigrate(vm)}>
                    <ArrowRightLeft className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.migrate')}
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onResize(vm)}>
                    <Expand className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.resizeDisk')}
                  </DropdownMenuItem>

                  <DropdownMenuSeparator />

                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onBackup(vm)}>
                    <Archive className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.backupNow')}
                  </DropdownMenuItem>

                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onEditConfig(vm)}>
                    <Cpu className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.editConfig')}
                  </DropdownMenuItem>

                  <DropdownMenuItem disabled={!mayOperate} onClick={() => onConsole(vm)}>
                    <Terminal className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.console')}
                  </DropdownMenuItem>

                  <DropdownMenuSeparator />

                  <DropdownMenuItem
                    className="text-destructive"
                    disabled={!mayOperate || vm.status !== 'stopped'}
                    onClick={() => onDeleteVM({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid })}
                  >
                    <Trash2 className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.vmActions.delete')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
    </div>
  );
};

interface StorageTabProps {
  onTracked: () => void;
  nodes: HypervisorNode[];
  activeStorageNode: string;
  setStorageNode: (node: string) => void;
  storageLoading: boolean;
  storageError: unknown;
  storagePools: HypervisorStorage[];
  refetchStorage: () => void;
  setUploadDialog: (value: UploadTarget | null) => void;
  controllerId: string;
  setRestoreDialog: (value: { archive: string; node: string; vmType: string; storage: string } | null) => void;
}

const buildContentTypes = (t: (key: string) => string) => [
  { value: '', label: t('HypervisorPage.storage.contentTypes.all') },
  { value: 'iso', label: 'ISO' },
  { value: 'vztmpl', label: t('HypervisorPage.storage.contentTypes.templates') },
  { value: 'backup', label: t('HypervisorPage.storage.contentTypes.backups') },
  { value: 'images', label: t('HypervisorPage.storage.contentTypes.diskImages') },
  { value: 'snippets', label: t('HypervisorPage.storage.contentTypes.snippets') },
];

const StorageTab = ({
  nodes, activeStorageNode, setStorageNode,
  storageLoading, storageError, storagePools, refetchStorage, setUploadDialog,
  controllerId, setRestoreDialog, onTracked,
}: StorageTabProps) => {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  const [deletion, setDeletion] = useState<{ node: string; storage: string; volume: string } | null>(null);
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const CONTENT_TYPES = useMemo(() => buildContentTypes(t), [t]);
  const [expandedStorage, setExpandedStorage] = useState<string | null>(null);
  const [contentFilter, setContentFilter] = useRememberedState<string>('storageContentFilter', '');
  const [vmidFilter, setVmidFilter] = useRememberedState<string>('storageVmidFilter', '');

  const contentFilters = {
    ...(contentFilter ? { content: contentFilter } : {}),
    ...(vmidFilter ? { vmid: parseInt(vmidFilter) } : {}),
  };
  const hasFilters = contentFilter || vmidFilter;

  const { data: contentResp, isLoading: contentLoading, error: contentError, refetch: refetchContent } = useQuery({
    queryKey: ['hypervisor', 'storage-content', controllerId, activeStorageNode, expandedStorage, contentFilter, vmidFilter],
    queryFn: () => hypervisorApi.getStorageContent(
      controllerId, activeStorageNode, expandedStorage!,
      Object.keys(contentFilters).length > 0 ? contentFilters : undefined
    ),
    enabled: !!controllerId && !!activeStorageNode && !!expandedStorage,
  });
  const storageContent: any[] = contentResp?.data || [];
  // Proxmox takes a file only in a store whose content list has its kind; the first store of the list may have neither.
  const uploadTargets: UploadTarget[] = storagePools.filter((pool) => pool.active).flatMap((pool) => {
    const holds = String(pool.content ?? '').split(',').map((kind) => kind.trim());
    const contents = (['iso', 'vztmpl'] as const).filter((kind) => holds.includes(kind));
    return contents.length ? [{ node: activeStorageNode, storage: pool.storage, contents }] : [];
  });

  return (
    <div className="space-y-4">
      {deletion && <StorageOperationDialog controllerId={controllerId} node={deletion.node} storage={deletion.storage} volume={deletion.volume} action="delete" onClose={() => setDeletion(null)} onTracked={() => { setDeletion(null); onTracked(); }} />}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {nodes.length > 1 && (
            <>
              <Label className="text-sm">{t('HypervisorPage.common.nodeLabel')}</Label>
              <Select value={activeStorageNode} onValueChange={setStorageNode}>
                <SelectTrigger aria-label={t('HypervisorPage.common.nodeLabel')} className="w-[200px] max-w-[60vw]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {nodes.map((n) => (
                    <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </>
          )}
        </div>
        {activeStorageNode && (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" disabled={uploadTargets.length === 0}>
                <Upload className="h-3.5 w-3.5 mr-1" /> {t('HypervisorPage.storage.uploadIso')}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {uploadTargets.map((target) => (
                <DropdownMenuItem disabled={!mayOperate} key={target.storage} onClick={() => setUploadDialog(target)}>{target.storage}</DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>
      {!storageLoading && !storageError && storagePools.length > 0 && uploadTargets.length === 0 && (
        <p className="text-xs text-muted-foreground">{t('HypervisorPage.storage.noUploadTarget', { node: activeStorageNode })}</p>
      )}

      {storageLoading ? <Skeleton className="h-64" /> :
       storageError ? <ErrorState error={storageError} message={t('HypervisorPage.storage.loadError')} onRetry={() => refetchStorage()} /> :
       storagePools.length === 0 ? <EmptyState icon={HardDrive} title={t('HypervisorPage.storage.emptyTitle')} /> : (
        <div className="grid gap-4 grid-cols-1 md:grid-cols-2 lg:grid-cols-3">
          {storagePools.map((pool) => {
            const isExpanded = expandedStorage === pool.storage;
            return (
              <Card key={`${pool.node}-${pool.storage}`} className={isExpanded ? 'col-span-full' : ''}>
                <CardHeader className="pb-2">
                  <div
                    className={cn('flex items-center justify-between cursor-pointer', PRESSABLE_FOCUS)}
                    onClick={() => {
                      setExpandedStorage(isExpanded ? null : pool.storage);
                      setContentFilter('');
                      setVmidFilter('');
                    }} {...pressable(() => {
                      setExpandedStorage(isExpanded ? null : pool.storage);
                      setContentFilter('');
                      setVmidFilter('');
                    }, { expanded: isExpanded })}
                  >
                    <div className="flex items-center gap-2">
                      {isExpanded
                        ? <ChevronDown className="h-4 w-4 text-muted-foreground" />
                        : <ChevronRight className="h-4 w-4 text-muted-foreground" />}
                      <HardDrive className="h-4 w-4 text-muted-foreground" />
                      <CardTitle className="text-sm">{pool.storage}</CardTitle>
                    </div>
                    <Badge variant={pool.active ? 'default' : 'secondary'} className="text-[10px]">
                      {pool.storage_type}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    <div className="flex justify-between text-xs">
                      <span className="text-muted-foreground">
                        {formatBytes(pool.used)} / {formatBytes(pool.total)}
                      </span>
                      <span className="font-medium">{formatPercent(pool.used_percent)}</span>
                    </div>
                    <MetricBar
                      value={pool.used_percent}
                      variant="thick"
                      hideValue
                      thresholds={[75, 90]}
                    />
                    <div className="flex gap-2 text-[10px] text-muted-foreground">
                      <span>{t('HypervisorPage.storage.nodeColon', { node: pool.node })}</span>
                      {pool.shared && <Badge variant="outline" className="text-[10px] px-1">{t('HypervisorPage.storage.shared')}</Badge>}
                      <span>{t('HypervisorPage.storage.contentColon', { content: pool.content })}</span>
                    </div>

                    {/* Expanded content browser */}
                    {isExpanded && (
                      <div className="border-t pt-3 mt-3 space-y-3">
                        <div className="flex items-center gap-3 flex-wrap">
                          <div className="flex items-center gap-1.5">
                            <Filter className="h-3.5 w-3.5 text-muted-foreground" />
                            <Label className="text-xs">{t('HypervisorPage.storage.contentLabel')}</Label>
                            <Select value={contentFilter} onValueChange={setContentFilter}>
                              <SelectTrigger aria-label={t('HypervisorPage.storage.contentLabel')} className="w-auto min-w-[120px] max-w-[280px] h-7 text-xs">
                                <SelectValue placeholder={t('HypervisorPage.storage.contentTypes.all')} />
                              </SelectTrigger>
                              <SelectContent>
                                {CONTENT_TYPES.map((ct) => (
                                  <SelectItem key={ct.value} value={ct.value}>{ct.label}</SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <Search className="h-3.5 w-3.5 text-muted-foreground" />
                            <Input inputMode="numeric" verbatim aria-label={"VMID"}
                              placeholder="VMID"
                              value={vmidFilter}
                              onChange={(e) => setVmidFilter(e.target.value.replace(/\D/g, ''))}
                              className="w-[80px] h-7 text-xs"
                            />
                          </div>
                        </div>

                        {contentLoading ? (
                          <Skeleton className="h-24" />
                        ) : contentError ? (
                          <ErrorState variant="compact" error={contentError} onRetry={() => void refetchContent()} />
                        ) : storageContent.length === 0 ? (
                          <p className="text-xs text-muted-foreground text-center py-4">
                            {hasFilters ? t('HypervisorPage.storage.noContentMatch') : t('HypervisorPage.storage.empty')}
                          </p>
                        ) : (
                          <div className="overflow-x-auto">
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead className="text-xs">{t('HypervisorPage.tableHeaders.name')}</TableHead>
                                <TableHead className="text-xs">{t('HypervisorPage.storage.format')}</TableHead>
                                <TableHead className="text-xs">{t('HypervisorPage.tableHeaders.size')}</TableHead>
                                <TableHead className="text-xs">VMID</TableHead>
                                <TableHead className="text-xs">{t('HypervisorPage.storage.content')}</TableHead>
                                <TableHead className="text-xs w-[60px]" aria-label={t('common:actions')} />
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {storageContent.map((item: any) => (
                                <TableRow key={item.volid || item.name}>
                                  <TableCell className="font-mono text-[10px] max-w-[300px] truncate" title={item.volid || item.name}>
                                    {item.volid || item.name}
                                  </TableCell>
                                  <TableCell className="text-[10px]">{item.format || '-'}</TableCell>
                                  <TableCell className="text-[10px]">{item.size ? formatBytes(item.size) : '-'}</TableCell>
                                  <TableCell className="font-mono text-[10px]">{item.vmid || '-'}</TableCell>
                                  <TableCell>
                                    <Badge variant="outline" className="text-[10px]">{item.content || '-'}</Badge>
                                  </TableCell>
                                  <TableCell className="whitespace-nowrap">
                                    {(item.content === 'backup' || (item.volid && String(item.volid).includes('vzdump'))) && (
                                      <Button
                                        disabled={!mayOperate}
                                        variant="ghost"
                                        size="sm"
                                        className="h-7 w-7 p-0"
                                        aria-label={t('HypervisorPage.storage.restoreNamed', { name: item.volid || item.name })}
                                        title={t('HypervisorPage.storage.restore')}
                                        onClick={() => setRestoreDialog({
                                          archive: item.volid || item.name,
                                          node: activeStorageNode,
                                          vmType: backupGuestType(String(item.volid || item.name || ''), item.format),
                                          storage: pool.storage,
                                        })}
                                      >
                                        <Undo2 className="h-3.5 w-3.5" />
                                      </Button>
                                    )}
                                    {typeof item.volid === 'string' && /:(iso|vztmpl|backup)\//.test(item.volid) && (
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        className="h-7 w-7 p-0 text-destructive"
                                        disabled={!mayOperate || readOnly}
                                        aria-label={t('common:deleteNamed', { name: item.volid })}
                                        title={readOnly ? t('DeleteGuestDialog.readOnly') : t('common:deleteNamed', { name: item.volid })}
                                        onClick={() => setDeletion({ node: pool.node, storage: pool.storage, volume: item.volid })}
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                      </Button>
                                    )}
                                  </TableCell>
                                </TableRow>
                              ))}
                            </TableBody>
                          </Table>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
};

interface TasksTabProps {
  nodes: HypervisorNode[];
  activeTasksNode: string;
  setTasksNode: (node: string) => void;
  tasksLoading: boolean;
  tasksError: unknown;
  tasks: HypervisorTask[];
  refetchTasks: () => void;
  setTaskLogDialog: (value: { node: string; upid: string } | null) => void;
  onStopTask: (params: { node: string; upid: string }) => void;
}

const TasksTab = ({
  nodes, activeTasksNode, setTasksNode,
  tasksLoading, tasksError, tasks, refetchTasks,
  setTaskLogDialog, onStopTask,
}: TasksTabProps) => {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  return (
    <div className="space-y-4">
      {nodes.length > 1 && (
        <div className="flex flex-wrap items-center gap-2">
          <Label className="text-sm">{t('HypervisorPage.common.nodeLabel')}</Label>
          <Select value={activeTasksNode} onValueChange={setTasksNode}>
            <SelectTrigger aria-label={t('HypervisorPage.common.nodeLabel')} className="w-auto min-w-[200px] max-w-[280px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {nodes.map((n) => (
                <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" aria-label={t('HypervisorPage.rowAction', { action: t('HypervisorPage.actions.refresh'), name: t('HypervisorPage.tabs.tasks') })} onClick={() => refetchTasks()}>
            <RefreshCw className="h-3.5 w-3.5 mr-1" /> {t('HypervisorPage.actions.refresh')}
          </Button>
        </div>
      )}

      {tasksLoading ? <Skeleton className="h-64" /> :
       tasksError ? <ErrorState error={tasksError} message={t('HypervisorPage.tasks.loadError')} onRetry={() => refetchTasks()} /> :
       tasks.length === 0 ? <EmptyState icon={ListTodo} title={t('HypervisorPage.tasks.emptyTitle')} /> : (
        <div className="overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('HypervisorPage.tableHeaders.type')}</TableHead>
              <TableHead>{t('HypervisorPage.tableHeaders.status')}</TableHead>
              <TableHead>{t('HypervisorPage.tasks.user')}</TableHead>
              <TableHead>{t('HypervisorPage.tasks.started')}</TableHead>
              <TableHead>{t('HypervisorPage.tasks.ended')}</TableHead>
              <TableHead className="w-[100px]">{t('HypervisorPage.tableHeaders.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {tasks.map((task) => (
              <TableRow key={task.upid}>
                <TableCell title={task.type} className="font-medium text-sm">{taskText(t, task)}</TableCell>
                <TableCell>
                  <Badge
                    variant={
                      task.is_running ? 'default' :
                      task.status === 'OK' ? 'secondary' :
                      'destructive'
                    }
                    className="gap-1"
                  >
                    {task.is_running ? <Activity className="h-3 w-3 animate-pulse" /> :
                     task.status === 'OK' ? <CheckCircle className="h-3 w-3" /> :
                     <XCircle className="h-3 w-3" />}
                    {task.is_running ? t('HypervisorPage.taskStatus.running') : task.status}
                  </Badge>
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">{task.user}</TableCell>
                <TableCell className="text-xs">{formatTimestamp(task.started_at)}</TableCell>
                <TableCell className="text-xs">{formatTimestamp(task.ended_at)}</TableCell>
                <TableCell>
                  <div className="flex gap-1">
                    <Button aria-label={t('HypervisorPage.rowAction', { action: t('common:viewLog'), name: taskText(t, task) })} title={t('common:viewLog')}
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2"
                      onClick={() => setTaskLogDialog({ node: task.node, upid: task.upid })}
                    >
                      <FileText className="h-3.5 w-3.5" />
                    </Button>
                    {task.is_running && (
                      <Button disabled={!mayOperate} aria-label={t('HypervisorPage.rowAction', { action: t('common:stop'), name: taskText(t, task) })} title={t('common:stop')}
                        variant="ghost"
                        size="sm"
                        className="h-7 px-2 text-destructive"
                        onClick={() => onStopTask({ node: task.node, upid: task.upid })}
                      >
                        <StopCircle className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        </div>
      )}
    </div>
  );
};

interface BackupTabProps {
  backupLoading: boolean;
  backupError: unknown;
  backupJobs: HypervisorBackupJob[];
  refetchBackup: () => void;
  setEditBackupJob: (job: HypervisorBackupJob | null) => void;
  setBackupJobDialog: (open: boolean) => void;
  setDeleteBackupJob: (job: HypervisorBackupJob | null) => void;
}

const BackupTab = ({
  backupLoading, backupError, backupJobs, refetchBackup,
  setEditBackupJob, setBackupJobDialog, setDeleteBackupJob,
}: BackupTabProps) => {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-medium">{t('HypervisorPage.backup.heading')}</h2>
        <Button disabled={!mayOperate} size="sm" onClick={() => { setEditBackupJob(null); setBackupJobDialog(true); }}>
          <Plus className="h-3.5 w-3.5 mr-1" /> {t('HypervisorPage.backup.createJob')}
        </Button>
      </div>

      {backupLoading ? <Skeleton className="h-64" /> :
       backupError ? <ErrorState error={backupError} message={t('HypervisorPage.backup.loadError')} onRetry={() => refetchBackup()} /> :
       backupJobs.length === 0 ? <EmptyState icon={Archive} title={t('HypervisorPage.backup.emptyTitle')} description={t('HypervisorPage.backup.emptyDescription')} /> : (
        <div className="overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>ID</TableHead>
              <TableHead>{t('HypervisorPage.backup.schedule')}</TableHead>
              <TableHead>{t('HypervisorPage.tableHeaders.storage')}</TableHead>
              <TableHead>{t('HypervisorPage.stats.vms')}</TableHead>
              <TableHead>{t('HypervisorPage.backup.mode')}</TableHead>
              <TableHead>{t('HypervisorPage.backup.compress')}</TableHead>
              <TableHead>{t('HypervisorPage.tableHeaders.node')}</TableHead>
              <TableHead>{t('HypervisorPage.backup.enabled')}</TableHead>
              <TableHead className="w-[100px]">{t('HypervisorPage.tableHeaders.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {backupJobs.map((job) => (
              <TableRow key={job.id}>
                <TableCell className="font-mono text-xs">{job.id}</TableCell>
                <TableCell className="text-sm">{job.schedule}</TableCell>
                <TableCell className="text-sm">{job.storage}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{job.vmid || t('ReviewedBackupJob.nativeSelection')}</TableCell>
                <TableCell>
                  <Badge variant="outline" className="text-[10px]">{job.mode ? t(`BackupJobDialog.fields.mode.${job.mode}`, { defaultValue: job.mode }) : t('ReviewedBackupJob.inherited')}</Badge>
                </TableCell>
                <TableCell className="text-xs">{job.compress === '0' ? t('BackupJobDialog.fields.compress.none') : job.compress || t('ReviewedBackupJob.inherited')}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{job.node || t('HypervisorPage.common.all')}</TableCell>
                <TableCell>
                  <Badge variant={job.enabled ? 'default' : 'secondary'}>
                    {job.enabled ? t('HypervisorPage.common.yes') : t('HypervisorPage.common.no')}
                  </Badge>
                </TableCell>
                <TableCell>
                  <div className="flex gap-1">
                    <Button
                      disabled={!mayOperate}
                      variant="ghost" size="sm" className="h-7 px-2"
                      aria-label={t('common:editNamed', { name: job.id })} title={t('HypervisorPage.actions.edit')}
                      onClick={() => { setEditBackupJob(job); setBackupJobDialog(true); }}
                    >
                      <FileText className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      disabled={!mayOperate}
                      variant="ghost" size="sm" className="h-7 px-2 text-destructive"
                      aria-label={t('common:deleteNamed', { name: job.id })} title={t('HypervisorPage.actions.delete')}
                      onClick={() => setDeleteBackupJob(job)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        </div>
      )}
    </div>
  );
};

interface HATabProps {
  haResLoading: boolean;
  haResError: unknown;
  haResources: HypervisorHAResource[];
  refetchHARes: () => void;
  haGroups: HypervisorHAGroup[];
  haGroupsLoading: boolean;
  haGroupsError: unknown;
  refetchHAGroups: () => void;
  haRules: HypervisorHARule[];
  haRulesLoading: boolean;
  haRulesError: unknown;
  refetchHARules: () => void;
  setHaResDialog: (open: boolean) => void;
  setHaResSid: (value: string) => void;
  setHaResGroup: (value: string) => void;
  setHaGrpDialog: (open: boolean) => void;
  setHaGrpName: (value: string) => void;
  setHaGrpNodes: (value: string) => void;
  setHaGrpComment: (value: string) => void;
  setHaGrpNofailback: (value: boolean) => void;
  setHaGrpRestricted: (value: boolean) => void;
  deleteHAResourceMutation: { mutate: (sid: string) => void; isPending: boolean };
  deleteHAGroupMutation: { mutate: (group: string) => void; isPending: boolean };
  /** Proxmox VE 9 HA rules: open the rule dialog (no rule: a new one) or review the rule's deletion. */
  onEditRule: (rule?: HypervisorHARule) => void;
  onDeleteRule: (rule: HypervisorHARule) => void;
}

const HATab = ({
  haResLoading, haResError, haResources, refetchHARes, haGroups,
  haGroupsLoading, haGroupsError, refetchHAGroups, haRules, haRulesLoading, haRulesError, refetchHARules,
  setHaResDialog, setHaResSid, setHaResGroup,
  setHaGrpDialog, setHaGrpName, setHaGrpNodes, setHaGrpComment, setHaGrpNofailback, setHaGrpRestricted,
  deleteHAResourceMutation, deleteHAGroupMutation, onEditRule, onDeleteRule,
}: HATabProps) => {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  if (haResLoading) return <Skeleton className="h-64" />;
  if (haResError) return <ErrorState error={haResError} message={t('HypervisorPage.ha.loadError')} onRetry={() => refetchHARes()} />;

  return (
    <div className="space-y-6">
      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-medium">{t('HypervisorPage.ha.resourcesHeading')}</h2>
          <Button disabled={!mayOperate} size="sm" variant="outline" onClick={() => { setHaResDialog(true); setHaResSid(''); setHaResGroup(''); }}>
            <Plus className="h-3.5 w-3.5 mr-1" /> {t('HypervisorPage.ha.addResource')}
          </Button>
        </div>
        {haResources.length === 0 ? (
          <EmptyState icon={Activity} title={t('HypervisorPage.ha.resourcesEmptyTitle')} description={t('HypervisorPage.ha.resourcesEmptyDescription')} />
        ) : (
          <div className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>SID</TableHead>
                <TableHead>{t('HypervisorPage.ha.state')}</TableHead>
                <TableHead>{t('HypervisorPage.tableHeaders.node')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.group')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.request')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.maxRelocate')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.maxRestart')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.managerStatus')}</TableHead>
                <TableHead className="w-[60px]" aria-label={t('common:actions')} />
              </TableRow>
            </TableHeader>
            <TableBody>
              {haResources.map((res) => (
                <TableRow key={res.sid}>
                  <TableCell className="font-mono text-xs">{res.sid}</TableCell>
                  <TableCell>
                    <Badge variant={res.state === 'started' ? 'default' : 'secondary'}>{statusText(t, res.state)}</Badge>
                  </TableCell>
                  <TableCell className="text-xs">{res.node || '-'}</TableCell>
                  <TableCell className="text-xs">{res.group || '-'}</TableCell>
                  <TableCell className="text-xs">{statusText(t, res.request_state)}</TableCell>
                  <TableCell className="text-xs text-center">{res.max_relocate}</TableCell>
                  <TableCell className="text-xs text-center">{res.max_restart}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{statusText(t, res.status || res.crm_state)}</TableCell>
                  <TableCell>
                    <Button aria-label={t('common:deleteNamed', { name: res.sid })} title={t('common:deleteNamed', { name: res.sid })}
                      variant="ghost"
                      size="sm"
                      className="h-7 w-7 p-0 text-destructive"
                      onClick={() => deleteHAResourceMutation.mutate(res.sid)}
                      disabled={!mayOperate || deleteHAResourceMutation.isPending}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </div>
        )}
      </div>

      {!haRulesLoading && !haRulesError && (
        <div>
          <div className="flex items-start justify-between gap-3 mb-3">
            <div>
              <h2 className="text-sm font-medium">{t('HypervisorPage.ha.rulesHeading')}</h2>
              <p className="text-xs text-muted-foreground mt-1">{t('HypervisorPage.ha.rulesIntro')}</p>
            </div>
            <Button disabled={!mayOperate} size="sm" variant="outline" className="shrink-0" onClick={() => onEditRule()}>
              <Plus className="h-3.5 w-3.5 mr-1" /> {t('HypervisorPage.ha.addRule')}
            </Button>
          </div>
          {haRules.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t('HypervisorPage.ha.noRules')}</p>
          ) : (
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('HypervisorPage.ha.rule')}</TableHead>
                  <TableHead>{t('HypervisorPage.ha.ruleType')}</TableHead>
                  <TableHead>{t('HypervisorPage.ha.ruleResources')}</TableHead>
                  <TableHead>{t('HypervisorPage.ha.ruleTarget')}</TableHead>
                  <TableHead>{t('HypervisorPage.ha.strict')}</TableHead>
                  <TableHead>{t('HypervisorPage.tableHeaders.status')}</TableHead>
                  <TableHead>{t('HypervisorPage.firewall.comment')}</TableHead>
                  <TableHead className="w-[76px]" aria-label={t('common:actions')} />
                </TableRow>
              </TableHeader>
              <TableBody>
                {haRules.map((rule) => (
                  <TableRow key={rule.rule}>
                    <TableCell className="font-medium text-sm">{rule.rule}</TableCell>
                    <TableCell className="text-xs">{t(`HypervisorPage.ha.ruleTypes.${rule.type}`, { defaultValue: rule.type })}</TableCell>
                    <TableCell className="text-xs font-mono">{(rule.resources ?? []).join(', ') || '-'}</TableCell>
                    <TableCell className="text-xs">
                      {rule.type === 'node-affinity' ? (
                        <>
                          {/* VE 9 sends "positive" on node rules too; only "keep off" needs saying. */}
                          {rule.affinity === 'negative' && <span>{t('HypervisorPage.ha.nodeAffinities.negative')}: </span>}
                          <span className="font-mono">
                            {(rule.nodes ?? []).map((n) => (n.priority == null ? n.node : `${n.node}:${n.priority}`)).join(', ') || '-'}
                          </span>
                        </>
                      ) : rule.affinity ? (
                        t(`HypervisorPage.ha.affinities.${rule.affinity}`, { defaultValue: rule.affinity })
                      ) : '-'}
                    </TableCell>
                    <TableCell className="text-xs">{rule.strict ? t('HypervisorPage.common.yes') : t('HypervisorPage.common.no')}</TableCell>
                    <TableCell>
                      <Badge variant={rule.disabled ? 'secondary' : 'default'}>
                        {rule.disabled ? t('HypervisorPage.ha.ruleDisabled') : t('HypervisorPage.ha.ruleEnabled')}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{rule.comment || '-'}</TableCell>
                    <TableCell>
                      <div className="flex gap-1">
                        <Button disabled={!mayOperate} aria-label={t('common:editNamed', { name: rule.rule })} title={t('common:editNamed', { name: rule.rule })}
                          variant="ghost" size="sm" className="h-7 w-7 p-0" onClick={() => onEditRule(rule)}>
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button disabled={!mayOperate} aria-label={t('common:deleteNamed', { name: rule.rule })} title={t('common:deleteNamed', { name: rule.rule })}
                          variant="ghost" size="sm" className="h-7 w-7 p-0 text-destructive" onClick={() => onDeleteRule(rule)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            </div>
          )}
        </div>
      )}

      {/* Groups (VE 8) or rules (VE 9): the other read answers 502, which is expected, not an empty list.
          Both failing is a real failure, shown as one. */}
      {haGroupsLoading || haRulesLoading ? (
        <Skeleton className="h-24" />
      ) : haGroupsError && haRulesError ? (
        <ErrorState
          message={getApiErrorMessage(haGroupsError, t('HypervisorPage.ha.groupsLoadError'))}
          onRetry={() => { refetchHAGroups(); refetchHARules(); }}
        />
      ) : !haGroupsError && (
      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-medium">{t('HypervisorPage.ha.groupsHeading')}</h2>
          <Button disabled={!mayOperate} size="sm" variant="outline" onClick={() => { setHaGrpDialog(true); setHaGrpName(''); setHaGrpNodes(''); setHaGrpComment(''); setHaGrpNofailback(false); setHaGrpRestricted(false); }}>
            <Plus className="h-3.5 w-3.5 mr-1" /> {t('HypervisorPage.ha.addGroup')}
          </Button>
        </div>
        {haGroups.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('HypervisorPage.ha.noGroups')}</p>
        ) : (
          <div className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('HypervisorPage.ha.group')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.nodes')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.noFailback')}</TableHead>
                <TableHead>{t('HypervisorPage.ha.restricted')}</TableHead>
                <TableHead>{t('HypervisorPage.firewall.comment')}</TableHead>
                <TableHead className="w-[60px]" aria-label={t('common:actions')} />
              </TableRow>
            </TableHeader>
            <TableBody>
              {haGroups.map((grp) => (
                <TableRow key={grp.group}>
                  <TableCell className="font-medium text-sm">{grp.group}</TableCell>
                  <TableCell className="text-xs font-mono">{grp.nodes}</TableCell>
                  <TableCell className="text-xs">{grp.nofailback ? t('HypervisorPage.common.yes') : t('HypervisorPage.common.no')}</TableCell>
                  <TableCell className="text-xs">{grp.restricted ? t('HypervisorPage.common.yes') : t('HypervisorPage.common.no')}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{grp.comment || '-'}</TableCell>
                  <TableCell>
                    <Button aria-label={t('common:deleteNamed', { name: grp.group })} title={t('common:deleteNamed', { name: grp.group })}
                      variant="ghost"
                      size="sm"
                      className="h-7 w-7 p-0 text-destructive"
                      onClick={() => deleteHAGroupMutation.mutate(grp.group)}
                      disabled={!mayOperate || deleteHAGroupMutation.isPending}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </div>
        )}
      </div>
      )}
    </div>
  );
};

interface PoolsTabProps {
  poolsLoading: boolean;
  poolsError: unknown;
  pools: HypervisorResourcePool[];
  refetchPools: () => void;
}

const PoolsTab = ({ poolsLoading, poolsError, pools, refetchPools }: PoolsTabProps) => {
  const { t } = useTranslation('hypervisor');
  if (poolsLoading) return <Skeleton className="h-64" />;
  if (poolsError) return <ErrorState error={poolsError} message={t('HypervisorPage.pools.loadError')} onRetry={() => refetchPools()} />;
  if (pools.length === 0) return <EmptyState icon={Layers} title={t('HypervisorPage.pools.emptyTitle')} description={t('HypervisorPage.pools.emptyDescription')} />;

  return (
    <div className="grid gap-4 grid-cols-1 md:grid-cols-2 lg:grid-cols-3">
      {pools.map((pool) => (
        <Card key={pool.poolid}>
          <CardHeader className="pb-2">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-muted-foreground" />
              <CardTitle className="text-sm">{pool.poolid}</CardTitle>
            </div>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground mb-2">{pool.comment || t('HypervisorPage.pools.noDescription')}</p>
            <Badge variant="outline" className="text-[10px]">
              {t('HypervisorPage.pools.membersCount', { count: pool.members?.length || 0 })}
            </Badge>
          </CardContent>
        </Card>
      ))}
    </div>
  );
};

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function HypervisorPage() {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  // Adding one asks for the permission to add a controller (controllers.py).
  const mayAdd = useMayWrite('controller:create');
  // The server refuses every change of a guest in read-only mode, so the dialogs say it before anything is sent.
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const readOnlyNote = readOnly && <p role="alert" className="text-sm">{t('DeleteGuestDialog.readOnly')}</p>;
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const params = useParams<Record<string, string>>();

  // Page-wide destructive-confirm state. One dialog mount + one
  // state at the page
  // top + a ``requestConfirm()`` helper that each handler invokes
  // instead of native ``window.confirm()``. Replaces the per-row
  // ``confirm()`` traps for node power, task stop, backup-job
  // delete, firewall-rule delete, HA resource/group delete,
  // snapshot rollback/delete. VMTable's per-row VM-power confirms
  // receive ``requestConfirm`` as a prop.
  const [confirmState, setConfirmState] = useState<{
    title: string;
    description: string;
    confirmationText: string;
    confirmLabel: string;
    onConfirm: () => void;
  } | null>(null);

  const requestConfirm = useCallback((args: {
    title: string;
    description: string;
    confirmationText: string;
    confirmLabel: string;
    onConfirm: () => void;
  }) => {
    setConfirmState({
      ...args,
      onConfirm: () => {
        args.onConfirm();
        setConfirmState(null);
      },
    });
  }, []);

  // ── Controller selection ──────────────────────────────────────────────
  const { data: controllersResp, isLoading: controllersLoading, isError: controllersError, error: controllersErrorObj, refetch: refetchControllers } = useQuery({
    queryKey: ['controllers', 'proxmox', selectedSiteId],
    queryFn: async () => ({ data: await everyController<any>(selectedSiteId || undefined) }),
  });

  const proxmoxControllers = useMemo(() => {
    const resp = controllersResp?.data;
    const all = resp?.items || resp || [];
    return (Array.isArray(all) ? all : []).filter(
      (c: any) => c.controller_type === 'proxmox' || c.controller_type === 'pve'
    );
  }, [controllersResp]);

  const [selectedCtrlId, setSelectedCtrlId] = useState<string>('');
  const [showAddDialog, setShowAddDialog] = useState(false);
  // The picked cluster counts only while the list has it: another site, or a removed cluster, does not.
  const controllerId = useKeptChoice(proxmoxControllers.map((c: any) => c.id as string), selectedCtrlId);
  usePageSite(proxmoxControllers.find((c: any) => c.id === controllerId)?.site_id);
  const controllerName: string = proxmoxControllers.find((c: any) => c.id === controllerId)?.name || t('HypervisorPage.header.title');
  // Restore and prune are staged rather than applied directly (the direct
  // path refuses both as catastrophic), so this page needs the same review
  // and apply surface the gateway pages have.
  const [pendingChangesOpen, setPendingChangesOpen] = useState(false);

  // An answer can arrive when another cluster is shown. It then leaves the page alone, and its message names its cluster.
  const stillShown = useStillShown(controllerId);
  const thisCluster = () => ({ id: controllerId, name: controllerName });
  const answered = (cluster: { id: string } | undefined): boolean => {
    const here = stillShown(cluster?.id);
    if (here) setPendingChangesOpen(true);
    return here;
  };
  const about = (cluster: { id: string; name: string } | undefined, text: string) =>
    cluster && !stillShown(cluster.id) ? `${t('HypervisorPage.toast.aboutCluster', { name: cluster.name })} ${text}` : text;

  // First tab is 'fleet' when multiple controllers, else 'dashboard'
  const defaultTab = proxmoxControllers.length > 1 ? 'fleet' : 'dashboard';
  const activeTab = params['tab'] || defaultTab;

  // ── Dashboard ─────────────────────────────────────────────────────────
  const {
    data: dashboardResp,
    isLoading: dashLoading,
    error: dashError,
    refetch: refetchDash,
  } = useQuery({
    queryKey: ['hypervisor', 'dashboard', controllerId],
    queryFn: () => hypervisorApi.getDashboard(controllerId),
    enabled: !!controllerId && (activeTab === 'dashboard' || activeTab === 'fleet'),
    refetchInterval: pollUntilFinal(30_000),
  });
  const dash: HypervisorDashboard | undefined = dashboardResp?.data;

  // ── Nodes ──────────────────────────────────────────────────────────────
  const {
    data: nodesResp,
    isLoading: nodesLoading,
    error: nodesError,
    refetch: refetchNodes,
  } = useQuery({
    queryKey: ['hypervisor', 'nodes', controllerId],
    queryFn: () => hypervisorApi.getNodes(controllerId),
    enabled: !!controllerId,
    refetchInterval: pollUntilFinal(30_000),
  });
  const nodes: HypervisorNode[] = nodesResp?.data || [];

  // ── VMs ────────────────────────────────────────────────────────────────
  const {
    data: vmsResp,
    isLoading: vmsLoading,
    error: vmsError,
    refetch: refetchVMs,
  } = useQuery({
    queryKey: ['hypervisor', 'vms', controllerId],
    queryFn: () => hypervisorApi.getAllVMs(controllerId, 'qemu'),
    enabled: !!controllerId,
    refetchInterval: pollUntilFinal(15_000),
  });
  const vms: HypervisorVM[] = (vmsResp?.data || []).filter((v) => !v.template);

  // ── Containers ─────────────────────────────────────────────────────────
  const {
    data: ctsResp,
    isLoading: ctsLoading,
    error: ctsError,
    refetch: refetchCTs,
  } = useQuery({
    queryKey: ['hypervisor', 'containers', controllerId],
    queryFn: () => hypervisorApi.getAllVMs(controllerId, 'lxc'),
    enabled: !!controllerId,
    refetchInterval: pollUntilFinal(15_000),
  });
  const containers: HypervisorVM[] = (ctsResp?.data || []).filter((v) => !v.template);

  // ── Storage (per-node selector) ────────────────────────────────────────
  const [storageNode, setStorageNode] = useRememberedState<string>('storageNode', '');
  // The node picked is remembered; after a switch to another cluster it may not exist there.
  const nodeNames = nodes.map((n) => n.node);
  const activeStorageNode = useKeptChoice(nodeNames, storageNode);
  const {
    data: storageResp,
    isLoading: storageLoading,
    error: storageError,
    refetch: refetchStorage,
  } = useQuery({
    queryKey: ['hypervisor', 'storage', controllerId, activeStorageNode],
    queryFn: () => hypervisorApi.getStorage(controllerId, activeStorageNode),
    enabled: !!controllerId && !!activeStorageNode && activeTab === 'storage',
  });
  const storagePools: HypervisorStorage[] = storageResp?.data || [];

  // ── Tasks (first node) ────────────────────────────────────────────────
  const [tasksNode, setTasksNode] = useRememberedState<string>('tasksNode', '');
  const activeTasksNode = useKeptChoice(nodeNames, tasksNode);
  const {
    data: tasksResp,
    isLoading: tasksLoading,
    error: tasksError,
    refetch: refetchTasks,
  } = useQuery({
    queryKey: ['hypervisor', 'tasks', controllerId, activeTasksNode],
    queryFn: () => hypervisorApi.getTasks(controllerId, activeTasksNode, 50),
    enabled: !!controllerId && !!activeTasksNode && activeTab === 'tasks',
    refetchInterval: pollUntilFinal(10_000),
  });
  const tasks: HypervisorTask[] = tasksResp?.data || [];

  // ── Backup Jobs ───────────────────────────────────────────────────────
  const {
    data: backupResp,
    isLoading: backupLoading,
    error: backupError,
    refetch: refetchBackup,
  } = useQuery({
    queryKey: ['hypervisor', 'backup', controllerId],
    queryFn: () => hypervisorApi.getBackupJobs(controllerId),
    enabled: !!controllerId && activeTab === 'backup',
  });
  const backupJobs: HypervisorBackupJob[] = backupResp?.data || [];


  // ── HA Resources ──────────────────────────────────────────────────────
  const {
    data: haResResp,
    isLoading: haResLoading,
    error: haResError,
    refetch: refetchHARes,
  } = useQuery({
    queryKey: ['hypervisor', 'ha', 'resources', controllerId],
    queryFn: () => hypervisorApi.getHAResources(controllerId),
    enabled: !!controllerId && activeTab === 'ha',
  });
  const haResources: HypervisorHAResource[] = haResResp?.data || [];

  // ── HA Groups ─────────────────────────────────────────────────────────
  // Proxmox VE 9 replaced groups with rules; each read answers 502 on the other generation, so neither retries.
  const { data: haGrpResp, isLoading: haGroupsLoading, error: haGroupsError, refetch: refetchHAGroups } = useQuery({
    queryKey: ['hypervisor', 'ha', 'groups', controllerId],
    queryFn: () => hypervisorApi.getHAGroups(controllerId),
    enabled: !!controllerId && activeTab === 'ha',
    retry: false,
  });
  const haGroups: HypervisorHAGroup[] = haGrpResp?.data || [];
  const { data: haRuleResp, isLoading: haRulesLoading, error: haRulesError, refetch: refetchHARules } = useQuery({
    queryKey: ['hypervisor', 'ha', 'rules', controllerId],
    queryFn: () => hypervisorApi.getHARules(controllerId),
    enabled: !!controllerId && activeTab === 'ha',
    retry: false,
  });
  const haRules: HypervisorHARule[] = haRuleResp?.data || [];

  // Tabs that read per node have nothing to read when the node list fails: say that, not "no data". A list that was
  // read once and could not be read again keeps the tab.
  const nodeGated = (tab: React.ReactNode) =>
    nodesLoading ? <Skeleton className="h-64" />
      : nodesError && !nodesResp ? <ErrorState error={nodesError} message={t('HypervisorPage.nodes.loadError')} onRetry={() => refetchNodes()} />
      : tab;

  // ── Resource Pools ────────────────────────────────────────────────────
  const {
    data: poolsResp,
    isLoading: poolsLoading,
    error: poolsError,
    refetch: refetchPools,
  } = useQuery({
    queryKey: ['hypervisor', 'pools', controllerId],
    queryFn: () => hypervisorApi.getPools(controllerId),
    enabled: !!controllerId && activeTab === 'pools',
  });
  const pools: HypervisorResourcePool[] = poolsResp?.data || [];

  // ── Fleet Dashboard (multi-cluster) ──────────────────────────────────
  const {
    data: fleetResp,
    isLoading: fleetLoading,
    error: fleetError,
    refetch: refetchFleet,
  } = useQuery({
    queryKey: ['hypervisor', 'fleet', selectedSiteId],
    queryFn: () => hypervisorApi.getFleetDashboard(selectedSiteId || undefined),
    enabled: proxmoxControllers.length > 0 && (activeTab === 'fleet' || activeTab === 'dashboard'),
    refetchInterval: pollUntilFinal(60_000),
  });
  const fleet: FleetDashboard | undefined = fleetResp?.data;

  // ── Create VM/CT dialog state ──────────────────────────────────────────
  const [createDialog, setCreateDialog] = useState<'vm' | 'ct' | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ node: string; vmType: string; vmid: number } | null>(null);

  const [clusterOperation, setClusterOperation] = useState<ClusterOperationSpec | null>(null);
  const deleteHAResourceMutation = { isPending: false, mutate: (sid: string) => setClusterOperation({ action: 'ha.resource.delete', target: sid }) };
  const deleteHAGroupMutation = { isPending: false, mutate: (group: string) => setClusterOperation({ action: 'ha.group.delete', target: group }) };
  // Proxmox VE 9 HA rule dialog: { rule } edits that rule, {} creates one.
  const [haRuleDialog, setHaRuleDialog] = useState<{ rule?: HypervisorHARule } | null>(null);

  // ── HA group create/delete mutations ──────────────────────────────────
  const [haResDialog, setHaResDialog] = useState(false);
  const [haResSid, setHaResSid] = useState('');
  const [haResGroup, setHaResGroup] = useState('');

  const [haGrpDialog, setHaGrpDialog] = useState(false);
  const [haGrpName, setHaGrpName] = useState('');
  const [haGrpNodes, setHaGrpNodes] = useState('');
  const [haGrpNofailback, setHaGrpNofailback] = useState(false);
  const [haGrpRestricted, setHaGrpRestricted] = useState(false);
  const [haGrpComment, setHaGrpComment] = useState('');

  // ── VM Action mutation ─────────────────────────────────────────────────
  const vmActionMutation = useMutation({
    retry: false, // A new mutation call must not silently mint a second intent ID.
    // The cluster comes with the call: a question that was asked for one cluster is not answered for another.
    mutationFn: (params: { cluster: string; node: string; vmType: string; vmid: number; action: string }) =>
      hypervisorApi.vmAction(params.cluster, params.node, params.vmType, params.vmid, params.action),
    onMutate: thisCluster,
    onSuccess: (response, params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: accepted ? t(`HypervisorPage.toast.powerSent.${params.action}`, { kind: guestKind(params.vmType), vmid: params.vmid }) : t('HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.powerTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      answered(cluster);
      queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.powerResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  const nodeShutdownMutation = { mutate: (node: string) => setClusterOperation({ action: 'node.shutdown', target: node }) };
  const nodeRebootMutation = { mutate: (node: string) => setClusterOperation({ action: 'node.reboot', target: node }) };

  // ── Clone mutation ────────────────────────────────────────────────────
  const [cloneDialog, setCloneDialog] = useState<{ node: string; vmType: string; vmid: number; name: string; template: boolean; requestId: string } | null>(null);
  const [cloneNewId, setCloneNewId] = useState('');
  const [cloneName, setCloneName] = useState('');
  // Empty keeps Proxmox's default name; anything typed must be a name Proxmox takes.
  const cloneNameOk = !cloneName.trim() || guestNameOk(cloneName.trim());
  const [cloneFull, setCloneFull] = useState(true);

  const cloneMutation = useMutation({
    retry: false,
    mutationFn: () => {
      if (!cloneDialog) throw new Error('No VM');
      return hypervisorApi.cloneVM(controllerId, cloneDialog.node, cloneDialog.vmType, cloneDialog.vmid, {
        request_id: cloneDialog.requestId,
        // The ID as typed: parseInt read "250.7" as 250 and cloned to a guest ID nobody chose.
        newid: Number(cloneNewId.trim()),
        name: cloneName.trim() || undefined,
        full: cloneFull,
      });
    },
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: t(accepted ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      if (answered(cluster)) setCloneDialog(null);
      queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.operationResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Migrate mutation ──────────────────────────────────────────────────
  const [migrateDialog, setMigrateDialog] = useState<{ node: string; vmType: string; vmid: number; requestId: string } | null>(null);
  const [migrateTarget, setMigrateTarget] = useState('');
  const [migrateOnline, setMigrateOnline] = useState(true);
  const [migrateRestart, setMigrateRestart] = useState(false);

  const migrateMutation = useMutation({
    retry: false,
    mutationFn: () => {
      if (!migrateDialog) throw new Error('No VM');
      return hypervisorApi.migrateVM(controllerId, migrateDialog.node, migrateDialog.vmType, migrateDialog.vmid, {
        target: migrateTarget,
        request_id: migrateDialog.requestId,
        online: migrateDialog.vmType === 'qemu' && migrateOnline,
        restart: migrateDialog.vmType === 'lxc' && migrateRestart,
      });
    },
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: t(accepted ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      if (answered(cluster)) setMigrateDialog(null);
      queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.operationResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Resize mutation ───────────────────────────────────────────────────
  const [resizeDialog, setResizeDialog] = useState<{ controllerId: string; node: string; vmType: string; vmid: number; requestId: string; config?: Record<string, unknown>; failed?: unknown } | null>(null);
  const [resizeDisk, setResizeDisk] = useState('');
  const [resizeAmount, setResizeAmount] = useState('+10G');

  const resizeConfig = resizeDialog?.config ?? {};
  const resizeDigest = reviewedGuestDigest(resizeConfig);
  const resizeDisks = resizableDisks(resizeConfig);
  const resizeCurrentBytes = reviewedDiskBytes(resizeConfig, resizeDisk);
  // An empty field only waits for an answer.
  const resizeProblem = resizeCurrentBytes && resizeAmount.trim() ? diskSizeProblem(resizeAmount.trim(), resizeCurrentBytes) : null;
  const resizeMutation = useMutation({
    retry: false,
    mutationFn: () => {
      if (!resizeDialog || resizeDialog.controllerId !== controllerId || !resizeDigest || !resizeCurrentBytes) throw new Error(t('HypervisorPage.toast.reviewUnavailable'));
      return hypervisorApi.resizeDisk(controllerId, resizeDialog.node, resizeDialog.vmType, resizeDialog.vmid, {
        disk: resizeDisk,
        size: resizeAmount.trim(),
        request_id: resizeDialog.requestId,
        expected_digest: resizeDigest,
        current_size_bytes: resizeCurrentBytes,
      });
    },
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const verified = response.data.provider_task?.status === 'succeeded';
      toast({ title: t(verified ? 'HypervisorPage.toast.guestChangeVerified' : response.data.status === 'applied' ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })) });
      if (answered(cluster)) setResizeDialog(null);
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'vms'] });
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'containers'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.operationResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Snapshot dialog ────────────────────────────────────────────────────
  const [snapDialog, setSnapDialog] = useState<{ open: boolean; node: string; vmType: string; vmid: number; requestId: string } | null>(null);
  const [snapName, setSnapName] = useState('');
  // The input already drops every character Proxmox refuses; the name must also start with a letter.
  const snapNameOk = snapshotNameOk(snapName);
  const [snapDesc, setSnapDesc] = useState('');

  const createSnapshotMutation = useMutation({
    retry: false,
    mutationFn: () => {
      if (!snapDialog) throw new Error('No VM selected');
      return hypervisorApi.createSnapshot(
        controllerId, snapDialog.node, snapDialog.vmType, snapDialog.vmid,
        { snapname: snapName, description: snapDesc, request_id: snapDialog.requestId }
      );
    },
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: t(accepted ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      if (answered(cluster)) {
        setSnapDialog(null);
        setSnapName('');
        setSnapDesc('');
      }
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'snapshots'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.recoveryResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Snapshot list dialog ──────────────────────────────────────────────
  const [snapListDialog, setSnapListDialog] = useState<{ node: string; vmType: string; vmid: number } | null>(null);

  const { data: snapListResp, isLoading: snapListLoading, error: snapListError, refetch: refetchSnapList } = useQuery({
    queryKey: ['hypervisor', 'snapshots', controllerId, snapListDialog?.node, snapListDialog?.vmType, snapListDialog?.vmid],
    queryFn: () =>
      hypervisorApi.getSnapshots(controllerId, snapListDialog!.node, snapListDialog!.vmType, snapListDialog!.vmid),
    enabled: !!snapListDialog,
  });
  const snapshots: HypervisorSnapshot[] = snapListResp?.data || [];

  const rollbackSnapshotMutation = useMutation({
    retry: false,
    mutationFn: (params: { node: string; vmType: string; vmid: number; snapname: string; requestId: string }) =>
      hypervisorApi.rollbackSnapshot(controllerId, params.node, params.vmType, params.vmid, params.snapname, params.requestId),
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: t(accepted ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      answered(cluster);
      queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.recoveryResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  const deleteSnapshotMutation = useMutation({
    retry: false,
    mutationFn: (params: { node: string; vmType: string; vmid: number; snapname: string; requestId: string }) =>
      hypervisorApi.deleteSnapshot(controllerId, params.node, params.vmType, params.vmid, params.snapname, params.requestId),
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: t(accepted ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      answered(cluster);
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'snapshots'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.recoveryResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Task log dialog ───────────────────────────────────────────────────
  const [taskLogDialog, setTaskLogDialog] = useState<{ node: string; upid: string } | null>(null);

  const { data: taskLogEntries = [], isLoading: taskLogLoading, isError: taskLogError } = useQuery({
    queryKey: ['hypervisor', 'tasklog', controllerId, taskLogDialog?.node, taskLogDialog?.upid],
    queryFn: () => readTaskLog(controllerId, taskLogDialog!.node, taskLogDialog!.upid),
    enabled: !!taskLogDialog,
    refetchInterval: pollUntilFinal(5_000),
  });

  const [taskStopTarget, setTaskStopTarget] = useState<{ controllerId: string; node: string; upid: string } | null>(null);

  // ── Backup run mutation ───────────────────────────────────────────────
  const [backupDialog, setBackupDialog] = useState<{ node: string; vmType: string; vmid: number; requestId: string } | null>(null);
  const [backupStorage, setBackupStorage] = useState('local');
  const [backupMode, setBackupMode] = useState('snapshot');
  const [backupCompress, setBackupCompress] = useState('zstd');

  const runBackupMutation = useMutation({
    retry: false,
    mutationFn: () => {
      if (!backupDialog) throw new Error('No VM');
      return hypervisorApi.runBackup(controllerId, backupDialog.node, backupDialog.vmType, backupDialog.vmid, {
        request_id: backupDialog.requestId,
        storage: backupStorage,
        mode: backupMode,
        compress: backupCompress,
      });
    },
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      const accepted = response.data.status === 'applied';
      toast({
        title: t(accepted ? 'HypervisorPage.toast.operationAccepted' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, t('HypervisorPage.toast.operationTracked', { id: response.data.change_id })),
        variant: accepted ? undefined : 'destructive',
      });
      if (answered(cluster)) setBackupDialog(null);
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'tasks'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.recoveryResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Bulk selection state ───────────────────────────────────────────────
  const [selectedVMs, setSelectedVMs] = useState<Set<string>>(new Set());

  const toggleVMSelect = (key: string) => {
    setSelectedVMs((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  };
  const clearSelection = () => setSelectedVMs(new Set());

  // Only guests still listed: one deleted or moved to another node since it was selected drops out (types.ts).
  const selectedTargets: Array<BulkTarget & { name?: string }> = listedBulkTargets(selectedVMs, [...vms, ...containers]);

  // ── Edit config dialog state ─────────────────────────────────────────
  const [editConfigVM, setEditConfigVM] = useState<HypervisorVM | null>(null);

  // ── Kiosk mode state ──────────────────────────────────────────────────
  const [kioskMode, setKioskMode] = useState(false);

  // ── Backup job dialog state ──────────────────────────────────────────
  const [backupJobDialog, setBackupJobDialog] = useState(false);
  const [editBackupJob, setEditBackupJob] = useState<HypervisorBackupJob | null>(null);

  const [deleteBackupJob, setDeleteBackupJob] = useState<HypervisorBackupJob | null>(null);

  // ── Upload dialog state ──────────────────────────────────────────────
  const [uploadDialog, setUploadDialog] = useState<UploadTarget | null>(null);

  // ── Restore from Backup dialog ──────────────────────────────────────
  const [restoreDialog, setRestoreDialog] = useState<{ archive: string; node: string; vmType: string; storage: string; requestId: string } | null>(null);
  const [restoreVmid, setRestoreVmid] = useState('');
  const [restoreTargetStorage, setRestoreTargetStorage] = useState('');
  const [restoreTargetNode, setRestoreTargetNode] = useState('');
  const [restoreStartAfter, setRestoreStartAfter] = useState(false);
  const [restoreUniqueMac, setRestoreUniqueMac] = useState(true);

  // A target chosen for one archive must not carry over to the next one.
  const closeRestore = () => {
    setRestoreDialog(null);
    setRestoreVmid('');
    setRestoreTargetNode('');
    setRestoreTargetStorage('');
  };
  // The stores of the node the guest goes to that can hold its disks. Proxmox puts a VM's disks where the archive
  // says when no store is sent, but a container's in "local", so a container needs one.
  const restoreNode = restoreTargetNode || restoreDialog?.node || '';
  const restoreIsContainer = restoreDialog?.vmType === 'lxc';
  const restoreStorageQuery = useQuery({
    queryKey: ['hypervisor', 'storage', controllerId, restoreNode],
    queryFn: () => hypervisorApi.getStorage(controllerId, restoreNode),
    enabled: !!controllerId && !!restoreNode && !!restoreDialog,
  });
  const restoreStorageResp = restoreStorageQuery.data;
  const restorePools: HypervisorStorage[] = (restoreStorageResp?.data || []).filter((pool) => {
    const holds = String(pool.content ?? '').split(',').map((kind) => kind.trim());
    return holds.includes(restoreIsContainer ? 'rootdir' : 'images');
  });
  const restoreReady = guestIdOk(restoreVmid) && (!restoreIsContainer || !!restoreTargetStorage);

  // Restore is STAGED, not applied here. The direct hypervisor endpoint
  // refuses it outright (`_refuse_direct_catastrophic`): the direct path runs
  // no pre-flight and no archive-volid allowlist, so this button returned
  // HTTP 400 on every click. Staging queues the change; the operator reviews
  // and applies it from the Pending Changes drawer, which supplies the
  // `confirmed: true` second factor after an explicit acknowledgement.
  // FreeSDN does not send Proxmox's overwrite flag: a VMID in use is refused.
  const restoreBackupMutation = useMutation({
    retry: false,
    mutationFn: () => {
      if (!restoreDialog || !restoreVmid) throw new Error('Missing required fields');
      return hypervisorApi.stageBackupRestore(controllerId, {
        archive: restoreDialog.archive,
        vmid: parseInt(restoreVmid),
        node: restoreTargetNode || restoreDialog.node,
        vm_type: (restoreDialog.vmType || 'qemu') as 'qemu' | 'lxc',
        storage: restoreTargetStorage || undefined,
        start: restoreStartAfter,
        unique: restoreUniqueMac,
      }, restoreDialog.requestId);
    },
    onMutate: thisCluster,
    onSuccess: (response, _params, cluster) => {
      toast({
        title: t(response.data.status === 'pending' ? 'HypervisorPage.toast.restoreStaged.title' : 'HypervisorPage.toast.actionNeedsReview'),
        description: about(cluster, response.data.status === 'pending' ? t('HypervisorPage.toast.restoreStaged.description') : t('HypervisorPage.toast.operationTracked', { id: response.data.id })),
      });
      if (answered(cluster)) closeRestore();
      queryClient.invalidateQueries({ queryKey: ['pending-changes'] });
    },
    onError: (err: any, _params, cluster) => {
      answered(cluster);
      toast({ title: t('HypervisorPage.toast.actionNeedsReview'), description: about(cluster, t('HypervisorPage.toast.recoveryResponseLost') + ' ' + getApiErrorMessage(err)), variant: 'destructive' });
    },
  });

  // ── Guest detail drawer state ───────────────────────────────────────
  const [openedVM, setDetailVM] = useState<HypervisorVM | null>(null);

  // Another cluster is shown: the old one was removed, or another one was picked. What was selected or open belongs to
  // the old one, and its node names and guest numbers can exist here too. While rendering and not after it: a window
  // that was drawn once more would take the new cluster for its own, and its answer would act on that one.
  const [openedFor, setOpenedFor] = useState(controllerId);
  if (openedFor !== controllerId) {
    setOpenedFor(controllerId);
    setSelectedVMs(new Set());
    setConfirmState(null);
    setPendingChangesOpen(false);
    setCreateDialog(null);
    setDeleteTarget(null);
    setClusterOperation(null);
    setHaRuleDialog(null);
    setHaResDialog(false);
    setHaGrpDialog(false);
    setCloneDialog(null);
    setMigrateDialog(null);
    setResizeDialog(null);
    setSnapDialog(null);
    setSnapListDialog(null);
    setTaskLogDialog(null);
    setTaskStopTarget(null);
    setBackupDialog(null);
    setEditConfigVM(null);
    setBackupJobDialog(false);
    setEditBackupJob(null);
    setDeleteBackupJob(null);
    setUploadDialog(null);
    closeRestore();
    setDetailVM(null);
  }

  // The drawer follows the lists, which are read again after an action and every few seconds. A guest that moved to
  // another node is still the same one; one that is gone stays as it was last seen.
  const detailVM = openedVM && ([...vms, ...containers].find((v) => v.vm_type === openedVM.vm_type && v.vmid === openedVM.vmid) ?? openedVM);

  // ── Fleet Task Statistics ───────────────────────────────────────────
  const { data: taskStatsResp, isError: taskStatsError } = useQuery({
    queryKey: ['hypervisor', 'task-stats', selectedSiteId],
    queryFn: () => hypervisorApi.getFleetTaskStatistics(selectedSiteId || undefined),
    enabled: proxmoxControllers.length > 0 && (activeTab === 'fleet' || activeTab === 'dashboard'),
    refetchInterval: pollUntilFinal(30_000),
  });
  // FleetTaskStatistics is {controllers: {...}, aggregate: {ok, running,
  // warning, error, ...}} -- the counters are NESTED under `aggregate`. The
  // Fleet tab read them from the top level, so every counter was undefined, the
  // card's render guard never passed, and the Task Statistics card simply never
  // appeared. Unwrap here so the tab keeps its flat shape.
  const taskStats = taskStatsError ? undefined : taskStatsResp?.data?.aggregate;

  // ── Node detail state (must be before any early return · Rules of Hooks) ──
  const [openNode, setExpandedNode] = useState<string | null>(null);
  const expandedNode = nodes.some((n) => n.node === openNode) ? openNode : null;
  const [nodeDetailTab, setNodeDetailTab] = useState<'overview' | 'services' | 'disks' | 'network' | 'vms' | 'containers' | 'sensors'>('overview');

  // Lazy-loaded node detail queries (only fetch when expanded AND tab is active)
  const { data: nodeServicesResp, isLoading: nodeServicesLoading, error: nodeServicesError } = useQuery({
    queryKey: ['hypervisor', 'node-services', controllerId, expandedNode],
    queryFn: () => hypervisorApi.getNodeServices(controllerId, expandedNode!),
    enabled: !!controllerId && !!expandedNode && nodeDetailTab === 'services',
  });
  const nodeServices = nodeServicesResp?.data || [];

  const { data: nodeDisksResp, isLoading: nodeDisksLoading, error: nodeDisksError } = useQuery({
    queryKey: ['hypervisor', 'node-disks', controllerId, expandedNode],
    queryFn: () => hypervisorApi.getNodeDisks(controllerId, expandedNode!),
    enabled: !!controllerId && !!expandedNode && nodeDetailTab === 'disks',
  });
  const nodeDisks = nodeDisksResp?.data || [];

  const { data: nodeNetworkResp, isLoading: nodeNetworkLoading, error: nodeNetworkError } = useQuery({
    queryKey: ['hypervisor', 'node-network', controllerId, expandedNode],
    queryFn: () => hypervisorApi.getNodeNetwork(controllerId, expandedNode!),
    enabled: !!controllerId && !!expandedNode && nodeDetailTab === 'network',
  });
  const nodeNetworkIfaces = nodeNetworkResp?.data || [];

  const nodeGuestTabActive = nodeDetailTab === 'vms' || nodeDetailTab === 'containers' || nodeDetailTab === 'overview';
  const { data: nodeVMsResp, isLoading: nodeVMsLoading, error: nodeVMsError } = useQuery({
    queryKey: ['hypervisor', 'node-vms', controllerId, expandedNode],
    queryFn: () => hypervisorApi.getNodeVMs(controllerId, expandedNode!),
    enabled: !!controllerId && !!expandedNode && nodeGuestTabActive,
  });
  const nodeVMs = (nodeVMsResp?.data || []).filter((v) => !v.template);

  const { data: nodeCTsResp, isLoading: nodeCTsLoading, error: nodeCTsError } = useQuery({
    queryKey: ['hypervisor', 'node-containers', controllerId, expandedNode],
    queryFn: () => hypervisorApi.getNodeContainers(controllerId, expandedNode!),
    enabled: !!controllerId && !!expandedNode && nodeGuestTabActive,
  });
  const nodeContainers = (nodeCTsResp?.data || []).filter((v) => !v.template);

  const { data: nodeSensorsResp, isLoading: nodeSensorsLoading, error: nodeSensorsError } = useQuery({
    queryKey: ['hypervisor', 'node-sensors', controllerId, expandedNode],
    queryFn: () => hypervisorApi.getNodeSensors(controllerId, expandedNode!),
    enabled: !!controllerId && !!expandedNode && (nodeDetailTab === 'sensors' || nodeDetailTab === 'overview'),
    refetchInterval: pollUntilFinal(30_000),
  });
  const nodeSensorsRaw = nodeSensorsResp?.data as any;
  const nodeSensors = useMemo(() => {
    if (!nodeSensorsRaw) return [];
    // API returns {cpu_temp, cpu_temps[], pveversion, loadavg[], cpuinfo{}, kversion}.
    // Our own rows carry a key (the summary picks by it) and a name in the page language; they were English.
    const L = (k: string) => t(`HypervisorPage.nodeDetail.sensorLabels.${k}`);
    const items: any[] = [];
    if (nodeSensorsRaw.cpu_temp != null) {
      items.push({ key: 'cpuTemp', name: L('cpuTemp'), value: nodeSensorsRaw.cpu_temp, unit: '°C' });
    }
    if (Array.isArray(nodeSensorsRaw.cpu_temps)) {
      for (const t of nodeSensorsRaw.cpu_temps) {
        if (t && t.name) items.push(t);
      }
    }
    if (Array.isArray(nodeSensorsRaw.loadavg) && nodeSensorsRaw.loadavg.length >= 3) {
      // Proxmox sends the load as text ("6.18").
      const load = (v: unknown) => (Number.isFinite(Number(v)) ? formatDecimal(Number(v), 2) : String(v));
      items.push({ key: 'load1', name: L('load1'), value: load(nodeSensorsRaw.loadavg[0]), unit: '' });
      items.push({ key: 'load5', name: L('load5'), value: load(nodeSensorsRaw.loadavg[1]), unit: '' });
      items.push({ key: 'load15', name: L('load15'), value: load(nodeSensorsRaw.loadavg[2]), unit: '' });
    }
    if (nodeSensorsRaw.cpuinfo) {
      const ci = nodeSensorsRaw.cpuinfo;
      if (ci.cpus) items.push({ key: 'cpuCores', name: L('cpuCores'), value: ci.cpus, unit: '' });
      if (ci.sockets) items.push({ key: 'cpuSockets', name: L('cpuSockets'), value: ci.sockets, unit: '' });
      if (ci.mhz) items.push({ key: 'cpuFrequency', name: L('cpuFrequency'), value: ci.mhz, unit: 'MHz' });
      if (ci.model) items.push({ key: 'cpuModel', name: L('cpuModel'), value: ci.model, unit: '' });
    }
    if (nodeSensorsRaw.pveversion) {
      items.push({ key: 'pveVersion', name: L('pveVersion'), value: nodeSensorsRaw.pveversion, unit: '' });
    }
    if (nodeSensorsRaw.kversion) {
      items.push({ key: 'kernel', name: L('kernel'), value: nodeSensorsRaw.kversion, unit: '' });
    }
    return items;
  }, [nodeSensorsRaw, t]);

  // ── VM action callbacks (for extracted VMTable) ────────────────────────
  const handleVMAction = useCallback((params: { node: string; vmType: string; vmid: number; action: string }) => {
    if (readOnly) {
      toast({ title: t('DeleteGuestDialog.readOnly'), variant: 'destructive' });
      return;
    }
    vmActionMutation.mutate({ ...params, cluster: controllerId });
  }, [controllerId, readOnly, t, toast, vmActionMutation]);

  const handleDeleteVM = useCallback((params: { node: string; vmType: string; vmid: number }) => {
    setDeleteTarget(params);
  }, []);

  const handleSnapshot = useCallback((vm: HypervisorVM) => {
    setSnapDialog({ open: true, node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, requestId: newHypervisorRequestId() });
    setSnapName(`snap-${Date.now()}`);
    setSnapDesc('');
  }, []);

  // One request id per snapshot action while the list is open: a refused rollback retried keeps its one pending row.
  const snapRequestIds = useStableRequestIds();
  const handleSnapList = useCallback((vm: HypervisorVM) => {
    snapRequestIds.reset();
    setSnapListDialog({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid });
  }, [snapRequestIds]);

  const handleClone = useCallback((vm: HypervisorVM) => {
    setCloneDialog({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, name: vm.name, template: !!vm.template, requestId: newHypervisorRequestId() });
    setCloneNewId('');
    setCloneName(`${vm.name}-clone`);
    setCloneFull(true);
  }, []);

  const handleMigrate = useCallback((vm: HypervisorVM) => {
    setMigrateDialog({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, requestId: newHypervisorRequestId() });
    setMigrateTarget('');
    setMigrateOnline(vm.vm_type === 'qemu' && vm.status === 'running');
    setMigrateRestart(false);
  }, []);

  const readResizeConfig = useCallback(async ({ controllerId: cluster, node, vmType, vmid, requestId }: { controllerId: string; node: string; vmType: string; vmid: number; requestId: string }) => {
    const target = { controllerId: cluster, node, vmType, vmid, requestId };
    setResizeDialog(target);
    try {
      const response = await hypervisorApi.getVMConfig(target.controllerId, target.node, target.vmType, target.vmid);
      setResizeDialog((current) => current?.requestId === target.requestId ? { ...target, config: response.data } : current);
      setResizeDisk(resizableDisks(response.data)[0] ?? '');
    } catch (failed) {
      setResizeDialog((current) => current?.requestId === target.requestId ? { ...target, failed } : current);
    }
  }, []);

  const handleResize = useCallback((vm: HypervisorVM) => {
    resizeMutation.reset();
    setResizeDisk('');
    setResizeAmount('+10G');
    void readResizeConfig({ controllerId, node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, requestId: newHypervisorRequestId() });
  }, [controllerId, readResizeConfig, resizeMutation]);

  const handleBackup = useCallback((vm: HypervisorVM) => {
    setBackupDialog({ node: vm.node, vmType: vm.vm_type, vmid: vm.vmid, requestId: newHypervisorRequestId() });
    setBackupStorage('local');
    setBackupMode('snapshot');
    setBackupCompress('zstd');
  }, []);

  const handleEditConfig = useCallback((vm: HypervisorVM) => {
    setEditConfigVM(vm);
  }, []);

  const handleConsole = useCallback((vm: HypervisorVM) => {
    if (isDemoMode) {
      toast({ title: t('HypervisorPage.toast.consoleDemo') });
      return;
    }
    const result = openGuestConsole(proxmoxControllers.find((c: any) => c.id === controllerId), vm);
    if (result === 'opened') {
      toast({ title: t('HypervisorPage.toast.consoleOpened'), description: t('HypervisorPage.toast.consoleSignIn') });
      return;
    }
    toast({
      title: t('HypervisorPage.toast.consoleFailed'),
      description: t(result === 'blocked' ? 'HypervisorPage.toast.consolePopupBlocked' : 'HypervisorPage.toast.consoleNoAddress'),
      variant: 'destructive',
    });
  }, [controllerId, proxmoxControllers, toast, t]);

  // ── Skeleton on first load · never show a blank page ──────────────────
  if (controllersLoading && proxmoxControllers.length === 0) {
    return <PageSkeleton variant="dashboard" statsCount={4} />;
  }

  if (controllersError && proxmoxControllers.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader icon={Server} title={t('HypervisorPage.header.title')} subtitle={t('HypervisorPage.header.subtitle')} />
        <ErrorState error={controllersErrorObj} onRetry={() => void refetchControllers()} variant="card" />
      </div>
    );
  }

  // ── No controller state ────────────────────────────────────────────────
  if (!controllersLoading && proxmoxControllers.length === 0) {
    return (
      <div className="space-y-6">
        <PageHeader icon={Server} title={t('HypervisorPage.header.title')} subtitle={t('HypervisorPage.header.subtitle')} />
        <EmptyState
          icon={Server}
          title={t('HypervisorPage.noController.title')}
          description={t('HypervisorPage.noController.description')}
          action={mayAdd ? { label: t('HypervisorPage.actions.addHypervisor'), onClick: () => setShowAddDialog(true), icon: Plus } : undefined}
        />
        <AddHypervisorDialog open={showAddDialog} onOpenChange={setShowAddDialog} />
      </div>
    );
  }

  // ── Controller selector ────────────────────────────────────────────────
  const controllerSelector = proxmoxControllers.length > 1 ? (
    <Select value={controllerId} onValueChange={setSelectedCtrlId}>
      <SelectTrigger aria-label={t('HypervisorPage.selectCluster')} className="w-full sm:w-auto sm:min-w-[240px] sm:max-w-[280px]">
        <SelectValue placeholder={t('HypervisorPage.selectCluster')} />
      </SelectTrigger>
      <SelectContent>
        {proxmoxControllers.map((c: any) => (
          <SelectItem key={c.id} value={c.id}>
            {c.name || c.host}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  ) : null;

  // Extracted tab components (FleetTab, DashboardTab, NodesTab, VMTable,
  // StorageTab, TasksTab, BackupTab, FirewallTab, HATab, PoolsTab) are
  // defined outside HypervisorPage above.

  // ════════════════════════════════════════════════════════════════════════
  // RENDER
  // ════════════════════════════════════════════════════════════════════════

  return (
    <WindowScope.Provider value={controllerId ? t('HypervisorPage.windowCluster', { name: controllerName }) : null}>
    <div className="space-y-6">
      {kioskMode && (
        <KioskMode
          controllerId={controllerId}
          onExit={() => setKioskMode(false)}
        />
      )}
      <PageHeader
        icon={Server}
        title={t('HypervisorPage.header.title')}
        subtitle={t('HypervisorPage.header.subtitle')}
        actions={
          <div className="flex items-center gap-2 flex-wrap">
            {controllerSelector}
            {controllerId && (
              <PendingChangesBadge
                vendor="proxmox"
                gatewayId={controllerId}
                open={pendingChangesOpen}
                onOpenChange={setPendingChangesOpen}
              />
            )}
            {controllerId && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button disabled={!mayOperate} size="sm">
                    <Plus className="h-4 w-4 mr-1" />
                    {t('HypervisorPage.actions.create')}
                    <ChevronDown className="h-3 w-3 ml-1" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem disabled={!mayOperate} onClick={() => { setCreateDialog('vm'); }}>
                    <Monitor className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.actions.newVm')}
                  </DropdownMenuItem>
                  <DropdownMenuItem disabled={!mayOperate} onClick={() => { setCreateDialog('ct'); }}>
                    <Box className="mr-2 h-3.5 w-3.5" /> {t('HypervisorPage.actions.newContainer')}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            )}
            {controllerId && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => setKioskMode(true)}
                title={t('HypervisorPage.actions.kioskTooltip')}
              >
                <Maximize2 className="h-4 w-4 mr-1" />
                {t('HypervisorPage.actions.kiosk')}
              </Button>
            )}
            <Button
              disabled={!mayAdd}
              variant="outline"
              size="sm"
              onClick={() => setShowAddDialog(true)}
            >
              <Server className="h-4 w-4 mr-1" />
              {t('HypervisorPage.actions.addHypervisor')}
            </Button>
            <Button
              variant="outline"
              size="sm"
              // Whatever tab is open: what is on screen is read now, the rest when its tab opens.
              onClick={() => void queryClient.invalidateQueries({ queryKey: ['hypervisor'] })}
            >
              <RefreshCw className="h-4 w-4 mr-1" />
              {t('HypervisorPage.actions.refresh')}
            </Button>
          </div>
        }
      />

      <ViewOnlyNote show={!mayOperate && !mayAdd} />
      {/* An account limited to sites may add one elsewhere and still change nothing on this one. */}
      {!mayOperate && mayAdd && <p className="text-sm text-muted-foreground">{t('HypervisorPage.viewOnlyHere')}</p>}

      {/* A new cluster is none of those shown */}
      <WindowScope.Provider value={null}>
        <AddHypervisorDialog open={showAddDialog} onOpenChange={setShowAddDialog} />
      </WindowScope.Provider>

      {controllerId && (
        <PendingChangesDrawer
          key={controllerId}
          open={pendingChangesOpen}
          onOpenChange={setPendingChangesOpen}
          vendor="proxmox"
          gatewayId={controllerId}
          gatewayName={controllerName}
          onApplied={() => {
            refetchBackup();
            refetchStorage();
            refetchTasks();
            queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
          }}
        />
      )}

      {controllersLoading ? (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {Array.from({ length: 8 }).map((_, i) => (
            <Skeleton key={i} className="h-24" />
          ))}
        </div>
      ) : (
        // Single Suspense boundary at the PageTabs level: each lazy
        // tab triggers its own bundle fetch when the operator switches
        // to it, but only one fallback Skeleton renders at a time
        // since only one tab is mounted.
        <Suspense fallback={<PageSkeleton />}>
        <PageTabs
          basePath="/hypervisor"
          tabs={[
            ...(proxmoxControllers.length > 1 ? [{
              value: 'fleet',
              label: t('HypervisorPage.tabs.fleet'),
              content: <FleetTab fleetLoading={fleetLoading} fleetError={fleetError} fleet={fleet} refetchFleet={refetchFleet} taskStats={taskStats} />,
            }] : []),
            {
              value: 'dashboard',
              label: t('HypervisorPage.tabs.dashboard'),
              content: <DashboardTab controllerId={controllerId} dashLoading={dashLoading} dashError={dashError} dash={dash} refetchDash={refetchDash} />,
            },
            {
              value: 'nodes',
              label: t('HypervisorPage.tabs.nodes'),
              count: nodesLoading || nodesError ? undefined : nodes.length,
              content: (
                <NodesTab
                  key={controllerId}
                  nodesLoading={nodesLoading} nodesError={nodesError} nodes={nodes} refetchNodes={refetchNodes}
                  expandedNode={expandedNode} setExpandedNode={setExpandedNode}
                  nodeDetailTab={nodeDetailTab} setNodeDetailTab={setNodeDetailTab}
                  nodeServicesLoading={nodeServicesLoading} nodeServices={nodeServices}
                  nodeDisksLoading={nodeDisksLoading} nodeDisks={nodeDisks}
                  nodeNetworkLoading={nodeNetworkLoading} nodeNetworkIfaces={nodeNetworkIfaces}
                  nodeVMsLoading={nodeVMsLoading} nodeCTsLoading={nodeCTsLoading} nodeVMs={nodeVMs} nodeContainers={nodeContainers}
                  nodeSensorsLoading={nodeSensorsLoading} nodeSensors={nodeSensors}
                  nodeReadErrors={{ services: nodeServicesError, disks: nodeDisksError, network: nodeNetworkError, vms: nodeVMsError, containers: nodeCTsError, sensors: nodeSensorsError }}
                  nodeRebootMutation={nodeRebootMutation} nodeShutdownMutation={nodeShutdownMutation}
                  allGuests={[...vms, ...containers]}
                  vmsUnknown={vmsLoading || !!vmsError}
                  ctsUnknown={ctsLoading || !!ctsError}
                  controllerId={controllerId}
                />
              ),
            },
            {
              value: 'vms',
              label: t('HypervisorPage.tabs.vms'),
              count: vmsLoading || vmsError ? undefined : vms.length,
              content: (
                <VMTable
                  key={controllerId}
                  items={vms}
                  loading={vmsLoading}
                  error={vmsError}
                  refetch={refetchVMs}
                  label={t('HypervisorPage.common.virtualMachines')}
                  selectedVMs={selectedVMs}
                  setSelectedVMs={setSelectedVMs}
                  toggleVMSelect={toggleVMSelect}
                  onVMAction={handleVMAction}
                  onDeleteVM={handleDeleteVM}
                  onSnapshot={handleSnapshot}
                  onSnapList={handleSnapList}
                  onClone={handleClone}
                  onMigrate={handleMigrate}
                  onResize={handleResize}
                  onBackup={handleBackup}
                  onEditConfig={handleEditConfig}
                  onConsole={handleConsole}
                  onRowClick={setDetailVM}
                  requestConfirm={requestConfirm}
                />
              ),
            },
            {
              value: 'containers',
              label: t('HypervisorPage.tabs.containers'),
              count: ctsLoading || ctsError ? undefined : containers.length,
              content: (
                <VMTable
                  key={controllerId}
                  items={containers}
                  loading={ctsLoading}
                  error={ctsError}
                  refetch={refetchCTs}
                  label={t('HypervisorPage.common.containers')}
                  selectedVMs={selectedVMs}
                  setSelectedVMs={setSelectedVMs}
                  toggleVMSelect={toggleVMSelect}
                  onVMAction={handleVMAction}
                  onDeleteVM={handleDeleteVM}
                  onSnapshot={handleSnapshot}
                  onSnapList={handleSnapList}
                  onClone={handleClone}
                  onMigrate={handleMigrate}
                  onResize={handleResize}
                  onBackup={handleBackup}
                  onEditConfig={handleEditConfig}
                  onConsole={handleConsole}
                  onRowClick={setDetailVM}
                  requestConfirm={requestConfirm}
                />
              ),
            },
            {
              value: 'storage',
              label: t('HypervisorPage.tabs.storage'),
              // Read only when its tab is open: until then there is nothing to count.
              count: storageResp && !storageError ? storagePools.length : undefined,
              content: nodeGated(
                <StorageTab
                  key={controllerId}
                  nodes={nodes} activeStorageNode={activeStorageNode} setStorageNode={setStorageNode}
                  storageLoading={storageLoading} storageError={storageError} storagePools={storagePools}
                  refetchStorage={refetchStorage} setUploadDialog={setUploadDialog}
                  onTracked={() => { answered({ id: controllerId }); }}
                  controllerId={controllerId} setRestoreDialog={(value) => setRestoreDialog(value ? { ...value, requestId: newHypervisorRequestId() } : null)}
                />
              ),
            },
            {
              value: 'tasks',
              label: t('HypervisorPage.tabs.tasks'),
              count: tasks.filter((task) => task.is_running).length || undefined,
              content: nodeGated(
                <TasksTab
                  nodes={nodes} activeTasksNode={activeTasksNode} setTasksNode={setTasksNode}
                  tasksLoading={tasksLoading} tasksError={tasksError} tasks={tasks}
                  refetchTasks={refetchTasks} setTaskLogDialog={setTaskLogDialog}
                  onStopTask={(target) => setTaskStopTarget({ controllerId, ...target })}

                />
              ),
            },
            {
              value: 'backup',
              label: t('HypervisorPage.tabs.backup'),
              count: backupResp && !backupError ? backupJobs.length : undefined,
              content: (
                <BackupTab
                  backupLoading={backupLoading} backupError={backupError} backupJobs={backupJobs}
                  refetchBackup={refetchBackup} setEditBackupJob={setEditBackupJob}
                  setBackupJobDialog={setBackupJobDialog} setDeleteBackupJob={setDeleteBackupJob}
                />
              ),
            },
            {
              value: 'firewall',
              label: t('HypervisorPage.tabs.firewall'),
              content: (
                <FirewallPanel key={controllerId} controllerId={controllerId} controllerName={controllerName} nodes={nodes} />
              ),
            },
            {
              value: 'ha',
              label: t('HypervisorPage.tabs.ha'),
              count: haResources.length || undefined,
              content: (
                <HATab
                  haResLoading={haResLoading} haResError={haResError} haResources={haResources} refetchHARes={refetchHARes}
                  haGroups={haGroups}
                  haGroupsLoading={haGroupsLoading} haGroupsError={haGroupsError} refetchHAGroups={() => { void refetchHAGroups(); }}
                  haRules={haRules} haRulesLoading={haRulesLoading} haRulesError={haRulesError} refetchHARules={() => { void refetchHARules(); }}
                  setHaResDialog={setHaResDialog} setHaResSid={setHaResSid} setHaResGroup={setHaResGroup}
                  setHaGrpDialog={setHaGrpDialog} setHaGrpName={setHaGrpName} setHaGrpNodes={setHaGrpNodes}
                  setHaGrpComment={setHaGrpComment} setHaGrpNofailback={setHaGrpNofailback} setHaGrpRestricted={setHaGrpRestricted}
                  deleteHAResourceMutation={deleteHAResourceMutation} deleteHAGroupMutation={deleteHAGroupMutation}
                  onEditRule={(rule) => setHaRuleDialog({ rule })}
                  onDeleteRule={(rule) => setClusterOperation({ action: 'ha.rule.delete', target: rule.rule })}
                />
              ),
            },
            {
              value: 'pools',
              label: t('HypervisorPage.tabs.pools'),
              count: pools.length || undefined,
              content: <PoolsTab poolsLoading={poolsLoading} poolsError={poolsError} pools={pools} refetchPools={refetchPools} />,
            },
            {
              value: 'templates',
              label: t('HypervisorPage.tabs.templates'),
              content: activeTab === 'templates' ? (
                <TemplatesTab
                  key={controllerId}
                  controllerId={controllerId}
                  nodes={nodes}
                  queryClient={queryClient}
                />
              ) : null,
            },
            {
              value: 'monitoring',
              label: t('HypervisorPage.tabs.monitoring'),
              content: activeTab === 'monitoring' ? nodeGated(
                <MonitoringTab
                  key={controllerId}
                  controllerId={controllerId}
                  nodes={nodes}
                  queryClient={queryClient}
                />
              ) : null,
            },
            {
              value: 'updates',
              label: t('HypervisorPage.tabs.updates'),
              content: activeTab === 'updates' ? nodeGated(
                <UpdatesTab
                  key={controllerId}
                  controllerId={controllerId}
                  nodes={nodes}
                />
              ) : null,
            },
            {
              value: 'certificates',
              label: t('HypervisorPage.tabs.certificates'),
              content: activeTab === 'certificates' ? nodeGated(
                <CertificatesTab
                  key={controllerId}
                  controllerId={controllerId}
                  nodes={nodes}
                  onTracked={() => { answered({ id: controllerId }); }}
                />
              ) : null,
            },
            {
              value: 'subscriptions',
              label: t('HypervisorPage.tabs.subscriptions'),
              content: activeTab === 'subscriptions' ? nodeGated(
                <SubscriptionsTab
                  key={controllerId}
                  controllerId={controllerId}
                  nodes={nodes}
                />
              ) : null,
            },
            {
              value: 'sdn',
              label: t('HypervisorPage.tabs.sdn'),
              content: activeTab === 'sdn' ? (
                <SdnTab
                  key={controllerId}
                  controllerId={controllerId}
                />
              ) : null,
            },
            {
              value: 'replication',
              label: t('HypervisorPage.tabs.replication'),
              content: activeTab === 'replication' ? (
                <ReplicationTab
                  key={controllerId}
                  controllerId={controllerId}
                />
              ) : null,
            },
            {
              value: 'cluster-log',
              label: t('HypervisorPage.tabs.clusterLog'),
              content: activeTab === 'cluster-log' ? (
                <ClusterLogTab
                  key={controllerId}
                  controllerId={controllerId}
                />
              ) : null,
            },
            {
              value: 'ceph',
              label: t('HypervisorPage.tabs.ceph'),
              content: activeTab === 'ceph' ? nodeGated(
                <CephTab
                  key={controllerId}
                  controllerId={controllerId}
                  nodes={nodes}
                />
              ) : null,
            },
            {
              value: 'backup-age',
              label: t('HypervisorPage.tabs.backupAge'),
              content: activeTab === 'backup-age' ? (
                <BackupAgeTab key={controllerId} controllerId={controllerId} nodes={nodes} />
              ) : null,
            },
            {
              value: 'pbs',
              label: t('HypervisorPage.tabs.pbs'),
              content: activeTab === 'pbs' ? nodeGated(
                <PBSTab key={controllerId} controllerId={controllerId} nodes={nodes} />
              ) : null,
            },
          ]}
        />
        </Suspense>
      )}

      {/* ── Snapshot creation dialog ──────────────────────────────────────── */}
      <Dialog open={!!snapDialog?.open} onOpenChange={(open) => { if (!open) setSnapDialog(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.snapshotDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.snapshotDialog.description', { kind: guestKind(snapDialog?.vmType), vmid: snapDialog?.vmid, node: snapDialog?.node })}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createSnapshotMutation.mutate(); }}>
          <div className="space-y-4">
            <div>
              <Label htmlFor="snap-name">{t('HypervisorPage.snapshotDialog.nameLabel')}</Label>
              <Input verbatim
                id="snap-name"
                value={snapName}
                onChange={(e) => setSnapName(e.target.value.replace(/[^a-zA-Z0-9_-]/g, ''))}
                placeholder="my-snapshot"
                maxLength={40}
                aria-invalid={snapName !== '' && !snapNameOk}
                aria-describedby="snap-name-rule"
              />
              <p id="snap-name-rule" className={cn('text-xs mt-1', snapName !== '' && !snapNameOk ? 'text-destructive' : 'text-muted-foreground')}>
                {t('HypervisorPage.snapshotDialog.nameRule')}
              </p>
            </div>
            <div>
              <Label htmlFor="snap-desc">{t('HypervisorPage.snapshotDialog.descLabel')}</Label>
              <Input
                id="snap-desc"
                value={snapDesc}
                onChange={(e) => setSnapDesc(e.target.value)}
                placeholder={t('HypervisorPage.snapshotDialog.descPlaceholder')}
                maxLength={255}
              />
            </div>
          </div>
          {readOnlyNote}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setSnapDialog(null)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              type="submit"
              disabled={readOnly || !snapNameOk || createSnapshotMutation.isPending}
            >
              {createSnapshotMutation.isPending ? t('HypervisorPage.actions.creating') : t('HypervisorPage.snapshotDialog.title')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Snapshot list dialog ──────────────────────────────────────────── */}
      <Dialog open={!!snapListDialog} onOpenChange={(open) => { if (!open) setSnapListDialog(null); }}>
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.snapshotListDialog.title', { kind: guestKind(snapListDialog?.vmType), vmid: snapListDialog?.vmid })}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.snapshotListDialog.description', { kind: guestKind(snapListDialog?.vmType), vmid: snapListDialog?.vmid, node: snapListDialog?.node })}
            </DialogDescription>
          </DialogHeader>
          {snapListLoading ? <Skeleton className="h-32" /> :
           snapListError ? <ErrorState variant="compact" error={snapListError} onRetry={() => void refetchSnapList()} /> :
           snapshots.length === 0 ? <p className="text-sm text-muted-foreground py-4">{t('HypervisorPage.snapshotListDialog.empty')}</p> : (
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('HypervisorPage.tableHeaders.name')}</TableHead>
                  <TableHead>{t('HypervisorPage.tableHeaders.description')}</TableHead>
                  <TableHead>{t('HypervisorPage.snapshotListDialog.created')}</TableHead>
                  <TableHead>RAM</TableHead>
                  <TableHead className="w-[100px]">{t('HypervisorPage.tableHeaders.actions')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {snapshots.filter((s) => s.name !== 'current').map((snap) => (
                  <TableRow key={snap.name}>
                    <TableCell className="font-mono text-xs">{snap.name}</TableCell>
                    <TableCell className="min-w-40 whitespace-pre-line break-words text-xs text-muted-foreground">
                      {snap.description || '-'}
                    </TableCell>
                    <TableCell className="text-xs">{formatTimestamp(snap.created_at)}</TableCell>
                    <TableCell className="text-xs">{snap.vmstate ? t('HypervisorPage.common.yes') : t('HypervisorPage.common.no')}</TableCell>
                    <TableCell>
                      <div className="flex gap-1">
                        <Button disabled={!mayOperate || rollbackSnapshotMutation.isPending || deleteSnapshotMutation.isPending}
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2"
                          aria-label={t('HypervisorPage.rowAction', { action: t('HypervisorPage.vmActions.rollback'), name: snap.name })} title={t('HypervisorPage.vmActions.rollback')}
                          onClick={() => {
                            if (!snapListDialog) return;
                            const sd = snapListDialog;
                            const requestId = snapRequestIds.idFor(`rollback:${sd.node}:${sd.vmType}:${sd.vmid}:${snap.name}`);
                            requestConfirm({
                              title: t('HypervisorPage.snapshotListDialog.rollbackConfirm.title', { name: snap.name }),
                              description: t('HypervisorPage.snapshotListDialog.rollbackConfirm.description', { kind: guestKind(sd.vmType), vmid: sd.vmid, node: sd.node, name: snap.name }),
                              confirmationText: snap.name,
                              confirmLabel: t('HypervisorPage.vmActions.rollback'),
                              onConfirm: () => rollbackSnapshotMutation.mutate({
                                node: sd.node, vmType: sd.vmType,
                                vmid: sd.vmid, snapname: snap.name, requestId,
                              }),
                            });
                          }}
                        >
                          <Undo2 className="h-3.5 w-3.5 text-info" />
                        </Button>
                        <Button disabled={!mayOperate || rollbackSnapshotMutation.isPending || deleteSnapshotMutation.isPending}
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2"
                          aria-label={t('common:deleteNamed', { name: snap.name })} title={t('HypervisorPage.actions.delete')}
                          onClick={() => {
                            if (!snapListDialog) return;
                            const sd = snapListDialog;
                            const requestId = snapRequestIds.idFor(`delete:${sd.node}:${sd.vmType}:${sd.vmid}:${snap.name}`);
                            requestConfirm({
                              title: t('HypervisorPage.snapshotListDialog.deleteConfirm.title', { name: snap.name }),
                              description: t('HypervisorPage.snapshotListDialog.deleteConfirm.description', { name: snap.name, kind: guestKind(sd.vmType), vmid: sd.vmid, node: sd.node }),
                              confirmationText: snap.name,
                              confirmLabel: t('HypervisorPage.snapshotListDialog.deleteConfirm.confirmLabel'),
                              onConfirm: () => deleteSnapshotMutation.mutate({
                                node: sd.node, vmType: sd.vmType,
                                vmid: sd.vmid, snapname: snap.name, requestId,
                              }),
                            });
                          }}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-destructive" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* ── Clone dialog ─────────────────────────────────────────────────── */}
      <Dialog open={!!cloneDialog} onOpenChange={(open) => { if (!open) setCloneDialog(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.cloneDialog.title', { kind: guestKind(cloneDialog?.vmType), vmid: cloneDialog?.vmid })}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.cloneDialog.description', { name: cloneDialog?.name, node: cloneDialog?.node })}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); cloneMutation.mutate(); }}>
          <div className="space-y-4">
            <div>
              <Label>{t('HypervisorPage.cloneDialog.newVmid')}</Label>
              <Input aria-label={t('HypervisorPage.cloneDialog.newVmid')}
                type="number"
                value={cloneNewId}
                onChange={(e) => setCloneNewId(e.target.value)}
                placeholder={t('HypervisorPage.cloneDialog.vmidPlaceholder')}
                min={100}
              />
            </div>
            <div>
              <Label>{t('HypervisorPage.tableHeaders.name')}</Label>
              <Input aria-label={t('HypervisorPage.tableHeaders.name')} value={cloneName} onChange={(e) => setCloneName(e.target.value)} aria-invalid={!cloneNameOk} />
              {!cloneNameOk && <p className="text-xs text-destructive mt-1">{t('GuestName.invalid')}</p>}
            </div>
            {cloneDialog?.template ? (
              <div className="flex items-center gap-2">
                <Checkbox
                  id="clone-full"
                  checked={cloneFull}
                  onCheckedChange={(v) => setCloneFull(!!v)}
                />
                <Label htmlFor="clone-full">{t('HypervisorPage.cloneDialog.fullClone')}</Label>
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">{t('HypervisorPage.cloneDialog.fullOnly')}</p>
            )}
          </div>
          {readOnlyNote}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCloneDialog(null)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              type="submit"
              disabled={readOnly || !guestIdOk(cloneNewId) || !cloneNameOk || cloneMutation.isPending}
            >
              {cloneMutation.isPending ? t('HypervisorPage.cloneDialog.cloning') : t('HypervisorPage.vmActions.clone')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Migrate dialog ───────────────────────────────────────────────── */}
      <Dialog open={!!migrateDialog} onOpenChange={(open) => { if (!open) setMigrateDialog(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.migrateDialog.title', { kind: guestKind(migrateDialog?.vmType), vmid: migrateDialog?.vmid })}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.migrateDialog.description', { node: migrateDialog?.node })}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label>{t('HypervisorPage.migrateDialog.targetNode')}</Label>
              <Select value={migrateTarget} onValueChange={setMigrateTarget}>
                <SelectTrigger aria-label={t('HypervisorPage.migrateDialog.targetNode')}>
                  <SelectValue placeholder={t('HypervisorPage.migrateDialog.selectTargetNode')} />
                </SelectTrigger>
                <SelectContent>
                  {nodes
                    .filter((n) => n.node !== migrateDialog?.node && n.status === 'online')
                    .map((n) => (
                      <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
                    ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center gap-2">
              <Checkbox
                id="migrate-online"
                checked={migrateDialog?.vmType === 'lxc' ? migrateRestart : migrateOnline}
                onCheckedChange={(v) => migrateDialog?.vmType === 'lxc' ? setMigrateRestart(!!v) : setMigrateOnline(!!v)}
              />
              <Label htmlFor="migrate-online">{t(migrateDialog?.vmType === 'lxc' ? 'HypervisorPage.migrateDialog.restartMigration' : 'HypervisorPage.migrateDialog.onlineMigration')}</Label>
            </div>
            {migrateDialog?.vmType === 'lxc' && <p className="text-sm text-warning">{t('HypervisorPage.migrateDialog.restartWarning')}</p>}
          </div>
          {readOnlyNote}
          <DialogFooter>
            <Button variant="outline" onClick={() => setMigrateDialog(null)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              onClick={() => migrateMutation.mutate()}
              disabled={readOnly || !migrateTarget || migrateMutation.isPending}
            >
              {migrateMutation.isPending ? t('HypervisorPage.migrateDialog.migrating') : t('HypervisorPage.vmActions.migrate')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Resize dialog ────────────────────────────────────────────────── */}
      <Dialog open={!!resizeDialog && resizeDialog.controllerId === controllerId} onOpenChange={(open) => { if (!open) setResizeDialog(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.resizeDialog.title', { kind: guestKind(resizeDialog?.vmType), vmid: resizeDialog?.vmid })}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.resizeDialog.description', { node: resizeDialog?.node })}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label>{t('HypervisorPage.tableHeaders.disk')}</Label>
              {resizeDialog?.failed ? (
                <ErrorState variant="compact" error={resizeDialog.failed} onRetry={() => void readResizeConfig(resizeDialog)} />
              ) : !resizeDialog?.config ? (
                <p role="status" className="text-sm text-muted-foreground">{t('HypervisorPage.resizeDialog.readingDisks')}</p>
              ) : resizeDisks.length === 0 ? (
                <p role="status" className="text-sm text-muted-foreground">{t('HypervisorPage.resizeDialog.noDisks')}</p>
              ) : (
                <NativeSelect aria-label={t('HypervisorPage.tableHeaders.disk')} disabled={resizeMutation.isPending || resizeMutation.isError} value={resizeDisk} onChange={(e) => setResizeDisk(e.target.value)}>
                  {resizeDisks.map((disk) => (
                    <option key={disk} value={disk}>{`${disk} · ${formatMeasure((reviewedDiskBytes(resizeConfig, disk) ?? 0) / 1024 ** 3, 'GiB', 2)}`}</option>
                  ))}
                </NativeSelect>
              )}
            </div>
            <div>
              <Label>{t('HypervisorPage.tableHeaders.size')}</Label>
              <Input aria-label={t('HypervisorPage.tableHeaders.size')} disabled={resizeMutation.isPending || resizeMutation.isError} value={resizeAmount} onChange={(e) => setResizeAmount(e.target.value)} placeholder="+10G" aria-invalid={!!resizeProblem} aria-describedby="resize-size-rule" />
              {resizeProblem && <p id="resize-size-rule" className="text-xs text-destructive mt-1">
                {t(`HypervisorPage.resizeDialog.${resizeProblem}`, { size: formatMeasure((resizeCurrentBytes ?? 0) / 1024 ** 3, 'GiB', 2) })}
              </p>}
              <p className="text-xs text-muted-foreground mt-1">{t('HypervisorPage.resizeDialog.sizeHint')}</p>
              {resizeCurrentBytes && <p className="text-xs text-muted-foreground mt-1">{resizeDigest ? t('HypervisorPage.resizeDialog.reviewedSize', { size: formatMeasure(resizeCurrentBytes / 1024 ** 3, 'GiB', 2) }) : t('HypervisorPage.toast.reviewUnavailable')}</p>}
            </div>
          </div>
          {readOnlyNote}
          <DialogFooter>
            <Button variant="outline" onClick={() => setResizeDialog(null)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              onClick={() => resizeMutation.mutate()}
              disabled={readOnly || !resizeDisk || !resizeAmount.trim() || !!resizeProblem || !resizeDigest || !resizeCurrentBytes || resizeMutation.isPending}
            >
              {resizeMutation.isPending ? t('HypervisorPage.resizeDialog.resizing') : t('HypervisorPage.resizeDialog.resize')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Backup dialog ────────────────────────────────────────────────── */}
      <Dialog open={!!backupDialog} onOpenChange={(open) => { if (!open) setBackupDialog(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.backupDialog.title', { kind: guestKind(backupDialog?.vmType), vmid: backupDialog?.vmid })}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.backupDialog.description', { node: backupDialog?.node })}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); runBackupMutation.mutate(); }}>
          <div className="space-y-4">
            <div>
              <Label>{t('HypervisorPage.tableHeaders.storage')}</Label>
              <Input verbatim aria-label={t('HypervisorPage.tableHeaders.storage')} value={backupStorage} onChange={(e) => setBackupStorage(e.target.value)} placeholder="local" />
            </div>
            <div>
              <Label>{t('HypervisorPage.backup.mode')}</Label>
              <Select value={backupMode} onValueChange={setBackupMode}>
                <SelectTrigger aria-label={t('HypervisorPage.backup.mode')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="snapshot">{t('HypervisorPage.backupDialog.modeSnapshot')}</SelectItem>
                  <SelectItem value="suspend">{t('HypervisorPage.backupDialog.modeSuspend')}</SelectItem>
                  <SelectItem value="stop">{t('HypervisorPage.backupDialog.modeStop')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label>{t('HypervisorPage.backupDialog.compression')}</Label>
              <Select value={backupCompress} onValueChange={setBackupCompress}>
                <SelectTrigger aria-label={t('HypervisorPage.backupDialog.compression')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="zstd">ZSTD</SelectItem>
                  <SelectItem value="lzo">LZO</SelectItem>
                  <SelectItem value="gzip">GZIP</SelectItem>
                  <SelectItem value="none">{t('HypervisorPage.backupDialog.compressNone')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          {readOnlyNote}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setBackupDialog(null)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              type="submit"
              disabled={readOnly || !backupStorage || runBackupMutation.isPending}
            >
              {runBackupMutation.isPending ? t('HypervisorPage.backupDialog.starting') : t('HypervisorPage.backupDialog.startBackup')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Task log dialog ──────────────────────────────────────────────── */}
      <Dialog open={!!taskLogDialog} onOpenChange={(open) => { if (!open) setTaskLogDialog(null); }}>
        <DialogContent className="sm:max-w-2xl max-h-[80vh]">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.taskLogDialog.title')}</DialogTitle>
            <DialogDescription className="font-mono text-[10px] wrap-anywhere">
              {taskLogDialog?.upid}
            </DialogDescription>
          </DialogHeader>
          <div className="bg-muted rounded-md p-3 overflow-auto max-h-[50vh]">
            {taskLogError ? <p role="alert" className="text-sm text-destructive">{t('TaskStop.logUnavailable')}</p> : taskLogLoading ? <Skeleton className="h-32" /> :
             taskLogEntries.length === 0 ? <p className="text-xs text-muted-foreground">{t('HypervisorPage.taskLogDialog.empty')}</p> : (
              <pre className="text-xs font-mono whitespace-pre-wrap">
                {taskLogEntries.map((entry: any) => entry.t).join('\n')}
              </pre>
            )}
          </div>
          {!taskLogError && taskLogEntries.length >= TASK_LOG_PAGE * TASK_LOG_PAGES && (
            <p className="text-xs text-muted-foreground">{t('HypervisorPage.taskLogDialog.cut', { lines: taskLogEntries.length.toLocaleString(formatLocale()) })}</p>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setTaskLogDialog(null)}>{t('HypervisorPage.actions.close')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {haRuleDialog && (
        <HARuleDialog
          rule={haRuleDialog.rule}
          haResourceSids={haResources.map((r) => r.sid)}
          nodeNames={nodes.map((n) => n.node)}
          takenNames={haRules.map((r) => r.rule)}
          onClose={() => setHaRuleDialog(null)}
          onReview={(spec) => { setHaRuleDialog(null); setClusterOperation(spec); }}
        />
      )}
      {clusterOperation && <ClusterOperationDialog controllerId={controllerId} intent={clusterOperation}
        onClose={() => setClusterOperation(null)} onTracked={() => { answered({ id: controllerId }); }} />}

      {/* ── Create VM / Container dialog ────────────────────────────────── */}
      {createDialog && <CreateGuestDialog controllerId={controllerId} kind={createDialog}
        nodes={nodes.map((node) => node.node)} onClose={() => setCreateDialog(null)} />}

      {/* ── Add HA Resource dialog ──────────────────────────────────────── */}
      <Dialog open={haResDialog} onOpenChange={setHaResDialog}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.ha.addResource')}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.haResourceDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label>{t('HypervisorPage.haResourceDialog.serviceId')}</Label>
              <Input aria-label={t('HypervisorPage.haResourceDialog.serviceId')}
                value={haResSid}
                onChange={(e) => setHaResSid(e.target.value)}
                placeholder="vm:100"
              />
              <p className="text-xs text-muted-foreground mt-1">
                {t('HypervisorPage.haResourceDialog.sidHint')}
              </p>
            </div>
            {haGroupsError && !haRulesError && !haRulesLoading ? (
              // Proxmox VE 9 has no HA groups: a resource's placement comes from the HA rules that name it.
              <p className="text-xs text-muted-foreground">{t('HypervisorPage.haResourceDialog.rulesPlacement')}</p>
            ) : (
            <div>
              <Label>{t('HypervisorPage.haResourceDialog.haGroupOptional')}</Label>
              {haGroups.length > 0 ? (
                <Select
                  value={haResGroup || '__none__'}
                  onValueChange={(v) => setHaResGroup(v === '__none__' ? '' : v)}
                >
                  <SelectTrigger aria-label={t('HypervisorPage.haResourceDialog.haGroupOptional')}><SelectValue placeholder={t('HypervisorPage.haResourceDialog.noneAnyNode')} /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">{t('HypervisorPage.haResourceDialog.none')}</SelectItem>
                    {haGroups.map((g) => (
                      <SelectItem key={g.group} value={g.group}>{g.group}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <Input aria-label={t('HypervisorPage.haResourceDialog.haGroupOptional')}
                  value={haResGroup}
                  onChange={(e) => setHaResGroup(e.target.value)}
                  placeholder={t('HypervisorPage.haResourceDialog.emptyForNoGroup')}
                />
              )}
            </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setHaResDialog(false)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              onClick={() => { setHaResDialog(false); setClusterOperation({ action: 'ha.resource.create', target: haResSid, options: { sid: haResSid, group: haResGroup, state: 'started', max_restart: 1, max_relocate: 1, comment: '' } }); }}
              disabled={!haResSid}
            >
              {t('ClusterOperationDialog.review')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Add HA Group dialog ─────────────────────────────────────────── */}
      <Dialog open={haGrpDialog} onOpenChange={setHaGrpDialog}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.haGroupDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.haGroupDialog.description')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <Label>{t('HypervisorPage.haGroupDialog.groupName')}</Label>
              <Input verbatim aria-label={t('HypervisorPage.haGroupDialog.groupName')}
                value={haGrpName}
                onChange={(e) => setHaGrpName(e.target.value)}
                placeholder="production-nodes"
              />
            </div>
            <div>
              <Label>{t('HypervisorPage.ha.nodes')}</Label>
              <Input aria-label={t('HypervisorPage.ha.nodes')}
                value={haGrpNodes}
                onChange={(e) => setHaGrpNodes(e.target.value)}
                placeholder="node1:2,node2:1,node3:1"
              />
              <p className="text-xs text-muted-foreground mt-1">
                {t('HypervisorPage.haGroupDialog.nodesHint')}
              </p>
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <Checkbox
                checked={haGrpNofailback}
                onCheckedChange={(c) => setHaGrpNofailback(!!c)}
              />
              <span className="text-sm">{t('HypervisorPage.haGroupDialog.noFailback')}</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <Checkbox
                checked={haGrpRestricted}
                onCheckedChange={(c) => setHaGrpRestricted(!!c)}
              />
              <span className="text-sm">{t('HypervisorPage.haGroupDialog.restricted')}</span>
            </label>
            <div>
              <Label>{t('HypervisorPage.firewallDialog.commentOptional')}</Label>
              <Input aria-label={t('HypervisorPage.firewallDialog.commentOptional')}
                value={haGrpComment}
                onChange={(e) => setHaGrpComment(e.target.value)}
                placeholder={t('HypervisorPage.haGroupDialog.commentPlaceholder')}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setHaGrpDialog(false)}>{t('HypervisorPage.actions.cancel')}</Button>
            <Button
              onClick={() => { setHaGrpDialog(false); setClusterOperation({ action: 'ha.group.create', target: haGrpName.trim(), options: { group: haGrpName.trim(), nodes: haGrpNodes.replace(/\s+/g, ''), nofailback: haGrpNofailback, restricted: haGrpRestricted, comment: haGrpComment.trim() } }); }}
              disabled={isBlank(haGrpName) || isBlank(haGrpNodes)}
            >
              {t('ClusterOperationDialog.review')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Edit Config Dialog ─────────────────────────────────────────── */}
      <EditConfigDialog
        key={`${controllerId}:${editConfigVM?.vm_type}:${editConfigVM?.vmid}:${!!editConfigVM}`}
        onTracked={() => { answered({ id: controllerId }); }}
        open={!!editConfigVM}
        onClose={() => setEditConfigVM(null)}
        controllerId={controllerId}
        vm={editConfigVM}
      />

      {/* ── Backup Job Dialog ──────────────────────────────────────────── */}
      {taskStopTarget && <TaskStopDialog controllerId={controllerId} target={taskStopTarget}
        onClose={() => setTaskStopTarget(null)}
        onTracked={() => { if (answered({ id: controllerId })) setTaskStopTarget(null); queryClient.invalidateQueries({ queryKey: ['hypervisor', 'tasks'] }); }} />}

      <BackupJobDialog
        open={backupJobDialog || !!deleteBackupJob}
        onClose={() => { setBackupJobDialog(false); setEditBackupJob(null); setDeleteBackupJob(null); }}
        onTracked={() => {
          if (answered({ id: controllerId })) { setBackupJobDialog(false); setEditBackupJob(null); setDeleteBackupJob(null); }
          queryClient.invalidateQueries({ queryKey: ['hypervisor', 'backup'] });
        }}
        controllerId={controllerId}
        nodes={nodes}
        editJob={editBackupJob}
        deleteJob={deleteBackupJob}
      />

      {/* ── Upload Dialog ──────────────────────────────────────────────── */}
      <UploadDialog
        open={!!uploadDialog}
        onTracked={() => { if (answered({ id: controllerId })) setUploadDialog(null); }}
        onClose={() => setUploadDialog(null)}
        controllerId={controllerId}
        storage={uploadDialog?.storage || ''}
        contents={uploadDialog?.contents ?? []}
        node={uploadDialog?.node || ''}
      />

      {/* ── Restore from Backup Dialog ─────────────────────────────────── */}
      <Dialog open={!!restoreDialog} onOpenChange={(open) => { if (!open) closeRestore(); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('HypervisorPage.restoreDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('HypervisorPage.restoreDialog.description')}
            </DialogDescription>
          </DialogHeader>
          {restoreDialog && (
            <div className="space-y-4">
              <div>
                <Label className="text-xs text-muted-foreground">{t('HypervisorPage.restoreDialog.archive')}</Label>
                <p className="text-xs font-mono wrap-anywhere mt-1">{restoreDialog.archive}</p>
              </div>
              <div>
                <Label className="text-xs">{t('HypervisorPage.restoreDialog.vmidRequired')}</Label>
                <Input aria-label={t('HypervisorPage.restoreDialog.vmidRequired')}
                  type="number" min={100}
                  value={restoreVmid}
                  onChange={(e) => setRestoreVmid(e.target.value.replace(/\D/g, ''))}
                  placeholder="100"
                  className="h-8"
                  aria-describedby="restore-vmid-rule"
                />
                <p id="restore-vmid-rule" className="mt-1 text-xs text-muted-foreground">{t('HypervisorPage.restoreDialog.noOverwrite')}</p>
              </div>
              <div>
                <Label className="text-xs">{t('HypervisorPage.migrateDialog.targetNode')}</Label>
                <Select value={restoreNode} onValueChange={(value) => { setRestoreTargetNode(value); setRestoreTargetStorage(''); }}>
                  <SelectTrigger aria-label={t('HypervisorPage.migrateDialog.targetNode')} className="h-8">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {nodes.map((n) => (
                      <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label className="text-xs">{t('HypervisorPage.restoreDialog.targetStorage')}</Label>
                <Select
                  value={restoreTargetStorage || (restoreIsContainer ? '' : 'as-in-backup')}
                  onValueChange={(value) => setRestoreTargetStorage(value === 'as-in-backup' ? '' : value)}
                >
                  <SelectTrigger aria-label={t('HypervisorPage.restoreDialog.targetStorage')} className="h-8">
                    <SelectValue placeholder={t('HypervisorPage.restoreDialog.chooseStorage')} />
                  </SelectTrigger>
                  <SelectContent>
                    {!restoreIsContainer && <SelectItem value="as-in-backup">{t('HypervisorPage.restoreDialog.asInBackup')}</SelectItem>}
                    {restorePools.map((s) => (
                      <SelectItem key={s.storage} value={s.storage}>{s.storage}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FailedRead read={restoreStorageQuery} className="mt-2" />
              </div>
              <div className="flex items-center gap-4">
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={restoreStartAfter}
                    onCheckedChange={(v) => setRestoreStartAfter(!!v)}
                  />
                  {t('HypervisorPage.restoreDialog.startAfterRestore')}
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={restoreUniqueMac}
                    onCheckedChange={(v) => setRestoreUniqueMac(!!v)}
                  />
                  {t('HypervisorPage.restoreDialog.uniqueMac')}
                </label>
              </div>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={closeRestore}>
              {t('HypervisorPage.actions.cancel')}
            </Button>
            <Button
              onClick={() => restoreBackupMutation.mutate()}
              disabled={!restoreReady || restoreBackupMutation.isPending}
            >
              {restoreBackupMutation.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}
              {t('HypervisorPage.storage.restore')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* ── Guest Detail Drawer ──────────────────────────────────────── */}
      {detailVM && (
        <GuestDetailDrawer
          vm={detailVM}
          controllerId={controllerId}
          controllerName={controllerName}
          isOpen={!!detailVM}
          onClose={() => setDetailVM(null)}
          onAction={(params) => {
            handleVMAction(params);
          }}
        />
      )}

      {deleteTarget && <DeleteGuestDialog
        controllerId={controllerId}
        targets={[{ node: deleteTarget.node, vm_type: deleteTarget.vmType, vmid: deleteTarget.vmid }]}
        onClose={() => setDeleteTarget(null)}
      />}

      {/* ── Bulk Action Bar ────────────────────────────────────────────── */}
      {selectedTargets.length > 0 && (
        <BulkActionBar
          controllerId={controllerId}
          selectedTargets={selectedTargets}
          nodes={nodes}
          onClear={clearSelection}
        />
      )}

      {/* Page-wide destructive-confirm dialog. All
          node/task/backup-job/firewall-rule/HA/snapshot destructive
          actions request the typed confirmation through here.
          VMTable's per-row power confirms thread through the
          ``requestConfirm`` prop. */}
      <DestructiveConfirmDialog
        open={confirmState !== null}
        onOpenChange={(o) => !o && setConfirmState(null)}
        title={confirmState?.title ?? ''}
        description={confirmState?.description ?? ''}
        confirmationText={confirmState?.confirmationText ?? ''}
        confirmLabel={confirmState?.confirmLabel ?? 'Confirm'}
        onConfirm={confirmState?.onConfirm ?? (() => {})}
      />

    </div>
    </WindowScope.Provider>
  );
}

export default HypervisorPage;
