// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - Storage Page
 *
 * Single-pane dashboard for storage appliances (TrueNAS).
 * Surfaces live ZFS pool health + capacity + redundancy + scrub, active
 * alerts, per-disk SMART temperature/status/errors, sharing services,
 * data-protection coverage, and snapshots (GET /controllers/{id}/storage),
 * and stages writes -- snapshot, dataset create, scrub, snapshot delete --
 * through the Pending Changes dual gate, WS-only (SCALE 25.04+).
 */

import { Fragment, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Trans, useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import type { TFunction } from 'i18next';
import {
  HardDrive,
  Plus,
  Database,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Server,
  Cpu,
  Clock,
  MemoryStick,
  Lock,
  Thermometer,
  ShieldCheck,
  ShieldAlert,
  Activity,
  Share2,
  Layers,
  Camera,
  Trash2,
  Play,
  Info,
  type LucideIcon,
} from 'lucide-react';
import { useMayWrite, usePageSite, useSiteAllows, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { StatsGrid } from '@/components/ui/stats-grid';
import { HealthRing } from '@/components/ui/health-ring';
import { MetricBar } from '@/components/ui/metric-bar';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { PageHeader } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { useSiteStore } from '@/stores/siteStore';
import { useAuthStore } from '@/stores/authStore';
import { controllersApi } from '@/lib/api';
import type { StorageInventory, StoragePool, StorageDisk, StorageDataset, StorageSnapshot } from '@/lib/api';
import { cn } from '@/lib/utils';
import { relativeTime } from '@/lib/relativeTime';
import { AddTrueNASDialog } from './AddTrueNASDialog';
import { candidateDisks } from './poolCreate';
import { applianceHealth, severeAlerts, wasRead } from './storageHealth';
import {
  SnapshotDatasetDialog,
  CreateDatasetDialog,
  CreatePoolDialog,
  ScrubPoolDialog,
  DeleteSnapshotDialog,
} from './StorageWriteActions';
import { PendingChangesBadge } from '@/components/gateways/PendingChangesBadge';
import { PendingChangesDrawer } from '@/components/gateways/PendingChangesDrawer';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { formatMeasure, formatPercent } from '@/lib/number';
import { formatDateTime } from '@/lib/formatLocale';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useKeptChoice } from '@/hooks/useKeptChoice';
import { useStillShown } from '@/hooks/useStillShown';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { everyController } from '@/lib/api/everyRow';
// ─── helpers ─────────────────────────────────────────────────────────────
/** A snapshot's creation time in the reader's locale; a value that is not a date (some pools report text) as is. */
function snapshotTime(value: string | null | undefined): string {
  if (!value) return '-';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : formatDateTime(d);
}

function formatBytes(n: number, decimals = 1): string {
  if (!n || n <= 0) return '0 B';
  return formatByteSize(n, { decimals, fixed: true, iec: true });
}

function formatUptime(t: TFunction, seconds: number): string {
  if (!seconds || seconds <= 0) return '-';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  if (d > 0) return t('time.uptimeDays', { d, h });
  const m = Math.floor((seconds % 3600) / 60);
  return h > 0 ? t('time.uptimeHours', { h, m }) : t('time.uptimeMinutes', { m });
}

function tempColor(t: number | null): string {
  if (t == null) return 'text-muted-foreground';
  if (t >= 55) return 'text-destructive font-semibold';
  if (t >= 45) return 'text-warning';
  return 'text-success';
}

/** HealthRing/MetricBar tone for a "fill %" where MORE used is WORSE. */
type Tone = 'success' | 'warning' | 'destructive' | 'info' | 'primary' | 'muted';
function fillTone(pct: number): Tone {
  if (pct >= 90) return 'destructive';
  if (pct >= 75) return 'warning';
  return 'success';
}

/** A ZFS state or TrueNAS alert level in words: the common ones, and those only TrueNAS has (a spare is AVAIL or INUSE). */
const zfsStatusText = (t: TFunction, status: string): string =>
  t(`zfsStatus.${status.toLowerCase()}`, { defaultValue: statusText(t, status) });

/** How a pool's weakest part is protected. A stripe had the same shield with a check mark as a RAIDZ2. */
function PoolRedundancy({ redundancy: { type, width } }: { redundancy: StoragePool['redundancy'] }) {
  const { t } = useTranslation('storage');
  if (type === 'STRIPE' || type === 'UNKNOWN') {
    return (
      <span className={cn('inline-flex items-center gap-1', type === 'STRIPE' && 'text-warning')}>
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
        {t(type === 'STRIPE' ? 'pool.noRedundancy' : 'pool.redundancyUnknown')}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1">
      <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
      {type === 'MIRROR' ? t('pool.mirror') : type}
      {width > 1 ? ` · ${t('pool.width', { width })}` : ''}
    </span>
  );
}

/** The last scan of a pool in words. A resilver (a disk being rebuilt) is no scrub: only part of the pool was read. */
function scanText(t: TFunction, scan: NonNullable<StoragePool['scrub']>): string {
  const state = scrubStateLabel(t, scan.state ?? '');
  const text = isResilver(scan) ? t('pool.resilverState', { state }) : t('pool.scrubState', { state });
  return scan.state === 'SCANNING' && scan.percentage != null ? `${text} · ${formatPercent(scan.percentage)}` : text;
}
const isResilver = (scan: StoragePool['scrub']) => (scan?.function ?? '').toUpperCase() === 'RESILVER';

/** TrueNAS reports scrub state as FINISHED, SCANNING or CANCELED; anything else is shown as sent. */
function scrubStateLabel(t: TFunction, state: string): string {
  const key = state.toUpperCase();
  if (key === 'FINISHED') return t('pool.scrubStates.finished');
  if (key === 'SCANNING') return t('pool.scrubStates.scanning');
  if (key === 'CANCELED' || key === 'CANCELLED') return t('pool.scrubStates.canceled');
  return state.toLowerCase();
}

const HEALTH_META: Record<string, { labelKey: string; cls: string; Icon: LucideIcon }> = {
  ok: { labelKey: 'health.ok', cls: 'text-success', Icon: CheckCircle2 },
  // Pools are fine, but nothing else was read (the older REST API).
  poolsOk: { labelKey: 'health.poolsOk', cls: 'text-success', Icon: CheckCircle2 },
  warning: { labelKey: 'health.warning', cls: 'text-warning', Icon: AlertTriangle },
  error: { labelKey: 'health.error', cls: 'text-destructive', Icon: XCircle },
};

const ALERT_META: Record<string, { cls: string; Icon: LucideIcon }> = {
  EMERGENCY: { cls: 'border-destructive/40 bg-destructive/10 text-destructive', Icon: XCircle },
  CRITICAL: { cls: 'border-destructive/40 bg-destructive/10 text-destructive', Icon: XCircle },
  ALERT: { cls: 'border-destructive/40 bg-destructive/10 text-destructive', Icon: XCircle },
  ERROR: { cls: 'border-destructive/40 bg-destructive/10 text-destructive', Icon: XCircle },
  WARNING: { cls: 'border-warning/40 bg-warning/10 text-warning', Icon: AlertTriangle },
  NOTICE: { cls: 'border-info/30 bg-info/10 text-info', Icon: AlertTriangle },
  INFO: { cls: 'border-border bg-muted/40 text-muted-foreground', Icon: AlertTriangle },
};

const SERVICE_LABELS: Record<string, string> = {
  cifs: 'SMB', nfs: 'NFS', iscsitarget: 'iSCSI', ssh: 'SSH', snmp: 'SNMP', ftp: 'FTP', webdav: 'WebDAV',
};
const SERVICE_ORDER = ['cifs', 'nfs', 'iscsitarget', 'ssh', 'snmp'];

interface ControllerListItem {
  id: string;
  site_id?: string;
  name: string;
  host: string;
  status?: string;
}

export default function StoragePage() {
  const { t } = useTranslation('storage');
  // The server's own rules: adding an appliance (controllers.py) and changing one (adapter_truenas_storage.py).
  const mayAdd = useMayWrite('controller:create');
  const mayWrite = useMayWrite('storage.write');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const [addOpen, setAddOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [pendingOpen, setPendingOpen] = useState(false);

  const {
    data: devicesResp,
    isLoading: devicesLoading,
    isError: devicesError,
    error: devicesFailure,
    dataUpdatedAt: devicesUpdatedAt,
    refetch: refetchDevices,
  } = useQuery({
    queryKey: ['controllers', 'storage', selectedSiteId],
    queryFn: () => everyController<ControllerListItem>(selectedSiteId ?? undefined, 'truenas'),
  });

  const devices: ControllerListItem[] = useMemo(() => devicesResp?.items ?? [], [devicesResp]);
  const activeId = useKeptChoice(devices.map((d) => d.id), selectedId) || null;
  const stillShown = useStillShown(activeId);
  usePageSite(devices.find((d) => d.id === activeId)?.site_id);

  const {
    data: inv,
    isLoading: invLoading,
    isFetching: invFetching,
    isError: invIsError,
    error: invError,
    dataUpdatedAt: invUpdatedAt,
    refetch: refetchInv,
  } = useQuery({
    queryKey: ['storage-inventory', activeId],
    queryFn: async () => (await controllersApi.getStorage(activeId!)).data,
    enabled: !!activeId,
    retry: false,
    refetchInterval: pollUntilFinal(30_000),
  });

  const invErrorDetail = getApiErrorMessage(invError, t('errors.unreachable'));

  return (
    <div className="space-y-6">
      <PageHeader
        // Beside its buttons the title broke inside the word on a tablet ("Almacenam-iento").
        className="sm:flex-col xl:flex-row"
        icon={HardDrive}
        title={t('header.title')}
        titleBadge={<CapabilityMaturityBadge capabilityId="storage" />}
        subtitle={t('header.subtitle')}
        actions={
          <div className="flex items-center gap-2">
            {activeId && (
              <PendingChangesBadge
                vendor="storage"
                gatewayId={activeId}
                open={pendingOpen}
                onOpenChange={setPendingOpen}
              />
            )}
            <Button disabled={!mayAdd} onClick={() => setAddOpen(true)}>
              <Plus className="h-4 w-4 mr-2" /> {t('actions.addTrueNAS')}
            </Button>
          </div>
        }
        onRefresh={() => {
          refetchDevices();
          if (activeId) refetchInv();
        }}
        refreshing={invFetching}
      />
      <ViewOnlyNote show={!mayAdd && !mayWrite} />
      {/* An account limited to sites may add one elsewhere and still change nothing on this one. */}
      {mayAdd && !mayWrite && <p className="text-sm text-muted-foreground">{t('writes.viewOnlyHere')}</p>}

      {devicesLoading ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-28 rounded-xl" />)}
        </div>
      ) : devicesError && devices.length === 0 ? (
        <ErrorState error={devicesFailure} message={t('errors.loadAppliances')} onRetry={() => refetchDevices()} />
      ) : devices.length === 0 ? (
        <EmptyState
          icon={HardDrive}
          title={t('empty.title')}
          description={t('empty.description')}
          action={mayAdd ? { label: t('actions.addTrueNAS'), onClick: () => setAddOpen(true) } : undefined}
        />
      ) : (
        <>
          {/* A failed refresh keeps the view: the write dialogs live in it, with what was typed. */}
          <StaleReadBanner show={devicesError} updatedAt={devicesUpdatedAt} onRetry={() => void refetchDevices()} />
          {devices.length > 1 && (
            <div className="flex flex-wrap gap-2">
              {devices.map((d) => (
                <button
                  aria-pressed={d.id === activeId}
                  key={d.id}
                  type="button"
                  onClick={() => setSelectedId(d.id)}
                  className={cn(
                    'flex items-center gap-2 rounded-lg border px-3.5 py-2 text-sm transition-colors',
                    d.id === activeId
                      ? 'border-primary bg-primary/10 text-primary font-medium shadow-sm'
                      : 'border-border hover:bg-accent',
                  )}
                >
                  <HardDrive className="h-4 w-4" />
                  <span>{d.name}</span>
                </button>
              ))}
            </div>
          )}

          {invLoading ? (
            <div className="space-y-6">
              <Skeleton className="h-36 rounded-xl" />
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-24 rounded-xl" />)}
              </div>
              <Skeleton className="h-48 rounded-xl" />
            </div>
          ) : invIsError && !inv ? (
            <ErrorState error={invError} message={invErrorDetail} onRetry={() => refetchInv()} />
          ) : inv ? (
            <>
              <StaleReadBanner show={invIsError} updatedAt={invUpdatedAt} onRetry={() => void refetchInv()} />
              {/* Keyed: a dialog that is open belongs to the appliance it was opened on. */}
              <StorageDashboard key={activeId} inv={inv} controllerId={activeId!}
                onStaged={() => { if (stillShown(activeId)) setPendingOpen(true); }} />
            </>
          ) : null}
        </>
      )}

      <AddTrueNASDialog open={addOpen} onOpenChange={setAddOpen} />
      {activeId && (
        <PendingChangesDrawer
          key={activeId}
          open={pendingOpen}
          onOpenChange={setPendingOpen}
          vendor="storage"
          gatewayId={activeId}
          gatewayName={devices.find((d) => d.id === activeId)?.name ?? t('header.title')}
          onApplied={() => {
            if (activeId) refetchInv();
          }}
        />
      )}
    </div>
  );
}

// ─── dashboard ─────────────────────────────────────────────────────────────
function StorageDashboard({
  inv,
  controllerId,
  onStaged,
}: {
  inv: StorageInventory;
  controllerId: string;
  onStaged: () => void;
}) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('storage');
  const overWs = inv.transport === 'ws';
  const alertsRead = wasRead(inv, 'alerts');
  // Why a part is not known: the older REST API has none of these, or the read failed.
  const notRead = t(overWs ? 'stats.readFailed' : 'stats.notRead');
  const overall = applianceHealth(inv);
  const health = HEALTH_META[overall === 'ok' && (!alertsRead || inv.health.status === 'unknown') ? 'poolsOk' : overall];

  // Writes are WS-only and need storage.write. The actions are disabled with
  // a reason rather than hidden, so an operator is not left wondering.
  const mayWriteRole = useAuthStore((s) => s.hasPermission('storage.write'));
  const mayWrite = useSiteAllows('write') && mayWriteRole;
  const canWrite = overWs && mayWrite;
  const writeDisabledReason = !mayWriteRole ? t('writes.needPermission') : !mayWrite ? t('writes.viewOnlyHere') : !overWs ? t('writes.needWs') : undefined;

  // One piece of dialog state; only one storage action is ever open at a time.
  const [snapshotTarget, setSnapshotTarget] = useState<StorageDataset | null>(null);
  const [createDatasetPool, setCreateDatasetPool] = useState<string | null>(null);
  const [scrubTarget, setScrubTarget] = useState<StoragePool | null>(null);
  const [deleteSnap, setDeleteSnap] = useState<StorageSnapshot | null>(null);
  const [createPoolOpen, setCreatePoolOpen] = useState(false);
  // Disks no pool on the page names (TrueNAS leaves its boot pool out, so the boot disks count; apply re-checks).
  const freeDisks = candidateDisks(inv.disks).length;
  const primaryPool = inv.pools[0]?.name ?? 'tank';

  const totalSize = inv.pools.reduce((a, p) => a + p.size, 0);
  const totalUsed = inv.pools.reduce((a, p) => a + p.allocated, 0);
  const usedPct = totalSize ? (totalUsed / totalSize) * 100 : 0;
  const healthyPools = inv.pools.filter((p) => p.healthy).length;
  const hottest = inv.disks.reduce<number | null>(
    (m, d) => (d.temperature_c != null && (m == null || d.temperature_c > m) ? d.temperature_c : m),
    null,
  );
  const rawTotal = inv.disks.reduce((a, d) => a + d.size, 0);
  const dp = inv.data_protection;
  // null: not read. Three parts, each of its own: one that failed does not hide the others.
  const tasks = [
    wasRead(inv, 'snapshot_tasks') ? dp.snapshot_tasks : null,
    wasRead(inv, 'replication') ? dp.replication : null,
    wasRead(inv, 'cloudsync') ? dp.cloudsync : null,
  ];
  const tasksKnown = tasks.filter((n): n is number => n != null);
  const dpTotal = tasksKnown.reduce((a, n) => a + n, 0);
  const allTasksRead = tasksKnown.length === tasks.length;
  const crit = severeAlerts(inv);
  const alertCount = inv.health.alert_count ?? inv.alerts.length;

  // ── uniform KPI row ───────────────────────────────────────────────────
  const stats = [
    {
      title: t('stats.pools'),
      value: inv.pools.length,
      icon: Database,
      variant: inv.pools.length === 0 ? ('default' as const) : healthyPools === inv.pools.length ? ('success' as const) : ('destructive' as const),
      description: inv.pools.length === 0 ? t('stats.poolsNone') : t('stats.poolsHealthy', { healthy: healthyPools, total: inv.pools.length }),
    },
    {
      title: t('stats.disks'),
      value: inv.disks.length,
      icon: hottest != null && hottest >= 55 ? Thermometer : HardDrive,
      variant:
        hottest != null && hottest >= 55 ? ('destructive' as const)
        : hottest != null && hottest >= 45 ? ('warning' as const)
        : hottest == null ? ('default' as const)
        : ('success' as const),
      description:
        hottest != null
          ? t('stats.disksHottest', { temp: hottest.toFixed(0), raw: formatBytes(rawTotal) })
          : t('stats.disksRaw', { raw: formatBytes(rawTotal) }),
    },
    // "None" only when all three were read: no task among two of three says nothing about the third.
    dpTotal === 0 && !allTasksRead ? {
      title: t('stats.dataProtection'), value: '-', icon: ShieldCheck, variant: 'default' as const, description: notRead,
    } : {
      title: t('stats.dataProtection'),
      value: dpTotal,
      icon: dpTotal > 0 ? ShieldCheck : ShieldAlert,
      variant: dpTotal === 0 ? ('warning' as const) : allTasksRead ? ('success' as const) : ('default' as const),
      description:
        dpTotal > 0
          ? t('stats.dataProtectionSummary', { snap: tasks[0] ?? '?', repl: tasks[1] ?? '?', cloud: tasks[2] ?? '?' })
          : t('stats.dataProtectionNone'),
    },
    !alertsRead ? {
      title: t('stats.alerts'), value: '-', icon: AlertTriangle, variant: 'default' as const, description: notRead,
    } : {
      title: t('stats.alerts'),
      value: alertCount,
      icon: crit > 0 ? XCircle : alertCount > 0 ? AlertTriangle : CheckCircle2,
      variant: crit > 0 ? ('destructive' as const) : alertCount > 0 ? ('warning' as const) : ('success' as const),
      description:
        crit > 0
          ? t('stats.alertsCritical', { n: crit })
          : alertCount > 0
            ? t('stats.alertsActive')
            : t('stats.alertsClear'),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Hero: capacity ring + appliance identity + system facts */}
      <Card className="overflow-hidden">
        <CardContent className="p-5 sm:p-6">
          <div className="flex flex-col gap-6 min-[87.5rem]:flex-row min-[87.5rem]:items-center min-[87.5rem]:justify-between">
            <div className="flex min-w-0 items-center gap-5">
              <HealthRing value={usedPct} tone={fillTone(usedPct)} size="lg" label={t('capacity.used')} />
              <div className="min-w-0 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 title={inv.system.hostname || inv.name} className="text-xl font-semibold tracking-tight truncate max-sm:whitespace-normal max-sm:break-words">
                    {inv.system.hostname || inv.name}
                  </h2>
                  {inv.system.version && (
                    <Badge variant="outline" className="text-xs font-normal">{inv.system.version}</Badge>
                  )}
                </div>
                <div className="text-sm text-muted-foreground truncate max-sm:whitespace-normal max-sm:break-words" title={[inv.host, inv.system.product].filter(Boolean).join(' · ')}>
                  {inv.host}
                  {inv.system.product ? ` · ${inv.system.product}` : ''}
                </div>
                <div className={cn('flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-medium', health.cls)}>
                  <health.Icon className="h-4 w-4" />
                  {t(health.labelKey)}
                  <span className="text-muted-foreground font-normal">
                    {/* No dot in between: the line can wrap here at any width, and it would start the second one. */}
                    {t('capacity.summary', {
                      used: formatBytes(totalUsed),
                      total: formatBytes(totalSize),
                      free: formatBytes(totalSize - totalUsed),
                    })}
                  </span>
                </div>
              </div>
            </div>

            <div className="grid min-w-0 grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-[repeat(4,minmax(0,auto))] sm:justify-between min-[87.5rem]:justify-normal">
              <Fact Icon={Cpu} label={t('facts.model')} value={inv.system.product || '-'} />
              <Fact Icon={MemoryStick} label={t('facts.memory')} value={formatBytes(inv.system.physmem)} />
              <Fact Icon={Clock} label={t('facts.uptime')} value={formatUptime(t, inv.system.uptime_seconds)} />
              <Fact Icon={Server} label={t('facts.timezone')} value={inv.system.timezone || '-'} />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Active alerts banner, the headline (e.g. a hot disk) */}
      {inv.alerts.length > 0 && (
        <div className="space-y-2">
          {inv.alerts.map((a, i) => {
            const meta = ALERT_META[a.level?.toUpperCase()] ?? ALERT_META.INFO;
            return (
              <div key={i} className={cn('flex items-start gap-3 rounded-lg border p-3 text-sm', meta.cls)}>
                <meta.Icon className="h-4 w-4 mt-0.5 shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold uppercase text-xs tracking-wide">{zfsStatusText(t, a.level)}</span>
                    {a.klass && <span className="text-xs">{a.klass}</span>}
                    {a.at_ms && <span title={formatDateTime(a.at_ms)} className="text-xs">· {relativeTime(a.at_ms) ?? ''}</span>}
                  </div>
                  <div className="break-words">{a.message}</div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Uniform KPI row */}
      <StatsGrid stats={stats} columns={4} />

      {/* Pools */}
      <Section
        icon={Database}
        title={t('sections.pools')}
        badge={`${inv.pools.length}`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={!canWrite || freeDisks === 0}
              title={writeDisabledReason ?? (freeDisks === 0 ? t('actions.noFreeDisks') : undefined)}
              onClick={() => setCreatePoolOpen(true)}
            >
              <HardDrive className="mr-2 h-4 w-4" /> {t('actions.newPool')}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={!canWrite || inv.pools.length === 0}
              title={writeDisabledReason ?? (inv.pools.length === 0 ? t('actions.noPoolYet') : undefined)}
              onClick={() => setCreateDatasetPool(primaryPool)}
            >
              <Layers className="mr-2 h-4 w-4" /> {t('actions.newDataset')}
            </Button>
          </div>
        }
      >
        {inv.pools.length === 0 && <p className="text-sm text-muted-foreground">{t('stats.poolsNoneYet')}</p>}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
          {inv.pools.map((p) => (
            <PoolCard
              key={p.name}
              pool={p}
              canWrite={canWrite}
              writeDisabledReason={writeDisabledReason}
              onScrub={() => setScrubTarget(p)}
              onNewDataset={() => setCreateDatasetPool(p.name)}
            />
          ))}
        </div>
      </Section>

      {/* Services */}
      <Section icon={Share2} title={t('sections.services')}>
        {!wasRead(inv, 'services') ? <p className="text-sm text-muted-foreground">{t(overWs ? 'services.readFailed' : 'services.notRead')}</p> : <div className="flex flex-wrap gap-2">
          {SERVICE_ORDER.map((svc) => {
            const found = inv.services.find((s) => s.service === svc);
            const running = found?.state === 'RUNNING';
            return (
              <div
                key={svc}
                className={cn(
                  'flex items-center gap-2 rounded-lg border px-3 py-1.5 text-sm',
                  running ? 'border-success/40 bg-success/10' : 'border-border bg-muted/30 text-muted-foreground',
                )}
              >
                <span className={cn('h-2 w-2 rounded-full', running ? 'bg-success' : 'bg-muted-foreground/40')} />
                <span className="font-medium">{SERVICE_LABELS[svc] ?? svc}</span>
                <span className="text-xs">{t(running ? 'services.running' : found ? 'services.stopped' : 'services.unknown')}</span>
              </div>
            );
          })}
        </div>}
      </Section>

      {/* Disks */}
      <Section
        icon={Thermometer}
        title={t('sections.disks')}
        badge={t('sections.disksBadge', { disks: inv.disks.length, raw: formatBytes(rawTotal) })}
      >
        <DataTable
          data={inv.disks}
          columns={diskColumns(t)}
          itemName={t('sections.disksItemName')}
          getRowId={(d) => d.name}
          searchable
          searchPlaceholder={t('disks.search')}
          paginated={inv.disks.length > 50}
          defaultPageSize={50}
        />
      </Section>

      {/* Datasets */}
      <Section
        icon={Layers}
        title={t('sections.datasets')}
        badge={`${inv.datasets.length}`}
      >
        <DataTable
          data={inv.datasets}
          columns={datasetColumnsWithActions(t, canWrite, writeDisabledReason, (d) => setSnapshotTarget(d))}
          getRowId={(d) => d.id}
          searchable
          searchPlaceholder={t('datasets.search')}
          paginated={inv.datasets.length > 25}
          emptyState={<div className="py-10 text-center text-sm text-muted-foreground">{t('datasets.empty')}</div>}
        />
      </Section>

      {/* Snapshots */}
      <Section
        icon={Camera}
        title={t('sections.snapshots')}
        badge={
          inv.snapshot_count > inv.snapshots.length
            ? t('sections.snapshotsBadgeOf', { shown: inv.snapshots.length, total: inv.snapshot_count })
            : `${inv.snapshot_count}`
        }
      >
        {inv.snapshot_count > inv.snapshots.length && (
          <div className="mb-3 flex items-center gap-2 rounded-lg border border-info/30 bg-info/10 px-3 py-2 text-xs text-info">
            <Info className="h-3.5 w-3.5 shrink-0" />
            {t('snapshots.truncated', { shown: inv.snapshots.length, total: inv.snapshot_count })}
          </div>
        )}
        <DataTable
          data={inv.snapshots}
          columns={snapshotColumns(t, canWrite, writeDisabledReason, (s) => setDeleteSnap(s))}
          getRowId={(sn) => sn.id}
          searchable
          searchPlaceholder={t('snapshots.search')}
          paginated={inv.snapshots.length > 25}
          emptyState={
            <div className="py-10 text-center text-sm text-muted-foreground">{t('snapshots.empty')}</div>
          }
        />
      </Section>

      {/* Write action dialogs: all stage, none touch the appliance directly */}
      <SnapshotDatasetDialog
        controllerId={controllerId}
        dataset={snapshotTarget}
        open={!!snapshotTarget}
        onOpenChange={(o) => !o && setSnapshotTarget(null)}
        onStaged={() => { setSnapshotTarget(null); onStaged(); }}
      />
      <CreatePoolDialog
        controllerId={controllerId}
        disks={inv.disks}
        open={createPoolOpen}
        onOpenChange={setCreatePoolOpen}
        onStaged={() => { setCreatePoolOpen(false); onStaged(); }}
      />
      <CreateDatasetDialog
        controllerId={controllerId}
        poolName={createDatasetPool ?? primaryPool}
        open={!!createDatasetPool}
        onOpenChange={(o) => !o && setCreateDatasetPool(null)}
        onStaged={() => { setCreateDatasetPool(null); onStaged(); }}
      />
      <ScrubPoolDialog
        controllerId={controllerId}
        pool={scrubTarget}
        open={!!scrubTarget}
        onOpenChange={(o) => !o && setScrubTarget(null)}
        onStaged={() => { setScrubTarget(null); onStaged(); }}
      />
      <DeleteSnapshotDialog
        controllerId={controllerId}
        snapshot={deleteSnap}
        open={!!deleteSnap}
        onOpenChange={(o) => !o && setDeleteSnap(null)}
        onStaged={() => { setDeleteSnap(null); onStaged(); }}
      />
    </div>
  );
}

// ─── columns ─────────────────────────────────────────────────────────────
const diskColumns = (t: TFunction): DataTableColumn<StorageDisk>[] => [
  {
    id: 'name',
    header: t('disks.device'),
    accessorFn: (d) => d.name,
    cell: (d) => <span className="font-mono text-xs">{d.name}</span>,
  },
  {
    id: 'type',
    header: t('disks.type'),
    cell: (d) => <Badge variant="outline" className="text-xs font-normal">{d.type || '-'}</Badge>,
  },
  {
    id: 'model',
    header: t('disks.model'),
    accessorFn: (d) => d.model,
    cell: (d) => <span className="block max-w-[220px] truncate" title={d.model}>{d.model || '-'}</span>,
  },
  {
    id: 'size',
    header: t('disks.size'),
    accessorFn: (d) => d.size,
    className: 'text-right tabular-nums',
    headerClassName: 'text-right',
    cell: (d) => formatBytes(d.size),
  },
  {
    id: 'temp',
    header: t('disks.temp'),
    accessorFn: (d) => d.temperature_c ?? -1,
    className: 'text-right tabular-nums',
    headerClassName: 'text-right',
    cell: (d) => (
      <span className={tempColor(d.temperature_c)}>
        {formatMeasure(d.temperature_c, '°C', 0)}
      </span>
    ),
  },
  {
    id: 'status',
    header: t('disks.status'),
    accessorFn: (d) => d.zfs_status ?? '',
    cell: (d) => {
      // The boot disks are in use, though no pool of the list names them. null: the appliance could not say.
      if (!d.zfs_status) {
        const use = d.unused === false ? t('disks.inUse') : d.unused === null ? '-' : t('disks.unassigned');
        return <span className="text-xs text-muted-foreground">{use}</span>;
      }
      // A spare is AVAIL while it waits and INUSE while it stands in for a failed disk.
      const tone = { ONLINE: 'text-success', AVAIL: 'text-muted-foreground', INUSE: 'text-warning' }[d.zfs_status.toUpperCase()] ?? 'text-destructive';
      return <span className={cn('text-xs font-medium', tone)}>{zfsStatusText(t, d.zfs_status)}</span>;
    },
  },
  {
    id: 'pool',
    header: t('disks.poolVdev'),
    accessorFn: (d) => d.pool ?? '',
    cell: (d) => (
      <span className="text-xs text-muted-foreground">
        {d.pool ? `${d.pool}${d.vdev_type ? ` · ${d.vdev_type}` : ''}` : '-'}
      </span>
    ),
  },
  {
    id: 'errors',
    header: t('disks.errors'),
    accessorFn: (d) => (d.read_errors ?? 0) + (d.write_errors ?? 0) + (d.checksum_errors ?? 0),
    className: 'text-right tabular-nums',
    headerClassName: 'text-right',
    cell: (d) => {
      const errs = (d.read_errors ?? 0) + (d.write_errors ?? 0) + (d.checksum_errors ?? 0);
      if (!d.pool) return <span className="text-muted-foreground">-</span>;
      return <span className={cn(errs > 0 ? 'text-destructive font-semibold' : 'text-muted-foreground')}>{errs}</span>;
    },
  },
];

const datasetColumns = (t: TFunction): DataTableColumn<StorageDataset>[] => [
  {
    id: 'id',
    header: t('datasets.dataset'),
    accessorFn: (d) => d.id,
    cell: (d) => <span className="font-mono text-xs">{d.id}</span>,
  },
  {
    id: 'type',
    header: t('datasets.type'),
    cell: (d) => <Badge variant="outline" className="text-xs font-normal">{d.type}</Badge>,
  },
  {
    id: 'used',
    header: t('datasets.used'),
    accessorFn: (d) => d.used_bytes,
    className: 'text-right tabular-nums whitespace-nowrap',
    headerClassName: 'text-right',
    cell: (d) => formatBytes(d.used_bytes),
  },
  {
    id: 'usage',
    header: t('datasets.usage'),
    sortable: false,
    className: 'w-[160px]',
    cell: (d) => {
      const total = d.used_bytes + d.available_bytes;
      const pct = total > 0 ? (d.used_bytes / total) * 100 : 0;
      return <MetricBar value={pct} thresholds={[75, 90]} variant="thin" showValue />;
    },
  },
  {
    id: 'available',
    header: t('datasets.available'),
    accessorFn: (d) => d.available_bytes,
    className: 'text-right tabular-nums',
    headerClassName: 'text-right',
    cell: (d) => formatBytes(d.available_bytes),
  },
  {
    id: 'flags',
    header: t('datasets.flags'),
    sortable: false,
    cell: (d) => (
      <div className="flex gap-1">
        {d.encrypted && <Badge variant="outline" className="text-xs font-normal">{t('datasets.encrypted')}</Badge>}
        {d.locked && <Badge variant="destructive" className="text-xs">{t('datasets.locked')}</Badge>}
        {!d.encrypted && !d.locked && <span className="text-xs text-muted-foreground">-</span>}
      </div>
    ),
  },
];

/** Datasets table with a trailing Snapshot action column. */
function datasetColumnsWithActions(
  t: TFunction,
  canWrite: boolean,
  disabledReason: string | undefined,
  onSnapshot: (d: StorageDataset) => void,
): DataTableColumn<StorageDataset>[] {
  return [
    ...datasetColumns(t),
    {
      id: 'actions',
      header: '',
      sortable: false,
      className: 'w-[120px] text-right',
      cell: (d) => (
        <Button
          size="sm"
          variant="ghost"
          disabled={!canWrite}
          title={disabledReason}
          aria-label={t('actions.rowAction', { action: t('datasets.snapshotAction'), name: d.id })}
          onClick={() => onSnapshot(d)}
        >
          <Camera className="mr-1.5 h-3.5 w-3.5" /> {t('datasets.snapshotAction')}
        </Button>
      ),
    },
  ];
}

/** Snapshots table with a trailing Delete action. */
function snapshotColumns(
  t: TFunction,
  canWrite: boolean,
  disabledReason: string | undefined,
  onDelete: (s: StorageSnapshot) => void,
): DataTableColumn<StorageSnapshot>[] {
  return [
    {
      id: 'id',
      header: t('snapshots.snapshot'),
      accessorFn: (sn) => sn.id,
      cell: (sn) => <span className="font-mono text-xs">{sn.id}</span>,
    },
    {
      id: 'dataset',
      header: t('snapshots.dataset'),
      accessorFn: (sn) => sn.dataset,
      cell: (sn) => <span className="font-mono text-xs text-muted-foreground">{sn.dataset}</span>,
    },
    {
      id: 'used',
      header: t('snapshots.used'),
      accessorFn: (sn) => sn.used_bytes,
      className: 'text-right tabular-nums whitespace-nowrap',
      headerClassName: 'text-right',
      cell: (sn) => (sn.used_bytes > 0 ? formatBytes(sn.used_bytes) : <span className="text-muted-foreground">-</span>),
    },
    {
      id: 'created',
      header: t('snapshots.created'),
      className: 'min-w-32',
      accessorFn: (sn) => sn.created_at ?? '',
      cell: (sn) => <span className="text-xs text-muted-foreground">{snapshotTime(sn.created_at)}</span>,
    },
    {
      id: 'actions',
      header: '',
      sortable: false,
      className: 'w-[110px] text-right',
      cell: (sn) => (
        <Button
          size="sm"
          variant="ghost"
          className="text-destructive hover:text-destructive hover:bg-destructive/10"
          disabled={!canWrite}
          title={disabledReason}
          aria-label={t('common:deleteNamed', { name: sn.id })}
          onClick={() => onDelete(sn)}
        >
          <Trash2 className="mr-1.5 h-3.5 w-3.5" /> {t('snapshots.deleteAction')}
        </Button>
      ),
    },
  ];
}

// ─── small building blocks ───────────────────────────────────────────────
function Fact({ Icon, label, value }: { Icon: LucideIcon; label: string; value: string }) {
  return (
    <div className="flex min-w-0 items-start gap-2.5">
      <Icon className="h-4 w-4 text-muted-foreground shrink-0 mt-0.5" />
      <div className="min-w-0">
        <div className="text-xs text-muted-foreground">{label}</div>
        <div className="text-sm font-medium truncate max-sm:whitespace-normal max-sm:break-words" title={value}>
          {/* A time zone breaks after the slash, not inside the city. */}
          {value.split('/').map((part, i) => <Fragment key={i}>{i > 0 && <>/<wbr /></>}{part}</Fragment>)}
        </div>
      </div>
    </div>
  );
}

function Section({
  icon: Icon,
  title,
  badge,
  action,
  children,
}: {
  icon: LucideIcon;
  title: string;
  badge?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Icon className="h-4 w-4 text-muted-foreground" />
          {title}
          {badge && (
            <span className="rounded-full bg-muted px-2 py-0.5 text-xs font-normal text-muted-foreground">{badge}</span>
          )}
        </h3>
        {action}
      </div>
      {children}
    </div>
  );
}

function PoolCard({
  pool: p,
  canWrite,
  writeDisabledReason,
  onScrub,
  onNewDataset,
}: {
  pool: StoragePool;
  canWrite: boolean;
  writeDisabledReason?: string;
  onScrub: () => void;
  onNewDataset: () => void;
}) {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('storage');
  const scrub = p.scrub;
  const scrubClean = scrub && (scrub.errors ?? 0) === 0 && scrub.state === 'FINISHED';
  const scanning = scrub?.state === 'SCANNING';
  const rebuilding = scanning && isResilver(scrub);
  const scrubbing = scanning && !rebuilding;
  return (
    <Card className="h-full transition-shadow hover:shadow-md">
      <CardContent noOffset className="p-4 flex h-full flex-col gap-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Database className="h-4 w-4 text-muted-foreground shrink-0" />
            <span title={p.name} className="font-semibold truncate">{p.name}</span>
            {!p.is_decrypted && <Lock className="h-3.5 w-3.5 text-warning shrink-0" />}
          </div>
          <Badge variant={p.healthy ? 'success' : 'destructive'}>{zfsStatusText(t, p.status)}</Badge>
        </div>

        <div className="flex items-center gap-4">
          <HealthRing value={p.usage_percent} tone={fillTone(p.usage_percent)} size="md" label={t('capacity.used')} />
          <div className="min-w-0 flex-1 space-y-2">
            <div className="text-xs text-muted-foreground">
              <Trans
                i18nKey="pool.usedFree"
                t={t}
                values={{ used: formatBytes(p.allocated), free: formatBytes(p.free) }}
                components={{ strong: <span className="text-foreground font-medium" /> }}
              />
              <div className="text-muted-foreground">{t('pool.ofTotal', { total: formatBytes(p.size) })}</div>
            </div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              <PoolRedundancy redundancy={p.redundancy} />
              {p.fragmentation && <span>{t('pool.fragmentation', { value: p.fragmentation })}</span>}
            </div>
          </div>
        </div>

        <div className="mt-auto flex items-center gap-1.5 border-t pt-2.5 text-xs">
          <Activity className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          {scrub && scrub.state ? (
            <span className={scrubClean ? 'text-success' : 'text-warning'}>
              {scanText(t, scrub)}
              {scrub.finished_at_ms ? ` ${relativeTime(scrub.finished_at_ms) ?? ''}` : ''}
              {scrub.errors != null ? ` · ${t('pool.scrubErrors', { count: scrub.errors })}` : ''}
            </span>
          ) : (
            <span className="text-muted-foreground">{t('pool.noScrub')}</span>
          )}
        </div>

        <div className="flex items-center gap-2 pt-0.5">
          <Button
            size="sm"
            variant="outline"
            className="flex-1"
            disabled={!canWrite || scanning}
            title={!canWrite ? writeDisabledReason : rebuilding ? t('pool.resilverRunning') : scrubbing ? t('pool.scrubRunning') : undefined}
            aria-label={t('actions.rowAction', { action: scrubbing ? t('pool.scrubbing') : t('pool.scrub'), name: p.name })}
            onClick={onScrub}
          >
            <Play className="mr-1.5 h-3.5 w-3.5" /> {scrubbing ? t('pool.scrubbing') : t('pool.scrub')}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={!canWrite}
            title={writeDisabledReason}
            aria-label={t('actions.rowAction', { action: t('pool.dataset'), name: p.name })}
            onClick={onNewDataset}
          >
            <Layers className="mr-1.5 h-3.5 w-3.5" /> {t('pool.dataset')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
