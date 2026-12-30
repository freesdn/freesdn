// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Enterprise · Device Lifecycle Manager
 *
 * Visualize and manage the device lifecycle state machine:
 * discovered → adopting → provisioning → managed → updating → offline → error → decommissioned
 */

import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { humanizeValue } from '@/lib/statusText';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/components/ui/confirm-dialog';
import { useSiteStore } from '@/stores/siteStore';
import {
  Workflow,
  ArrowRight,
  RefreshCw,
  Clock,
  CheckCircle2,
  AlertOctagon,
  WifiOff,
  Package,
  Eye,
  Trash2,
  Radar,
  ArrowUpCircle,
  Check,
  X as XIcon,
} from 'lucide-react';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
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
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { TypeBadge } from '@/components/ui/type-badge';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { SearchBar } from '@/components/ui/search-bar';
import { ListCapNote } from '@/components/ui/list-cap-note';
import { cn } from '@/lib/utils';
import { filledColumns } from '@/lib/filledColumns';
import { devicesApi, enterpriseApi, type LifecycleLogEntry } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { failureText } from '@/hooks/useBulkRun';
import { formatDateTime } from '@/lib/formatLocale';
import { useRememberedState } from '@/hooks/useRememberedState';

const LIFECYCLE_STATES = [
  'discovered', 'adopting', 'provisioning', 'managed',
  'updating', 'offline', 'error', 'decommissioned', 'ignored',
] as const;

const STATE_VARIANT: Record<string, StatusVariant> = {
  discovered: 'info',
  adopting: 'info',
  provisioning: 'syncing',
  managed: 'success',
  updating: 'updating',
  offline: 'neutral',
  error: 'error',
  decommissioned: 'disabled',
  ignored: 'disabled',
};

// State labels are localized at the render site. ``buildStateLabel`` maps a
// lifecycle-state slug to its translated label using the ``t`` function from
// the component (it cannot live at module scope because ``t`` is a hook value).
const buildStateLabel = (t: (key: string) => string): Record<string, string> => ({
  discovered: t('LifecyclePage.states.discovered'),
  adopting: t('LifecyclePage.states.adopting'),
  provisioning: t('LifecyclePage.states.provisioning'),
  managed: t('LifecyclePage.states.managed'),
  updating: t('LifecyclePage.states.updating'),
  offline: t('LifecyclePage.states.offline'),
  error: t('LifecyclePage.states.error'),
  decommissioned: t('LifecyclePage.states.decommissioned'),
  ignored: t('LifecyclePage.states.ignored'),
});

const STATE_ICON: Record<string, React.ElementType> = {
  discovered: Radar,
  adopting: Package,
  provisioning: ArrowUpCircle,
  managed: CheckCircle2,
  updating: RefreshCw,
  offline: WifiOff,
  error: AlertOctagon,
  decommissioned: Trash2,
  ignored: Eye,
};

// Mirror the backend FSM at ``models/enterprise.py:LIFECYCLE_TRANSITIONS``.
// Previously this table dropped 3 legal edges (offline→decommissioned,
// error→provisioning, adopting→discovered = "cancel"), so the UI hid
// transition buttons the backend would have happily accepted. Keep the
// two sides in lockstep; ideally future work exposes the FSM via
// `GET /enterprise/lifecycle/fsm` so we stop duplicating it.
const VALID_TRANSITIONS: Record<string, string[]> = {
  discovered:     ['adopting', 'ignored'],
  adopting:       ['provisioning', 'error', 'discovered'],
  provisioning:   ['managed', 'error'],
  managed:        ['updating', 'error', 'offline', 'provisioning', 'decommissioned'],
  updating:       ['managed', 'error'],
  offline:        ['managed', 'error', 'decommissioned'],
  error:          ['managed', 'provisioning', 'decommissioned'],
  decommissioned: [],
  ignored:        ['adopting'],
};

interface DeviceWithLifecycle {
  id: string;
  name: string;
  ip_address?: string;
  device_type?: string;
  lifecycle_state: string;
  lifecycle_changed_at: string | null;
  lifecycle_error: string | null;
  site_id?: string;
}

/** The most devices one read returns: the largest page GET /devices/ takes. */
const PAGE_LIMIT = 500;

export default function LifecyclePage() {
  const { t } = useTranslation('enterprise');
  const STATE_LABEL = useMemo(() => buildStateLabel(t), [t]);
  const [search, setSearch] = useState('');
  const [filterState, setFilterState] = useRememberedState<string>('filterState', 'all');
  // One device per dialog: with one for both, Cancel in Transition opened History.
  const [historyDevice, setHistoryDevice] = useState<DeviceWithLifecycle | null>(null);
  const [selectedDevice, setSelectedDevice] = useState<DeviceWithLifecycle | null>(null);
  const [selectedDevices, setSelectedDevices] = useState<DeviceWithLifecycle[]>([]);
  const [showTransition, setShowTransition] = useState(false);
  const [transitionTarget, setTransitionTarget] = useState('');
  const queryClient = useQueryClient();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  // The server's own rule for a transition (enterprise.py).
  const mayWrite = useMayWrite('device:write');
  const mayWriteAt = useMayWriteAt();

  const { data: deviceList, isLoading, error: failure, isLoadingError, isRefetchError, dataUpdatedAt, refetch } = useQuery({
    queryKey: ['devices', 'list', 'lifecycle', { siteId: selectedSiteId }],
    // The site in the header, and the largest page the API gives. An organization with
    // more devices is told so (``total``): the counts and the search cover the ones read.
    queryFn: () => devicesApi.getAll({
      ...(selectedSiteId ? { site_id: selectedSiteId } : {}),
      per_page: PAGE_LIMIT,
    }).then(r => {
      const d = r.data;
      const items = (Array.isArray(d) ? d : Array.isArray(d?.items) ? d.items : []) as DeviceWithLifecycle[];
      return { items, total: typeof d?.total === 'number' ? d.total : items.length };
    }),
  });
  const devices = deviceList?.items;

  const {
    data: history,
    isLoading: historyLoading,
    isError: historyFailed,
    refetch: refetchHistory,
  } = useQuery({
    queryKey: ['enterprise', 'lifecycle', 'history', historyDevice?.id, { siteId: selectedSiteId }],
    queryFn: () => enterpriseApi.getLifecycleHistory(historyDevice!.id).then(r => r.data),
    enabled: !!historyDevice,
  });

  const { toast } = useToast();
  const confirm = useConfirm();
  const transitionMutation = useMutation({
    mutationFn: ({ deviceId, toState }: { deviceId: string; toState: string }) =>
      enterpriseApi.transitionLifecycle(deviceId, { to_state: toState, trigger: 'user_action' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['devices'] });
      queryClient.invalidateQueries({ queryKey: ['enterprise', 'lifecycle'] });
      setShowTransition(false);
    },
    onError: (err) => {
      // Backend returns 422 on FSM violations (FE's VALID_TRANSITIONS
      // table can drift from backend ``LifecycleState`` enum). Without
      // this toast the user clicked Transition and saw nothing happen.
      const detail = getApiErrorMessage(err, t('LifecyclePage.errors.unknown'));
      toast({ variant: 'destructive', title: t('LifecyclePage.toast.transitionFailedTitle'), description: String(detail) });
    },
  });

  // The server refuses a device of a site this account only reads.
  const mayChangeChosen = selectedDevices.every((d) => mayWriteAt('device:write', d.site_id));

  // Bulk transition runner: drives every selected device to ``toState`` in
  // parallel and emits exactly ONE summary toast (applied / skipped / failed)
  // instead of N per-call destructive toasts. Devices whose current state has
  // no legal edge to ``toState`` are counted as skipped, never dispatched.
  const runBulkTransition = async (toState: string) => {
    const eligible = selectedDevices.filter((d) =>
      (VALID_TRANSITIONS[d.lifecycle_state] || []).includes(toState),
    );
    const skipped = selectedDevices.length - eligible.length;
    if (eligible.length === 0) {
      // Nothing was actionable for the current selection, say so honestly
      // rather than firing a no-op success.
      setSelectedDevices([]);
      toast({ title: t('LifecyclePage.bulkResult.skipped', { count: skipped }) });
      return;
    }
    // The state machine has no way out of ``decommissioned``: it is asked first, about the
    // devices it reaches, and the selection stays on Cancel.
    if (toState === 'decommissioned') {
      const ok = await confirm({
        title: t('LifecyclePage.confirmDecommission.title', { count: eligible.length }),
        description: t('LifecyclePage.confirmDecommission.description'),
        items: eligible.map((d) => d.name || t('LifecyclePage.unnamed')),
        confirmLabel: t('LifecyclePage.bulkActions.decommission'),
        destructive: true,
      });
      if (!ok) return;
    }
    setSelectedDevices([]);
    const results = await Promise.allSettled(
      eligible.map((d) =>
        enterpriseApi.transitionLifecycle(d.id, { to_state: toState, trigger: 'user_action' }),
      ),
    );
    queryClient.invalidateQueries({ queryKey: ['devices'] });
    queryClient.invalidateQueries({ queryKey: ['enterprise', 'lifecycle'] });
    const applied = results.filter((r) => r.status === 'fulfilled').length;
    const failed = results.filter((r) => r.status === 'rejected').length;
    const parts = [t('LifecyclePage.bulkResult.changed', { count: applied })];
    if (failed > 0) parts.push(t('LifecyclePage.bulkResult.failed', { count: failed }));
    if (skipped > 0) parts.push(t('LifecyclePage.bulkResult.skipped', { count: skipped }));
    toast({
      variant: failed > 0 ? 'destructive' : undefined,
      title: failed > 0 ? t('LifecyclePage.toast.transitionFailedTitle') : t('common:success'),
      // Which devices, and why: a count alone sends the reader back through the list.
      description: [parts.join(' · '), failureText(eligible, results, (d) => d.name || t('LifecyclePage.unnamed'))].filter(Boolean).join('\n'),
    });
  };

  const allDevices = useMemo(() => devices ?? [], [devices]);
  const filtered = useMemo(() => {
    return allDevices.filter(d => {
      if (filterState !== 'all' && d.lifecycle_state !== filterState) return false;
      if (search && !d.name?.toLowerCase().includes(search.toLowerCase()) && !d.ip_address?.includes(search)) return false;
      return true;
    });
  }, [allDevices, filterState, search]);

  const stateCounts = allDevices.reduce((acc, d) => {
    const s = d.lifecycle_state || 'discovered';
    acc[s] = (acc[s] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  const hasActiveFilters = search !== '' || filterState !== 'all';

  const columns: DataTableColumn<DeviceWithLifecycle>[] = [
    {
      id: 'name', header: t('LifecyclePage.columns.device'), accessorKey: 'name', sortable: true,
      cell: (r) => (
        <div>
          <span className="font-medium text-foreground">{r.name || t('LifecyclePage.unnamed')}</span>
          {r.ip_address && <p className="text-xs text-muted-foreground">{r.ip_address}</p>}
        </div>
      ),
    },
    {
      id: 'type', header: t('LifecyclePage.columns.type'), accessorKey: 'device_type',
      cell: (r) => r.device_type ? <TypeBadge type={r.device_type} /> : <span className="text-muted-foreground">-</span>,
    },
    {
      id: 'state', header: t('LifecyclePage.columns.lifecycleState'), accessorKey: 'lifecycle_state', sortable: true,
      cell: (r) => (
        <StatusBadge variant={STATE_VARIANT[r.lifecycle_state || 'discovered'] || 'neutral'}>
          {STATE_LABEL[r.lifecycle_state || 'discovered'] || r.lifecycle_state}
        </StatusBadge>
      ),
    },
    {
      id: 'changed', header: t('LifecyclePage.columns.lastChanged'), accessorKey: 'lifecycle_changed_at',
      cell: (r) => r.lifecycle_changed_at
        ? <span className="text-sm text-muted-foreground">{formatDateTime(new Date(r.lifecycle_changed_at))}</span>
        : <span className="text-muted-foreground">-</span>,
    },
    {
      id: 'error', header: t('LifecyclePage.columns.error'), accessorKey: 'lifecycle_error',
      cell: (r) => r.lifecycle_error
        ? <span title={r.lifecycle_error} className="block max-w-xs truncate text-sm text-destructive">{r.lifecycle_error}</span>
        : <span className="text-muted-foreground">-</span>,
    },
    {
      id: 'actions', header: '', sortable: false,
      cell: (r) => (
        <div className="flex items-center gap-1 justify-end">
          <Button variant="ghost" size="sm" aria-label={t('LifecyclePage.actions.historyNamed', { name: r.name || t('LifecyclePage.unnamed') })} onClick={() => setHistoryDevice(r)}>
            <Clock className="h-4 w-4 mr-1" /> {t('LifecyclePage.actions.history')}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label={t('LifecyclePage.actions.transitionNamed', { name: r.name || t('LifecyclePage.unnamed') })}
            onClick={() => { setSelectedDevice(r); setShowTransition(true); setTransitionTarget(''); }}
            disabled={!mayWriteAt('device:write', r.site_id) || VALID_TRANSITIONS[r.lifecycle_state || 'discovered']?.length === 0}
          >
            <ArrowRight className="h-4 w-4 mr-1" /> {t('LifecyclePage.actions.transition')}
          </Button>
        </div>
      ),
    },
  ];

  const historyColumns: DataTableColumn<LifecycleLogEntry>[] = [
    {
      id: 'time', header: t('LifecyclePage.historyColumns.time'), accessorKey: 'created_at', sortable: true,
      cell: (r) => <span className="text-sm">{formatDateTime(new Date(r.created_at))}</span>,
    },
    {
      id: 'transition', header: t('LifecyclePage.historyColumns.transition'),
      cell: (r) => (
        <div className="flex items-center gap-2">
          <StatusBadge variant={STATE_VARIANT[r.from_state] || 'neutral'}>{STATE_LABEL[r.from_state] || r.from_state}</StatusBadge>
          <ArrowRight className="h-3 w-3 text-muted-foreground" />
          <StatusBadge variant={STATE_VARIANT[r.to_state] || 'neutral'}>{STATE_LABEL[r.to_state] || r.to_state}</StatusBadge>
        </div>
      ),
    },
    {
      id: 'trigger', header: t('LifecyclePage.historyColumns.trigger'), accessorKey: 'trigger',
      cell: (r) => <TypeBadge type={r.trigger} label={t(`LifecyclePage.triggers.${r.trigger}`, { defaultValue: humanizeValue(r.trigger) })} />,
    },
    {
      id: 'details', header: t('LifecyclePage.historyColumns.details'),
      cell: (r) => r.details ? (
        // The reason of a failed adoption is in here: it was cut at 60 characters of JSON.
        <span className="block max-w-md whitespace-normal break-words text-xs text-muted-foreground">
          {Object.entries(r.details).map(([key, value]) => `${humanizeValue(key)}: ${typeof value === 'object' ? JSON.stringify(value) : String(value)}`).join(' · ')}
        </span>
      ) : <span className="text-muted-foreground">-</span>,
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader icon={Workflow} title={t('LifecyclePage.title')} description={t('LifecyclePage.description')} />
        <ErrorState error={failure} message={t('LifecyclePage.loadError')} onRetry={() => refetch()} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Workflow}
        title={t('LifecyclePage.title')}
        description={t('LifecyclePage.description')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      <ViewOnlyNote show={!mayWrite} />

      <StatsGrid
        columns={4}
        isLoading={isLoading}
        stats={[
          { title: t('LifecyclePage.stats.managed.title'), value: stateCounts.managed || 0, icon: CheckCircle2, variant: 'success', description: t('LifecyclePage.stats.managed.description') },
          { title: t('LifecyclePage.stats.discovered.title'), value: stateCounts.discovered || 0, icon: Radar, variant: 'default', description: t('LifecyclePage.stats.discovered.description') },
          { title: t('LifecyclePage.stats.offline.title'), value: stateCounts.offline || 0, icon: WifiOff, variant: 'default', description: t('LifecyclePage.stats.offline.description') },
          { title: t('LifecyclePage.stats.error.title'), value: stateCounts.error || 0, icon: AlertOctagon, variant: 'destructive', description: t('LifecyclePage.stats.error.description') },
        ]}
      />

      {/* FSM Diagram */}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm font-medium">{t('LifecyclePage.stateMachine')}</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-center gap-2">
            {LIFECYCLE_STATES.map((state, i) => {
              const Icon = STATE_ICON[state];
              const count = stateCounts[state] || 0;
              return (
                <div key={state} className="flex items-center gap-1">
                  {/* An arrow only where the change exists: not from Decommissioned, which is final. */}
                  {i > 0 && VALID_TRANSITIONS[LIFECYCLE_STATES[i - 1]]?.includes(state) && (
                    <ArrowRight className="h-3 w-3 text-muted-foreground mx-1" />
                  )}
                  <button
                    aria-pressed={filterState === state}
                    onClick={() => setFilterState(filterState === state ? 'all' : state)}
                    className={cn(
                      'flex items-center gap-1.5 px-3 py-1.5 rounded-full border text-xs font-medium transition-colors',
                      filterState === state ? 'border-primary bg-primary/10' : 'border-border hover:border-primary/30',
                    )}
                  >
                    <Icon className="h-3.5 w-3.5 text-muted-foreground" />
                    {STATE_LABEL[state]}
                    {count > 0 && <span className="ml-1 bg-muted px-1.5 py-0.5 rounded-full text-[10px]">{count}</span>}
                  </button>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      <ListCapNote shown={allDevices.length} total={deviceList?.total} />

      <PageToolbar>
        <SearchBar
          value={search}
          resultCount={filtered.length}
          onChange={setSearch}
          placeholder={t('LifecyclePage.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={filterState} onValueChange={setFilterState}>
          <SelectTrigger aria-label={t('common:filterLabels.state')} className="w-full sm:w-auto sm:min-w-[180px] sm:max-w-[280px]"><SelectValue placeholder={t('LifecyclePage.allStates')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('LifecyclePage.allStates')}</SelectItem>
            {LIFECYCLE_STATES.map(s => <SelectItem key={s} value={s}>{STATE_LABEL[s]}</SelectItem>)}
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button variant="ghost" size="sm" onClick={() => { setSearch(''); setFilterState('all'); }}>
            {t('LifecyclePage.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      <DataTable
        data={filtered} searchQuery={search}
        // The Error column shows only while some listed device has a lifecycle error.
        columns={filledColumns(filtered, columns, { error: (r) => r.lifecycle_error })}
        isLoading={isLoading}
        selectable={mayWrite}
        onSelectionChange={setSelectedDevices}
        selectedRows={selectedDevices}
        getRowLabel={(r) => r.name || t('LifecyclePage.unnamed')}
        searchable={false}
        getRowId={r => r.id}
        itemName={t('LifecyclePage.itemName.devices')}
      />

      <BulkActionsBar
        selectedCount={selectedDevices.length}
        itemName={t('LifecyclePage.itemName.device')}
        onClear={() => setSelectedDevices([])}
        actions={[
          {
            label: t('LifecyclePage.bulkActions.approve'),
            icon: Check,
            disabled: !mayChangeChosen,
            onClick: () => { void runBulkTransition('adopting'); },
          },
          {
            label: t('LifecyclePage.bulkActions.reject'),
            icon: XIcon,
            disabled: !mayChangeChosen,
            onClick: () => { void runBulkTransition('ignored'); },
          },
          {
            label: t('LifecyclePage.bulkActions.decommission'),
            icon: Trash2,
            variant: 'destructive',
            disabled: !mayChangeChosen,
            onClick: () => { void runBulkTransition('decommissioned'); },
          },
        ]}
      />

      {/* History Dialog */}
      <Dialog open={!!historyDevice} onOpenChange={open => { if (!open) setHistoryDevice(null); }}>
        <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('LifecyclePage.historyDialog.title', { name: historyDevice?.name })}</DialogTitle>
            <DialogDescription>{t('LifecyclePage.historyDialog.description')}</DialogDescription>
          </DialogHeader>
          <DataTable
            data={history ?? []}
            columns={historyColumns}
            isLoading={historyLoading}
            searchable={false}
            paginated
            getRowId={r => r.id}
            itemName={t('LifecyclePage.itemName.entries')}
            emptyState={historyFailed ? <ErrorState variant="compact" onRetry={() => void refetchHistory()} /> : undefined}
          />
        </DialogContent>
      </Dialog>

      {/* Transition Dialog */}
      <Dialog open={showTransition} onOpenChange={open => { if (!open) setShowTransition(false); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('LifecyclePage.transitionDialog.title')}</DialogTitle>
            <DialogDescription>
              {selectedDevice?.name} · {selectedDevice ? STATE_LABEL[selectedDevice.lifecycle_state] : ''}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            <div className="space-y-2">
              <Label>{t('LifecyclePage.transitionDialog.currentState')}</Label>
              <div>
                <StatusBadge variant={STATE_VARIANT[selectedDevice?.lifecycle_state ?? 'discovered'] || 'neutral'}>
                  {STATE_LABEL[selectedDevice?.lifecycle_state ?? 'discovered']}
                </StatusBadge>
              </div>
            </div>
            <div className="space-y-2">
              <Label>{t('LifecyclePage.transitionDialog.transitionTo')}</Label>
              <Select value={transitionTarget} onValueChange={setTransitionTarget}>
                <SelectTrigger aria-label={t('LifecyclePage.transitionDialog.transitionTo')}><SelectValue placeholder={t('LifecyclePage.transitionDialog.selectTarget')} /></SelectTrigger>
                <SelectContent>
                  {VALID_TRANSITIONS[selectedDevice?.lifecycle_state ?? 'discovered']?.map(s => (
                    <SelectItem key={s} value={s}>{STATE_LABEL[s] ?? s}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {transitionTarget === 'decommissioned' && (
              <p role="status" className="text-sm text-destructive">{t('LifecyclePage.transitionDialog.finalWarning')}</p>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowTransition(false)}>{t('LifecyclePage.actions.cancel')}</Button>
            <Button
              variant={transitionTarget === 'decommissioned' ? 'destructive' : 'default'}
              onClick={() => selectedDevice && transitionTarget && transitionMutation.mutate({ deviceId: selectedDevice.id, toState: transitionTarget })}
              disabled={!mayWrite || !transitionTarget || transitionMutation.isPending}
            >
              {transitionMutation.isPending
                ? t('LifecyclePage.actions.transitioning')
                : transitionTarget === 'decommissioned'
                  ? t('LifecyclePage.bulkActions.decommission')
                  : t('LifecyclePage.actions.transition')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
