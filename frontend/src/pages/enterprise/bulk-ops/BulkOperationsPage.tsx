// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN Enterprise · Bulk Operations
 *
 * Create, monitor, and manage bulk operations (push_config, reboot, firmware_update)
 * with staged rollout support, progress tracking, and failure threshold.
 */

import { useCallback, useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  PlayCircle,
  Plus,
  StopCircle,
  CheckCircle2,
  AlertOctagon,
  Loader2,
  ListChecks,
} from 'lucide-react';
import { useMayWrite, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import { Progress } from '@/components/ui/progress';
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
import { Switch } from '@/components/ui/switch';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { StatusBadge, type StatusVariant } from '@/components/ui/status-indicator';
import { TypeBadge } from '@/components/ui/type-badge';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { SearchBar } from '@/components/ui/search-bar';
import { enterpriseApi, type BulkOperation } from '@/lib/api';
import { useToast } from '@/hooks/use-toast';
import { getApiErrorMessage } from '@/lib/api/errors';
import { failureText } from '@/hooks/useBulkRun';
import { formatDateTime } from '@/lib/formatLocale';
import { useRememberedState } from '@/hooks/useRememberedState';
import { humanizeValue, statusText } from '@/lib/statusText';
import { jsonProblem, pasteOverEmpty, readJson } from '@/lib/jsonText';
import { DevicePicker } from '../components/DevicePicker';
import { RecordsOnlyNote } from '../components/RecordsOnlyNote';
import { ScopeTargetSelect } from '../components/ScopeTargetSelect';

// Map bulk-op status → canonical StatusBadge variant
const STATUS_VARIANT: Record<string, StatusVariant> = {
  pending: 'pending',
  running: 'syncing',
  paused: 'warning',
  completed: 'success',
  failed: 'error',
  cancelled: 'neutral',
  rolling_back: 'warning',
  rolled_back: 'warning',
};

// Builds the localized status-label map. Status keys mirror the backend
// enum values; only the human-readable labels are translated.
const buildStatusLabel = (t: (key: string) => string): Record<string, string> => ({
  pending: t('BulkOperationsPage.status.pending'),
  running: t('BulkOperationsPage.status.running'),
  paused: t('BulkOperationsPage.status.paused'),
  completed: t('BulkOperationsPage.status.completed'),
  failed: t('BulkOperationsPage.status.failed'),
  cancelled: t('BulkOperationsPage.status.cancelled'),
  rolling_back: t('BulkOperationsPage.status.rollingBack'),
  rolled_back: t('BulkOperationsPage.status.rolledBack'),
});

/** The states a job reaches (tasks/bulk_operations.py): nothing pauses a job or rolls one back. */
const JOB_STATUSES = ['pending', 'running', 'completed', 'failed', 'cancelled'];

/** The most jobs one read returns. */
const JOB_LIMIT = 200;

/** The most devices one job takes. */
const DEVICE_LIMIT = 500;

/**
 * The stage of a job, from 1; null before it starts. A server before 27.01 counts from 0 (and says 0 for a job without
 * stages), a later one from 1. No answer says which, but a job that has started in stage 0 is only possible on the older
 * one. TODO after 27.01: read `current_stage` as it is.
 */
function jobStage(job: BulkOperation, jobs: BulkOperation[]): number | null {
  const fromZero = [job, ...jobs].some((j) => j.started_at && j.current_stage === 0);
  if (job.current_stage === 0) return null;
  return fromZero ? job.current_stage + 1 : job.current_stage;
}

export default function BulkOperationsPage() {
  const { t } = useTranslation('enterprise');
  const operationLabel = useCallback((operation: string): string =>
    t(`BulkOperationsPage.operations.${operation.replace(/_(\w)/g, (_m: string, c: string) => c.toUpperCase())}`, {
      defaultValue: humanizeValue(operation),
    }), [t]);
  const { toast } = useToast();
  const STATUS_LABEL = useMemo(() => buildStatusLabel(t), [t]);
  const [showCreate, setShowCreate] = useState(false);
  const [storedStatus, setFilterStatus] = useRememberedState<string>('filterStatus', 'all');
  const filterStatus = JOB_STATUSES.includes(storedStatus) ? storedStatus : 'all';
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedOps, setSelectedOps] = useState<BulkOperation[]>([]);
  const [selectedJob, setSelectedJob] = useState<BulkOperation | null>(null);
  const queryClient = useQueryClient();
  // One permission per operation, to start and to cancel it (enterprise.py BULK_OPERATION_PERMISSIONS).
  const mayRun: Record<string, boolean> = {
    push_config: useMayWrite('config:push'),
    reboot: useMayWrite('device:reboot'),
    firmware_update: useMayWrite('firmware:upgrade'),
  };
  const mayRunAny = Object.values(mayRun).some(Boolean);
  const mayCancel = (op: BulkOperation) => mayRun[op.operation] ?? mayRunAny;
  // Bulk-ops live at the org level; per-site filtering happens via the
  // create form's ``target.scope_id`` instead. Keeping the import as a
  // default-import for ``useSiteStore`` would trigger an unused-symbol
  // lint, so we drop it entirely.

  // Form state
  const [form, setForm] = useState({
    operation: 'push_config',
    scope: 'site',
    scope_id: '',
    device_type: '',
    tag: '',
    device_ids: [] as string[],
    config: '{}',
    strategy: 'immediate',
    stages: '[\n  { "percent": 10, "wait_minutes": 15 },\n  { "percent": 50, "wait_minutes": 30 },\n  { "percent": 100, "wait_minutes": 0 }\n]',
    failure_threshold: 5,
    rollback_on_failure: true,
    confirm_firmware: false,
  });

  // Bulk operations are organization-scoped (the backend has no site
  // filter on the list endpoint); keeping ``siteId`` in the queryKey
  // was misleading, it split the cache per site but the data was
  // identical. Removed so what the user sees matches what the cache
  // holds.
  const { data: operations, isLoading, error: readFailure, isLoadingError, isRefetchError, dataUpdatedAt, refetch } = useQuery({
    queryKey: ['enterprise', 'bulk-operations', filterStatus],
    queryFn: () => enterpriseApi.listBulkOperations({
      limit: JOB_LIMIT,
      ...(filterStatus !== 'all' ? { status: filterStatus } : {}),
    }).then(r => r.data),
    refetchInterval: 5000,
  });

  // The cards count every job, whatever the table shows (one read while nothing is filtered: same key).
  const everyJob = useQuery({
    queryKey: ['enterprise', 'bulk-operations', 'all'],
    queryFn: () => enterpriseApi.listBulkOperations({ limit: JOB_LIMIT }).then(r => r.data),
    refetchInterval: 5000,
  });

  const errToast = (title: string) => (err: unknown) => {
    const detail = getApiErrorMessage(err, t('BulkOperationsPage.toasts.unknownError'));
    toast({ variant: 'destructive', title, description: String(detail) });
  };

  const createMutation = useMutation({
    mutationFn: (data: Parameters<typeof enterpriseApi.createBulkOperation>[0]) =>
      enterpriseApi.createBulkOperation(data),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['enterprise', 'bulk-operations'] });
      setShowCreate(false);
      // Never carry a firmware confirmation into the next job. The dialog
      // closes but the form state survives, so without this the next bulk op
      // opens with the fleet-flash box already ticked.
      setForm(p => ({ ...p, confirm_firmware: false }));
      toast({
        title: t('BulkOperationsPage.toasts.queued.title'),
        description: t('BulkOperationsPage.toasts.queued.description', {
          operation: operationLabel(res.data.operation),
        }),
      });
    },
    onError: errToast(t('BulkOperationsPage.toasts.createFailed')),
  });

  const cancelMutation = useMutation({
    mutationFn: (jobId: string) => enterpriseApi.cancelBulkOperation(jobId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['enterprise', 'bulk-operations'] });
      toast({ title: t('BulkOperationsPage.toasts.cancelRequested') });
    },
    onError: errToast(t('BulkOperationsPage.toasts.cancelFailed')),
  });

  // Fetch full job detail (including error_message + timestamps) when
  // the row dialog is open. List rows used to *be* the detail source,
  // which left the existing GET endpoint orphaned and hid error_message.
  const { data: jobDetail, isError: detailFailed, error: detailFailure, dataUpdatedAt: detailReadAt, refetch: refetchDetail } = useQuery({
    queryKey: ['enterprise', 'bulk-operations', 'detail', selectedJob?.job_id],
    queryFn: () => enterpriseApi.getBulkOperation(selectedJob!.job_id).then(r => r.data),
    enabled: !!selectedJob?.job_id,
    refetchInterval: selectedJob && (selectedJob.status === 'pending' || selectedJob.status === 'running') ? 3000 : false,
  });

  const hasTarget =
    form.scope === 'tag'
      ? form.tag.trim() !== ''
      : form.scope === 'device_list'
        ? form.device_ids.length > 0
        : form.scope_id !== '';

  // The server takes only switches and access points when a reboot or a firmware update names a site, a group or a tag:
  // a firewall or a server is taken only when it is picked itself.
  const takenTogether = form.operation !== 'push_config' && form.scope !== 'device_list';
  const deviceType = takenTogether && form.device_type === 'router' ? '' : form.device_type;

  const configProblem = form.operation === 'push_config' ? jsonProblem(form.config, 'object') : undefined;
  const stagesProblem = form.strategy === 'staged' ? jsonProblem(form.stages, 'list') : undefined;

  function openCreate() {
    // Open on an operation this account may run.
    setForm((p) => (mayRun[p.operation] ? p : { ...p, operation: Object.keys(mayRun).find((o) => mayRun[o]) ?? p.operation }));
    setShowCreate(true);
  }

  function handleCreate() {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let config: Record<string, any> | undefined;
    let stages: Array<{ percent: number; wait_minutes?: number }> | undefined;
    if (configProblem || stagesProblem) return;
    if (form.operation === 'push_config') config = readJson(form.config);
    if (form.strategy === 'staged') stages = readJson(form.stages);

    createMutation.mutate({
      operation: form.operation,
      // the backend requires explicit confirmation for an
      // irreversible fleet flash. Sent only for the operation that needs it.
      confirm: form.operation === 'firmware_update' ? form.confirm_firmware : undefined,
      target: {
        scope: form.scope,
        // Only what the scope reads: a choice left from another scope stays out.
        scope_id: form.scope === 'site' || form.scope === 'device_group' ? form.scope_id : undefined,
        device_type: deviceType || undefined,
        tag: form.scope === 'tag' ? form.tag.trim() : undefined,
        device_ids: form.scope === 'device_list' ? form.device_ids : undefined,
      },
      config,
      rollout: {
        strategy: form.strategy,
        stages,
        failure_threshold_percent: form.failure_threshold,
        rollback_on_failure: form.rollback_on_failure,
      },
    });
  }

  const allOps = useMemo(() => operations ?? [], [operations]);
  const filteredOps = useMemo(() => {
    if (!searchQuery) return allOps;
    const q = searchQuery.toLowerCase();
    return allOps.filter(
      (o) =>
        o.job_id.toLowerCase().includes(q) ||
        o.operation.toLowerCase().includes(q) ||
        operationLabel(o.operation).toLowerCase().includes(q) ||
        o.status.toLowerCase().includes(q) ||
        (STATUS_LABEL[o.status] ?? '').toLowerCase().includes(q),
    );
  }, [allOps, searchQuery, operationLabel, STATUS_LABEL]);

  const countedOps = everyJob.data ?? [];
  const statusCounts = countedOps.reduce((acc, op) => {
    acc[op.status] = (acc[op.status] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  const hasActiveFilters = searchQuery !== '' || filterStatus !== 'all';

  const jobName = (job: BulkOperation) => `${operationLabel(job.operation)} ${job.job_id.slice(0, 8)}`;

  const columns: DataTableColumn<BulkOperation>[] = [
    {
      id: 'job_id', header: t('BulkOperationsPage.columns.jobId'), accessorKey: 'job_id',
      cell: (r) => <span className="font-mono text-xs" title={r.job_id}>{r.job_id.slice(0, 8)}…</span>,
    },
    {
      id: 'operation', phoneLead: true, header: t('BulkOperationsPage.columns.operation'), accessorKey: 'operation', sortable: true,
      cell: (r) => (
        <TypeBadge type={r.operation}>{operationLabel(r.operation)}</TypeBadge>
      ),
    },
    {
      id: 'status', phoneLead: true, header: t('BulkOperationsPage.columns.status'), accessorKey: 'status', sortable: true,
      cell: (r) => (
        <StatusBadge variant={STATUS_VARIANT[r.status] || 'neutral'}>
          {STATUS_LABEL[r.status] || r.status}
        </StatusBadge>
      ),
    },
    {
      id: 'progress', header: t('BulkOperationsPage.columns.progress'),
      cell: (r) => {
        const pct = r.devices_total > 0 ? Math.round((r.devices_completed / r.devices_total) * 100) : 0;
        return (
          <div className="flex items-center gap-3 min-w-[180px]">
            <Progress value={pct} className="flex-1" aria-label={t('BulkOperationsPage.columns.progress')} />
            <span className="text-xs text-muted-foreground whitespace-nowrap">
              {r.devices_completed}/{r.devices_total}
              {r.devices_failed > 0 && <span className="text-destructive ml-1">({t('BulkOperationsPage.table.failedCount', { count: r.devices_failed })})</span>}
            </span>
          </div>
        );
      },
    },
    {
      id: 'stage', header: t('BulkOperationsPage.columns.stage'), accessorKey: 'current_stage',
      cell: (r) => {
        const stage = jobStage(r, countedOps);
        return stage ? <span className="text-sm">{t('BulkOperationsPage.table.stage', { stage })}</span> : <span className="text-muted-foreground">-</span>;
      },
    },
    {
      id: 'created', header: t('BulkOperationsPage.columns.created'), accessorKey: 'created_at', sortable: true, className: 'min-w-32',
      cell: (r) => <span className="text-sm text-muted-foreground">{formatDateTime(new Date(r.created_at))}</span>,
    },
    {
      id: 'actions', header: '', sortable: false,
      cell: (r) => (
        <div className="flex items-center gap-1 justify-end">
          <Button variant="ghost" size="sm" aria-label={t('BulkOperationsPage.actions.named', { action: t('BulkOperationsPage.actions.details'), name: jobName(r) })} onClick={() => setSelectedJob(r)}>{t('BulkOperationsPage.actions.details')}</Button>
          {(r.status === 'pending' || r.status === 'running') && (
            <Button disabled={!mayCancel(r) || cancelMutation.isPending} variant="ghost" size="sm" className="text-destructive" aria-label={t('BulkOperationsPage.actions.named', { action: t('BulkOperationsPage.actions.cancel'), name: jobName(r) })} onClick={() => cancelMutation.mutate(r.job_id)}>
              <StopCircle className="h-4 w-4 mr-1" /> {t('BulkOperationsPage.actions.cancel')}
            </Button>
          )}
        </div>
      ),
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader icon={PlayCircle} title={t('BulkOperationsPage.title')} description={t('BulkOperationsPage.description')} />
        <ErrorState error={readFailure} message={t('BulkOperationsPage.errorState.message')} onRetry={() => refetch()} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={PlayCircle}
        title={t('BulkOperationsPage.title')}
        description={t('BulkOperationsPage.description')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        primaryAction={{ label: t('BulkOperationsPage.actions.newOperation'), icon: Plus, onClick: openCreate, disabled: !mayRunAny }}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      <ViewOnlyNote show={!mayRunAny} />

      <StatsGrid
        columns={4}
        isLoading={everyJob.isLoading}
        unavailable={everyJob.isError && !everyJob.data}
        stats={[
          { title: t('BulkOperationsPage.stats.totalJobs.title'), value: countedOps.length, icon: ListChecks, variant: 'default', description: countedOps.length >= JOB_LIMIT ? t('BulkOperationsPage.stats.totalJobs.newest', { count: JOB_LIMIT }) : t('BulkOperationsPage.stats.totalJobs.description') },
          { title: t('BulkOperationsPage.stats.running.title'), value: statusCounts.running || 0, icon: Loader2, variant: 'default', description: t('BulkOperationsPage.stats.running.description') },
          { title: t('BulkOperationsPage.stats.completed.title'), value: statusCounts.completed || 0, icon: CheckCircle2, variant: 'success', description: t('BulkOperationsPage.stats.completed.description') },
          { title: t('BulkOperationsPage.stats.failed.title'), value: (statusCounts.failed || 0) + (statusCounts.rolled_back || 0), icon: AlertOctagon, variant: 'destructive', description: t('BulkOperationsPage.stats.failed.description') },
        ]}
      />

      <PageToolbar>
        <SearchBar
          value={searchQuery}
          resultCount={filteredOps.length}
          onChange={setSearchQuery}
          placeholder={t('BulkOperationsPage.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={filterStatus} onValueChange={setFilterStatus}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[180px] sm:max-w-[280px]"><SelectValue placeholder={t('BulkOperationsPage.filters.allStatuses')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('BulkOperationsPage.filters.allStatuses')}</SelectItem>
            {JOB_STATUSES.map((k) => <SelectItem key={k} value={k}>{STATUS_LABEL[k]}</SelectItem>)}
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button variant="ghost" size="sm" onClick={() => { setSearchQuery(''); setFilterStatus('all'); }}>
            {t('BulkOperationsPage.filters.clear')}
          </Button>
        )}
      </PageToolbar>

      <DataTable
        data={filteredOps} searchQuery={searchQuery}
        columns={columns}
        isLoading={isLoading}
        selectable={mayRunAny}
        onSelectionChange={setSelectedOps}
        selectedRows={selectedOps}
        getRowLabel={jobName}
        searchable={false}
        getRowId={(r) => r.job_id}
        itemName={t('BulkOperationsPage.itemNamePlural')}
      />

      <BulkActionsBar
        selectedCount={selectedOps.length}
        itemName={t('BulkOperationsPage.itemName')}
        onClear={() => setSelectedOps([])}
        actions={[
          {
            label: t('BulkOperationsPage.bulkActions.cancelRunning'),
            icon: StopCircle,
            variant: 'destructive',
            disabled: selectedOps.some((op) => (op.status === 'pending' || op.status === 'running') && !mayCancel(op)),
            onClick: async () => {
              const cancelable = selectedOps.filter(
                (op) => op.status === 'pending' || op.status === 'running',
              );
              if (cancelable.length === 0) {
                toast({ title: t('BulkOperationsPage.toasts.nothingToCancel.title'), description: t('BulkOperationsPage.toasts.nothingToCancel.description') });
                setSelectedOps([]);
                return;
              }
              // ``forEach + mutate`` previously fired N parallel requests
              // and swallowed individual failures via ``onError``,
              // operators couldn't tell how many actually cancelled.
              const results = await Promise.allSettled(
                cancelable.map((op) => enterpriseApi.cancelBulkOperation(op.job_id)),
              );
              const ok = results.filter((r) => r.status === 'fulfilled').length;
              const failed = results.length - ok;
              queryClient.invalidateQueries({ queryKey: ['enterprise', 'bulk-operations'] });
              toast({
                title: t('BulkOperationsPage.toasts.bulkCancel.title'),
                description: failed
                  ? `${t('BulkOperationsPage.toasts.bulkCancel.descriptionWithFailures', { ok, failed })}\n${failureText(cancelable, results, jobName)}`
                  : t('BulkOperationsPage.toasts.bulkCancel.description', { ok }),
                variant: failed ? 'destructive' : 'default',
              });
              setSelectedOps([]);
            },
          },
        ]}
      />

      {/* Create Dialog */}
      <Dialog open={showCreate} onOpenChange={setShowCreate}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('BulkOperationsPage.createDialog.title')}</DialogTitle>
            <DialogDescription>{t('BulkOperationsPage.createDialog.description')}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            {form.operation === 'push_config' && <RecordsOnlyNote page="pushConfig" />}
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-2">
                <Label>{t('BulkOperationsPage.createDialog.operationType')}</Label>
                <Select value={form.operation} onValueChange={v => setForm(p => ({ ...p, operation: v, confirm_firmware: false }))}>
                  <SelectTrigger aria-label={t('BulkOperationsPage.createDialog.operationType')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="push_config" disabled={!mayRun.push_config}>{t('BulkOperationsPage.operations.pushConfig')}</SelectItem>
                    <SelectItem value="reboot" disabled={!mayRun.reboot}>{t('BulkOperationsPage.operations.reboot')}</SelectItem>
                    <SelectItem value="firmware_update" disabled={!mayRun.firmware_update}>{t('BulkOperationsPage.operations.firmwareUpdate')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>{t('BulkOperationsPage.createDialog.targetScope')}</Label>
                <Select value={form.scope} onValueChange={v => setForm(p => ({ ...p, scope: v, scope_id: '' }))}>
                  <SelectTrigger aria-label={t('BulkOperationsPage.createDialog.targetScope')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="site">{t('BulkOperationsPage.scopes.site')}</SelectItem>
                    <SelectItem value="device_group">{t('BulkOperationsPage.scopes.deviceGroup')}</SelectItem>
                    <SelectItem value="tag">{t('BulkOperationsPage.scopes.tag')}</SelectItem>
                    <SelectItem value="device_list">{t('BulkOperationsPage.scopes.deviceList')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              {form.scope === 'tag' ? (
                <div className="space-y-2">
                  <Label>{t('BulkOperationsPage.createDialog.tag')}</Label>
                  <Input aria-label={t('BulkOperationsPage.createDialog.tag')} value={form.tag} onChange={e => setForm(p => ({ ...p, tag: e.target.value }))} placeholder={t('BulkOperationsPage.createDialog.tagPlaceholder')} />
                </div>
              ) : form.scope === 'site' || form.scope === 'device_group' ? (
                <div className="space-y-2">
                  <Label>{t(form.scope === 'site' ? 'BulkOperationsPage.scopes.site' : 'BulkOperationsPage.scopes.deviceGroup')}</Label>
                  <ScopeTargetSelect
                    key={form.scope}
                    kind={form.scope}
                    value={form.scope_id}
                    onChange={(id) => setForm(p => ({ ...p, scope_id: id }))}
                    label={t(form.scope === 'site' ? 'BulkOperationsPage.scopes.site' : 'BulkOperationsPage.scopes.deviceGroup')}
                  />
                </div>
              ) : null}
              <div className="space-y-2">
                <Label>{t('BulkOperationsPage.createDialog.deviceType')}</Label>
                <Select value={deviceType || '_all'} onValueChange={v => setForm(p => ({ ...p, device_type: v === '_all' ? '' : v }))}>
                  <SelectTrigger aria-label={t('BulkOperationsPage.createDialog.deviceType')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="_all">{t('BulkOperationsPage.deviceTypes.all')}</SelectItem>
                    <SelectItem value="access_point">{t('BulkOperationsPage.deviceTypes.accessPoint')}</SelectItem>
                    <SelectItem value="switch">{t('BulkOperationsPage.deviceTypes.switch')}</SelectItem>
                    {!takenTogether && <SelectItem value="router">{t('BulkOperationsPage.deviceTypes.router')}</SelectItem>}
                  </SelectContent>
                </Select>
                {takenTogether && <p className="text-xs text-muted-foreground">{t('BulkOperationsPage.createDialog.takenTogether')}</p>}
              </div>
            </div>

            {form.scope === 'device_list' && (
              <div className="space-y-2">
                <Label>{t('BulkOperationsPage.createDialog.deviceIds')}</Label>
                <DevicePicker
                  value={form.device_ids}
                  onChange={(ids) => setForm(p => ({ ...p, device_ids: ids }))}
                  label={t('BulkOperationsPage.createDialog.deviceIds')}
                  max={DEVICE_LIMIT}
                />
              </div>
            )}

            {form.operation === 'firmware_update' && (
              <div className="flex items-start gap-3 rounded-lg border border-destructive/40 bg-destructive/10 p-3">
                <Checkbox
                  id="confirm-firmware"
                  checked={form.confirm_firmware}
                  onCheckedChange={v => setForm(p => ({ ...p, confirm_firmware: v === true }))}
                  className="mt-0.5"
                />
                <Label htmlFor="confirm-firmware" className="text-sm font-normal leading-snug cursor-pointer">
                  {t('BulkOperationsPage.createDialog.confirmFirmware')}
                </Label>
              </div>
            )}

            {form.operation === 'push_config' && (
              <div className="space-y-2">
                <Label>{t('BulkOperationsPage.createDialog.configPayload')}</Label>
                <textarea aria-label={t('BulkOperationsPage.createDialog.configPayload')}
                  className="w-full h-32 font-mono text-sm bg-background border border-border rounded-lg p-3 resize-y focus:outline-none focus:ring-2 focus:ring-primary"
                  value={form.config}
                  onChange={e => setForm(p => ({ ...p, config: e.target.value }))}
                  onPaste={pasteOverEmpty}
                  spellCheck={false}
                  aria-invalid={configProblem ? true : undefined}
                  aria-describedby={configProblem ? 'bulk-config-problem' : undefined}
                />
                {configProblem && <p id="bulk-config-problem" className="text-xs text-destructive">{configProblem}</p>}
              </div>
            )}

            <Card>
              <CardHeader>
                <CardTitle className="text-sm">{t('BulkOperationsPage.rollout.title')}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex flex-wrap items-center gap-4">
                  <Select value={form.strategy} onValueChange={v => setForm(p => ({ ...p, strategy: v }))}>
                    <SelectTrigger aria-label={t('BulkOperationsPage.rollout.title')} className="w-auto min-w-[160px] max-w-[280px]"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="immediate">{t('BulkOperationsPage.strategies.immediate')}</SelectItem>
                      <SelectItem value="staged">{t('BulkOperationsPage.strategies.staged')}</SelectItem>
                    </SelectContent>
                  </Select>
                  <div className="flex items-center gap-2">
                    <Switch aria-label={t('BulkOperationsPage.rollout.stopOnFailure')} checked={form.rollback_on_failure} onCheckedChange={v => setForm(p => ({ ...p, rollback_on_failure: v }))} />
                    <Label className="text-sm">{t('BulkOperationsPage.rollout.stopOnFailure')}</Label>
                  </div>
                  <div className="flex items-center gap-2">
                    <Label className="text-sm">{t('BulkOperationsPage.rollout.failureThreshold')}</Label>
                    <IntegerInput aria-label={t('BulkOperationsPage.rollout.failureThreshold')}
                      disabled={!form.rollback_on_failure}
                      min={1}
                      max={100}
                      value={form.failure_threshold}
                      onValueChange={(n) => setForm(p => ({ ...p, failure_threshold: n }))}
                      className="w-20"
                    />
                  </div>
                </div>
                {/* rollback_on_failure stops the job (services/enterprise.py should_rollback); it restores no device. */}
                <p className="text-xs text-muted-foreground">{t('BulkOperationsPage.rollout.stopOnFailureHint')}</p>

                {form.strategy === 'staged' && (
                  <div className="space-y-2">
                    <Label>{t('BulkOperationsPage.rollout.stages')}</Label>
                    <textarea aria-label={t('BulkOperationsPage.rollout.stages')}
                      className="w-full h-32 font-mono text-sm bg-background border border-border rounded-lg p-3 resize-y focus:outline-none focus:ring-2 focus:ring-primary"
                      value={form.stages}
                      onChange={e => setForm(p => ({ ...p, stages: e.target.value }))}
                      spellCheck={false}
                      aria-invalid={stagesProblem ? true : undefined}
                      aria-describedby={stagesProblem ? 'bulk-stages-problem' : undefined}
                    />
                    {stagesProblem && <p id="bulk-stages-problem" className="text-xs text-destructive">{stagesProblem}</p>}
                    <p className="text-xs text-muted-foreground break-words">{t('BulkOperationsPage.rollout.stagesHint')} {`{ "percent": 10, "wait_minutes": 15 }`}</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowCreate(false)}>{t('BulkOperationsPage.actions.cancel')}</Button>
            <Button onClick={handleCreate} disabled={!mayRun[form.operation] || createMutation.isPending || !hasTarget || !!configProblem || !!stagesProblem}>
              {createMutation.isPending ? t('BulkOperationsPage.actions.creating') : t('BulkOperationsPage.actions.createAndRun')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Job Details Dialog, uses fresh GET to surface fields the
          list response omits (error_message, started_at, completed_at,
          devices_skipped). Falls back to the list row while loading. */}
      <Dialog open={!!selectedJob} onOpenChange={open => { if (!open) setSelectedJob(null); }}>
        <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t('BulkOperationsPage.detailsDialog.title')}</DialogTitle>
          </DialogHeader>
          {selectedJob && (() => {
            const job = jobDetail ?? selectedJob;
            const notDone = (job.device_results ?? []).filter((r) => r.status !== 'success');
            return (
              <div className="space-y-4 py-4">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.jobId')}</Label>
                    <p className="font-mono text-sm wrap-anywhere">{job.job_id}</p>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.status')}</Label>
                    <div className="mt-1">
                      <StatusBadge variant={STATUS_VARIANT[job.status] || 'neutral'}>
                        {STATUS_LABEL[job.status] || job.status}
                      </StatusBadge>
                    </div>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.operation')}</Label>
                    <p className="text-sm">{operationLabel(job.operation)}</p>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.stage')}</Label>
                    <p className="text-sm">{jobStage(job, countedOps) ?? '-'}</p>
                  </div>
                </div>
                <div>
                  <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.progress')}</Label>
                  <div className="flex items-center gap-3 mt-2">
                    <Progress value={job.devices_total > 0 ? (job.devices_completed / job.devices_total) * 100 : 0} className="flex-1" aria-label={t('BulkOperationsPage.detailsDialog.progress')} />
                    <span className="text-sm">{job.devices_completed} / {job.devices_total}</span>
                  </div>
                  {(job.devices_failed > 0 || (job.devices_skipped ?? 0) > 0) && (
                    <p className="text-sm mt-1">
                      {job.devices_failed > 0 && (
                        <span className="text-destructive">{t('BulkOperationsPage.detailsDialog.failed', { count: job.devices_failed })}</span>
                      )}
                      {job.devices_failed > 0 && (job.devices_skipped ?? 0) > 0 && <span> · </span>}
                      {(job.devices_skipped ?? 0) > 0 && (
                        <span className="text-muted-foreground">{t('BulkOperationsPage.detailsDialog.skipped', { count: job.devices_skipped })}</span>
                      )}
                    </p>
                  )}
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.created')}</Label>
                    <p className="text-sm">{formatDateTime(new Date(job.created_at))}</p>
                  </div>
                  {job.started_at && (
                    <div>
                      <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.started')}</Label>
                      <p className="text-sm">{formatDateTime(new Date(job.started_at))}</p>
                    </div>
                  )}
                  {job.completed_at && (
                    <div>
                      <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.finished')}</Label>
                      <p className="text-sm">{formatDateTime(new Date(job.completed_at))}</p>
                    </div>
                  )}
                </div>
                {job.error_message && (
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.error')}</Label>
                    <p className="text-sm text-destructive whitespace-pre-wrap break-words">{job.error_message}</p>
                  </div>
                )}
                <StaleReadBanner show={detailFailed && !!jobDetail} updatedAt={detailReadAt} onRetry={() => void refetchDetail()} />
                {detailFailed && !jobDetail && (
                  <ErrorState variant="compact" error={detailFailure} message={t('BulkOperationsPage.detailsDialog.loadFailed')} onRetry={() => void refetchDetail()} />
                )}
                {notDone.length > 0 && (
                  <div>
                    <Label className="text-xs text-muted-foreground">{t('BulkOperationsPage.detailsDialog.notDone')}</Label>
                    <ul className="mt-1 max-h-60 divide-y divide-border overflow-y-auto rounded-md border border-border">
                      {notDone.map((r) => (
                        <li key={r.device_id} className="space-y-1 p-2 text-sm">
                          <div className="flex items-start justify-between gap-2">
                            <span className="min-w-0 break-words font-medium">
                              {r.device_name || t('BulkOperationsPage.detailsDialog.deletedDevice', { id: r.device_id.slice(0, 8) })}
                            </span>
                            <StatusBadge variant={r.status === 'failed' ? 'error' : 'neutral'}>{statusText(t, r.status)}</StatusBadge>
                          </div>
                          {r.error && (
                            <p className="break-words text-xs text-muted-foreground">
                              {r.error === 'permission_revoked' ? t('BulkOperationsPage.detailsDialog.permissionRevoked') : r.error}
                            </p>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            );
          })()}
        </DialogContent>
      </Dialog>
    </div>
  );
}
