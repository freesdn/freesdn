// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · PBX Systems Management Page
 *
 * Full PBX CRUD with:
 *  - PBX list table with status badges
 *  - Add PBX dialog (FreePBX, Asterisk, FreeSWITCH, 3CX)
 *  - Test connection, Sync, Delete
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { hostUrl } from '@/lib/hostUrl';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate, Link } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  Server, Plus, RefreshCw, Trash2, Link2,
  CheckCircle, CircleOff, XCircle, MoreHorizontal,
  Users, ExternalLink, AlertTriangle,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { NoResultsState } from '@/components/ui/empty-state';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Label, RequiredMark } from '@/components/ui/label';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { voipApi } from '@/lib/api';
import { pbxListQuery } from './voipQueries';
import { refreshPbxLists } from './refreshAfterPbxSync';
import { cn } from '@/lib/utils';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { CapabilityMaturityBadge } from '@/components/ui/capability-maturity-badge';
import { StatsGrid } from '@/components/ui/stats-grid';
import { StatusBadge } from '@/components/ui/status-indicator';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { SearchBar } from '@/components/ui/search-bar';
import { useBulkRun } from '@/hooks/useBulkRun';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { useAdapterMaturity } from '@/hooks/useAdapterMaturity';
import { MaturityBadge } from '@/components/ui/maturity-badge';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { PBXTypeBadge, formatTimeAgo } from './components';
import { Download } from 'lucide-react';
import type { PBXSystem } from './types';
import { getApiErrorMessage } from '@/lib/api/errors';
import { summariseBulkDelete } from '@/lib/bulk-result';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useTestResult } from '@/hooks/useTestResult';
import { useLoginToHost } from '@/hooks/useLoginToHost';
import { Checkbox } from '@/components/ui/checkbox';
import { localDate } from '@/lib/localInput';

import { pollUntilFinal } from '@/lib/api/liveRead';
// Only vendors with a real, shipping adapter are selectable — we don't list a
// PBX type we can't actually talk to. FreePBX is the live-validated adapter;
// Asterisk / FreeSWITCH / 3CX have no backend adapter yet, so they are NOT
// offered (removed rather than shown broken). See app/adapters/maturity.py.
const PBX_TYPE_OPTIONS = [
  { value: 'freepbx', label: 'FreePBX', labelKey: 'pbxTypes.freepbx.label', descKey: 'pbxTypes.freepbx.description', defaultPort: 443 },
] as const;

export default function PBXPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const { toast } = useToast();
  const confirm = useConfirm();
  const { maturityFor } = useAdapterMaturity();
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  // A row goes by its own site; deleting removes a record, which takes an "admin" level there.
  const mayWriteAt = useMayWriteAt();
  const [showAddDialog, setShowAddDialog] = useState(false);
  const test = useTestResult<any>();
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useRememberedState<string>('enabledFilter', 'all');
  const [selected, setSelected] = useState<PBXSystem[]>([]);

  const [form, setForm] = useState({
    name: '', pbx_type: 'freepbx', ip_address: '', api_port: 443,
    sip_port: 5060, description: '', api_username: '', api_password: '', api_key: '',
    // OAuth2 client_credentials for FreePBX 16+ Admin API → M2M app.
    // When both are filled in, the adapter prefers GraphQL + REST over
    // legacy AJAX (78 query fields, 105 mutations vs. ~4 endpoints).
    api_client_id: '', api_client_secret: '',
    // TLS verification acknowledgement, operator must opt in to
    // skip cert verification on a self-signed / expired-cert PBX.
    tls_verify_disabled_acknowledged: false,
  });

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  // ── Queries ──

  const { data: pbxRes, isLoading, isError, error, refetch } = useQuery({
    ...pbxListQuery(selectedSiteId),
    refetchInterval: pollUntilFinal(30_000),
  });

  const allSystems: PBXSystem[] = pbxRes?.data.items ?? [];
  const systems = allSystems.filter((s) => {
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      const hay = `${s.name} ${s.ip_address} ${s.pbx_type} ${s.description ?? ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (statusFilter === 'enabled') return s.is_active;
    if (statusFilter === 'disabled') return !s.is_active;
    return true;
  });
  const hasActiveFilters = searchQuery !== '' || statusFilter !== 'all';

  // ── Mutations ──

  // One yes to a public address counts for the test and for adding it.
  const login = useLoginToHost();
  const createMutation = useMutation({
    mutationFn: (data: any) => login.send(data.ip_address, (confirmed) => voipApi.createPBX(data, confirmed)),
    onSuccess: (saved) => {
      if (!saved) return;
      void refreshPbxLists(queryClient);
      setShowAddDialog(false);
      resetForm();
      toast({ title: t('PBXPage.toasts.added.title'), description: t('PBXPage.toasts.added.description', { name: form.name }) });
    },
    onError: (err: any) => {
      toast({ title: t('PBXPage.toasts.error.title'), description: getApiErrorMessage(err, t('PBXPage.toasts.error.createFailed')), variant: 'destructive' });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => voipApi.deletePBX(id),
    onSuccess: () => refreshPbxLists(queryClient),
    onError: (err: any) => {
      toast({ title: t('PBXPage.toasts.error.title'), description: getApiErrorMessage(err, t('PBXPage.toasts.error.deleteFailed')), variant: 'destructive' });
    },
  });

  const bulkRun = useBulkRun();
  const syncMutation = useMutation({
    mutationFn: (id: string) => voipApi.syncPBX(id),
    onSuccess: () => {
      // 202: the sync is queued and runs in the background.
      toast({ title: t('PBXPage.toasts.syncStarted'), description: t('PBXPage.toasts.syncStartedDesc') });
      // Only the PBX's status changes now; the synced lists refresh when the sync finishes (refreshAfterPbxSync).
      queryClient.invalidateQueries({ queryKey: ['voip-pbx'] });
    },
    onError: (err: any) => {
      toast({ title: t('PBXPage.toasts.error.title'), description: getApiErrorMessage(err, t('PBXPage.toasts.error.syncFailed')), variant: 'destructive' });
    },
  });

  const testMutation = useMutation({
    mutationFn: (data: any) => login.send(data.ip_address, (confirmed) => voipApi.testPBXConnection(data, confirmed)),
    onSuccess: (res, connection) => {
      if (res) test.set(connection, res.data ?? { status: 'success', message: t('PBXPage.test.connected') });
    },
    onError: (err, connection) => test.set(connection, { status: 'error', message: getApiErrorMessage(err, t('PBXPage.test.connectionFailed')) }),
  });

  // ── Helpers ──

  const connection = {
    pbx_type: form.pbx_type, ip_address: form.ip_address, api_port: form.api_port,
    api_username: form.api_username || undefined, api_password: form.api_password || undefined,
    api_key: form.api_key || undefined,
    api_client_id: form.api_client_id || undefined,
    api_client_secret: form.api_client_secret || undefined,
    verify_ssl: !form.tls_verify_disabled_acknowledged,
  };
  const testResult = test.of(connection);

  function resetForm() {
    setForm({
      name: '', pbx_type: 'freepbx', ip_address: '', api_port: 443,
      sip_port: 5060, description: '',
      api_username: '', api_password: '', api_key: '',
      api_client_id: '', api_client_secret: '',
      tls_verify_disabled_acknowledged: false,
    });
    test.clear();
    login.forget();
  }

  function handleTypeChange(type: string) {
    const opt = PBX_TYPE_OPTIONS.find((o) => o.value === type);
    setForm((prev) => ({ ...prev, pbx_type: type, api_port: opt?.defaultPort ?? 443 }));
  }

  function handleTest() {
    test.clear();
    testMutation.mutate(connection);
  }

  function handleSubmit() {
    createMutation.mutate({
      name: form.name, pbx_type: form.pbx_type, ip_address: form.ip_address,
      api_port: form.api_port, sip_port: form.sip_port,
      description: form.description || undefined,
      api_username: form.api_username || undefined, api_password: form.api_password || undefined,
      api_key: form.api_key || undefined, is_active: true,
      api_client_id: form.api_client_id || undefined,
      api_client_secret: form.api_client_secret || undefined,
      tls_verify_disabled_acknowledged: form.tls_verify_disabled_acknowledged,
      site_id: selectedSiteId || undefined,
    });
  }

  // ── Columns ──

  const columns: DataTableColumn<PBXSystem>[] = [
    {
      id: 'name',
      header: t('PBXPage.columns.name'),
      cell: (row) => (
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-muted">
            <Server className="h-4 w-4 text-muted-foreground" />
          </div>
          <div>
            <Link to={`/voip/pbx/${row.id}`} className="block font-medium text-primary hover:underline">{row.name}</Link>
            <p className="text-xs text-muted-foreground">{row.description || row.ip_address}</p>
          </div>
        </div>
      ),
      sortable: true,
    },
    {
      id: 'type',
      header: t('PBXPage.columns.type'),
      cell: (row) => <PBXTypeBadge type={row.pbx_type} />,
    },
    {
      id: 'status',
      header: t('PBXPage.columns.status'),
      // FreeSDN stores whether the PBX is enabled, not whether it answers.
      cell: (row) => row.is_active
        ? <StatusBadge variant="success" hideIcon>{t('PBXPage.status.enabled')}</StatusBadge>
        : <StatusBadge variant="neutral" hideIcon>{t('PBXPage.status.disabled')}</StatusBadge>,
    },
    {
      id: 'connection',
      header: t('PBXPage.columns.connection'),
      cell: (row) => (
        <div className="text-xs font-mono">
          <span>{row.ip_address}</span>
          <span className="text-muted-foreground">:{row.api_port}</span>
        </div>
      ),
    },
    {
      id: 'extensions',
      header: t('PBXPage.columns.extensions'),
      cell: (row) => <Badge variant="outline">{row.extension_count ?? 0}</Badge>,
    },
    {
      id: 'last_sync',
      header: t('PBXPage.columns.lastSynced'),
      cell: (row) => <span className="text-sm text-muted-foreground">{formatTimeAgo(row.last_seen)}</span>,
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={t('PBXPage.rowActions.menuFor', { name: row.name })} title={t('PBXPage.rowActions.menuFor', { name: row.name })}>
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={() => navigate(`/voip/pbx/${row.id}`)}>
              <Server className="h-4 w-4 mr-2" /> {t('PBXPage.rowActions.viewDashboard')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id) || syncMutation.isPending} onClick={() => syncMutation.mutate(row.id)}>
              <RefreshCw className="h-4 w-4 mr-2" /> {t('PBXPage.rowActions.syncNow')}
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => navigate(`/voip/extensions?pbx=${row.id}`)}>
              <Users className="h-4 w-4 mr-2" /> {t('PBXPage.rowActions.viewExtensions')}
            </DropdownMenuItem>
            <DropdownMenuItem
              onClick={() => { const url = hostUrl('https', row.ip_address, row.api_port); if (url) window.open(url, '_blank', 'noopener,noreferrer'); }}>
              <ExternalLink className="h-4 w-4 mr-2" /> {t('PBXPage.rowActions.openWebUI')}
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              disabled={!mayWriteAt('voip.manage_phones', row.site_id, 'admin')}
              onClick={async () => {
                const ok = await confirm({
                  title: t('PBXPage.confirm.delete.title', { name: row.name }),
                  description: t('PBXPage.confirm.bulkDelete.body'),
                  items: [row.name],
                  confirmLabel: t('PBXPage.confirm.delete.action'),
                  destructive: true,
                });
                if (ok) deleteMutation.mutate(row.id);
              }}
              className="text-destructive focus:text-destructive"
            >
              <Trash2 className="h-4 w-4 mr-2" /> {t('PBXPage.rowActions.delete')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  // ── CSV export · serialize the loaded PBX rows client-side ──

  function exportPbxCsv() {
    if (allSystems.length === 0) return;
    const headers = ['name', 'pbx_type', 'ip_address', 'api_port', 'sip_port', 'is_active', 'extension_count', 'description'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (v: unknown) => escapeCell(v);
    const rows = allSystems.map((p) => [
      p.name, p.pbx_type, p.ip_address, p.api_port, p.sip_port, p.is_active, p.extension_count ?? 0, p.description,
    ].map(escape).join(','));
    const csv = [headers.join(','), ...rows].join('\n');
    downloadCsv(`pbx-systems-${localDate()}.csv`, csv);
  }

  // ── Bulk delete · confirm + per-row delete with a summary toast ──

  async function handleBulkDelete() {
    if (selected.length === 0) return;
    const confirmed = await confirm({
      title: t('PBXPage.confirm.bulkDelete.title', { count: selected.length }),
      description: t('PBXPage.confirm.bulkDelete.body'),
      count: selected.length,
      items: selected.map((s) => s.name),
      confirmLabel: t('PBXPage.confirm.bulkDelete.action'),
      destructive: true,
    });
    if (!confirmed) return;
    const results = await Promise.allSettled(selected.map((s) => voipApi.deletePBX(s.id)));
    const summary = summariseBulkDelete(results, t);
    void refreshPbxLists(queryClient);
    setSelected([]);
    toast({
      title: t('PBXPage.bulk.deleteToast.title'),
      description: summary.description,
      variant: summary.failed > 0 ? 'destructive' : undefined,
    });
  }

  // ── Stats ──

  const enabledCount = allSystems.filter((s) => s.is_active).length;
  const totalExt = allSystems.reduce((s, p) => s + (p.extension_count ?? 0), 0);
  // A failed first read has no systems to count: say so rather than 0.
  const systemsUnknown = isError && !pbxRes;
  const pbxCount = (n: number): number | string => (systemsUnknown ? '-' : n);

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Server}
        title={t('PBXPage.header.title')}
        titleBadge={<CapabilityMaturityBadge capabilityId="voip_freepbx_write" />}
        description={t('PBXPage.header.description', isLoading || systemsUnknown ? { count: '-' as unknown as number, enabled: '-' } : { count: allSystems.length, enabled: enabledCount })}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        secondaryActions={[{ label: t('PBXPage.actions.export'), icon: Download, onClick: exportPbxCsv, disabled: allSystems.length === 0 }]}
        primaryAction={{ label: t('PBXPage.actions.addPBX'), icon: Plus, onClick: () => { resetForm(); setShowAddDialog(true); }, disabled: !mayWrite }}
      />

      <ViewOnlyNote show={!mayWrite} />

      {isError && (
        <Card className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('PBXPage.errorBanner')}</span>
          </CardContent>
        </Card>
      )}

      <StatsGrid
        columns={4}
        isLoading={isLoading}
        stats={[
          {
            title: t('PBXPage.stats.totalPBX.title'),
            value: pbxCount(allSystems.length),
            icon: Server,
            variant: 'primary',
            description: t('PBXPage.stats.totalPBX.description'),
          },
          {
            title: t('PBXPage.stats.enabled.title'),
            value: pbxCount(enabledCount),
            icon: CheckCircle,
            variant: 'success',
          },
          {
            title: t('PBXPage.stats.disabled.title'),
            value: pbxCount(allSystems.length - enabledCount),
            icon: CircleOff,
            variant: 'default',
          },
          {
            title: t('PBXPage.stats.totalExtensions.title'),
            value: pbxCount(totalExt),
            icon: Users,
            variant: 'info',
            description: t('PBXPage.stats.totalExtensions.description'),
          },
        ]}
      />

      <PageToolbar>
        <SearchBar
          value={searchQuery}
          resultCount={systems.length}
          onChange={setSearchQuery}
          placeholder={t('PBXPage.toolbar.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
            <SelectValue placeholder={t('PBXPage.toolbar.allStatuses')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('PBXPage.toolbar.allStatuses')}</SelectItem>
            <SelectItem value="enabled">{t('PBXPage.status.enabled')}</SelectItem>
            <SelectItem value="disabled">{t('PBXPage.status.disabled')}</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSearchQuery('');
              setStatusFilter('all');
            }}
          >
            {t('PBXPage.toolbar.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      <DataTable
        data={systems} searchQuery={searchQuery}
        columns={columns}
        isLoading={isLoading}
        error={isError ? error : undefined}
        onRetry={() => void refetch()}
        selectable={mayWrite}
        selectedRows={selected}
        onSelectionChange={setSelected}
        searchable={false}
        itemName={t('PBXPage.itemNamePlural')}
        getRowId={(row) => row.id}
        getRowLabel={(row) => row.name}
        emptyState={
          searchQuery || statusFilter !== 'all' ? (
            <NoResultsState
              searchQuery={searchQuery || undefined}
              onClear={() => { setSearchQuery(''); setStatusFilter('all'); }}
            />
          ) : (
          <div className="flex flex-col items-center gap-3 py-12">
            <Server className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-muted-foreground">{t('PBXPage.empty.title')}</p>
            <Button disabled={!mayWrite} onClick={() => { resetForm(); setShowAddDialog(true); }}>
              <Plus className="h-4 w-4 mr-2" /> {t('PBXPage.empty.addFirst')}
            </Button>
          </div>
          )
        }
      />

      <BulkActionsBar
        selectedCount={selected.length}
        itemName={t('PBXPage.itemName')}
        onClear={() => setSelected([])}
        actions={[
          {
            label: t('PBXPage.bulk.syncAll'),
            icon: RefreshCw,
            disabled: !selected.every((s) => mayWriteAt('voip.manage_phones', s.site_id)),
            onClick: () => {
              void bulkRun(selected, (s) => s.name, (s) => voipApi.syncPBX(s.id),
                () => queryClient.invalidateQueries({ queryKey: ['voip-pbx'] }),
                { title: t('PBXPage.toasts.syncStarted'), description: t('PBXPage.toasts.syncStartedDesc') });
              setSelected([]);
            },
          },
          {
            label: t('PBXPage.bulk.delete'),
            icon: Trash2,
            variant: 'destructive',
            disabled: !selected.every((s) => mayWriteAt('voip.manage_phones', s.site_id, 'admin')),
            onClick: handleBulkDelete,
          },
        ]}
      />

      {/* Add PBX Dialog */}
      <Dialog open={showAddDialog} onOpenChange={(v) => { setShowAddDialog(v); if (!v) resetForm(); }}>
        <DialogContent className="sm:max-w-[560px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Server className="h-5 w-5" /> {t('PBXPage.dialog.title')}
            </DialogTitle>
            <DialogDescription>
              {t('PBXPage.dialog.description')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); handleSubmit(); }}>

          <div className="grid gap-4 py-2">
            <div className="grid gap-2">
              <div className="flex items-center gap-2">
                <Label>{t('PBXPage.dialog.fields.pbxType')}</Label>
                <MaturityBadge info={maturityFor(form.pbx_type)} />
              </div>
              <Select value={form.pbx_type} onValueChange={handleTypeChange}>
                <SelectTrigger aria-label={t('PBXPage.dialog.fields.pbxType')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {PBX_TYPE_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{t(`PBXPage.${opt.labelKey}`)}</span>
                        <span className="text-muted-foreground text-xs">- {t(`PBXPage.${opt.descKey}`)}</span>
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="grid gap-2">
              <Label>{t('PBXPage.dialog.fields.displayName')}<RequiredMark /></Label>
              <Input required aria-label={t('PBXPage.dialog.fields.displayName')} placeholder={t('PBXPage.dialog.placeholders.displayName')} value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXPage.dialog.fields.ipAddress')}<RequiredMark /></Label>
                <CheckedInput required check="address" aria-label={t('PBXPage.dialog.fields.ipAddress')} placeholder="192.168.1.100" value={form.ip_address}
                  onChange={(e) => setForm({ ...form, ip_address: e.target.value })} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="grid gap-2">
                  <Label>{t('PBXPage.dialog.fields.apiPort')}</Label>
                  <IntegerInput aria-label={t('PBXPage.dialog.fields.apiPort')} min={1} max={65535} value={form.api_port}
                    onValueChange={(n) => setForm({ ...form, api_port: n })} />
                </div>
                <div className="grid gap-2">
                  <Label>{t('PBXPage.dialog.fields.sipPort')}</Label>
                  <IntegerInput aria-label={t('PBXPage.dialog.fields.sipPort')} min={1} max={65535} value={form.sip_port}
                    onValueChange={(n) => setForm({ ...form, sip_port: n })} />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PBXPage.dialog.fields.username')}</Label>
                <Input aria-label={t('PBXPage.dialog.fields.username')} placeholder={t('PBXPage.dialog.placeholders.username')} value={form.api_username}
                  onChange={(e) => setForm({ ...form, api_username: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PBXPage.dialog.fields.password')}</Label>
                <Input aria-label={t('PBXPage.dialog.fields.password')} type="password" autoComplete="new-password" placeholder="••••••••" value={form.api_password}
                  onChange={(e) => setForm({ ...form, api_password: e.target.value })} />
              </div>
            </div>

            <div className="grid gap-2">
              <Label>{t('PBXPage.dialog.fields.apiKey')}</Label>
              <Input aria-label={t('PBXPage.dialog.fields.apiKey')} type="password" autoComplete="new-password" placeholder={t('PBXPage.dialog.placeholders.apiKey')} value={form.api_key}
                onChange={(e) => setForm({ ...form, api_key: e.target.value })} />
            </div>

            {/* OAuth2 M2M client_credentials, FreePBX 16+ Admin API */}
            <div className="grid gap-2 rounded-lg border border-border bg-muted/30 p-3">
              <div className="text-sm font-medium">
                {t('PBXPage.dialog.oauth.heading')} <span className="font-normal text-muted-foreground">{t('PBXPage.dialog.oauth.optional')}</span>
              </div>
              <p className="text-xs text-muted-foreground">
                {t('PBXPage.dialog.oauth.createAt')} <span className="font-mono">Admin → API → Applications → Machine-to-Machine app</span>.
                {' '}{t('PBXPage.dialog.oauth.whenSet')}
              </p>
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2">
                  <Label>{t('PBXPage.dialog.fields.clientId')}</Label>
                  <Input aria-label={t('PBXPage.dialog.fields.clientId')} placeholder={t('PBXPage.dialog.placeholders.clientId')} value={form.api_client_id}
                    onChange={(e) => setForm({ ...form, api_client_id: e.target.value })} />
                </div>
                <div className="grid gap-2">
                  <Label>{t('PBXPage.dialog.fields.clientSecret')}</Label>
                  <Input aria-label={t('PBXPage.dialog.fields.clientSecret')} type="password" autoComplete="new-password" placeholder="••••••••" value={form.api_client_secret}
                    onChange={(e) => setForm({ ...form, api_client_secret: e.target.value })} />
                </div>
              </div>
            </div>

            {/* TLS verification opt-out */}
            <div className="flex items-start gap-2 rounded-lg border border-border p-3">
              <Checkbox
                id="tls-ack"
                className="mt-1"
                checked={form.tls_verify_disabled_acknowledged}
                onCheckedChange={(v) => setForm({ ...form, tls_verify_disabled_acknowledged: v === true })}
              />
              <label htmlFor="tls-ack" className="text-sm">
                <span className="font-medium">{t('PBXPage.dialog.tls.label')}</span>
                <br />
                <span className="text-xs text-muted-foreground">
                  {t('PBXPage.dialog.tls.help')}
                </span>
              </label>
            </div>

            <div className="grid gap-2">
              <Label>{t('PBXPage.dialog.fields.description')}</Label>
              <Input aria-label={t('PBXPage.dialog.fields.description')} placeholder={t('PBXPage.dialog.placeholders.description')} value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })} />
            </div>

            {testResult && (
              <Card className={cn('border', testResult.status === 'success'
                ? 'border-success/30 bg-success/5' : 'border-destructive/30 bg-destructive/5')}>
                <CardContent noOffset className="py-3 flex items-center gap-3">
                  {testResult.status === 'success'
                    ? <CheckCircle className="h-5 w-5 text-success" />
                    : <XCircle className="h-5 w-5 text-destructive" />}
                  <div>
                    <p className="text-sm font-medium">{testResult.message}</p>
                    {testResult.response_time_ms && (
                      <p className="text-xs text-muted-foreground">
                        {t('PBXPage.test.responseTime', { ms: testResult.response_time_ms })}
                      </p>
                    )}
                  </div>
                </CardContent>
              </Card>
            )}
          </div>

          <DialogFooter className="gap-2 sm:gap-0">
            <Button type="button" variant="outline" onClick={handleTest}
              disabled={!form.ip_address.trim() || netProblem('address', form.ip_address) || testMutation.isPending}>
              {testMutation.isPending
                ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                : <Link2 className="h-4 w-4 mr-2" />}
              {t('PBXPage.dialog.testConnection')}
            </Button>
            <Button type="submit"
              disabled={!form.name.trim() || !form.ip_address.trim() || netProblem('address', form.ip_address) || createMutation.isPending}>
              {createMutation.isPending
                ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                : <Plus className="h-4 w-4 mr-2" />}
              {t('PBXPage.actions.addPBX')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
