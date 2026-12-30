// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Extensions & Ring Groups Page
 *
 * Canonical list-page pattern (matches ControllersPage):
 * PageHeader → StatsGrid → PageToolbar → DataTable → BulkActionsBar
 */

import { useState, useMemo } from 'react';
import { summariseBulkDelete } from '@/lib/bulk-result';
import { useTranslation } from 'react-i18next';
import { useParams, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient, useMutation } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  Hash,
  Users,
  Phone,
  AlertTriangle,
  Trash2,
  PowerOff,
  Download,
  Plus,
} from 'lucide-react';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { IntegerInput } from '@/components/ui/integer-input';
import { Label, RequiredMark } from '@/components/ui/label';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { SearchBar } from '@/components/ui/search-bar';
import { StatsGrid } from '@/components/ui/stats-grid';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { EmptyState, NoResultsState } from '@/components/ui/empty-state';
import { voipApi, getApiErrorMessage } from '@/lib/api';
import { allExtensionsQuery, pbxListQuery, ringGroupsQuery } from './voipQueries';
import { PageHeader, PageToolbar, PageTabs, type PageTab } from '@/components/layout';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { downloadCsv, escapeCell } from '@/lib/csv';
import type { Extension, RingGroup, PBXSystem } from './types';
import { FREEPBX_RING_GROUP_STRATEGIES, ringStrategyLabel } from './ringStrategy';
import { localDate } from '@/lib/localInput';

import { pollUntilFinal } from '@/lib/api/liveRead';
function RingStrategyBadge({ strategy }: { strategy?: string }) {
  const { t } = useTranslation('voip');
  const label = ringStrategyLabel(t, strategy);
  return (
    <Badge variant="outline" className="text-xs whitespace-nowrap">
      {label}
    </Badge>
  );
}

export default function ExtensionsPage() {
  const { t } = useTranslation('voip');
  // The server's own rules (modules/voip/api.py): extensions take voip.manage_phones, ring groups either of the two.
  const mayWrite = useMayWrite('voip.manage_phones');
  const manageExtensions = useMayWrite('voip.manage_extensions');
  const mayWriteGroups = mayWrite || manageExtensions;
  const { toast } = useToast();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  // The tabs live in the address (PageTabs); no name means the first one, the extensions.
  const showsRingGroups = useParams<{ tab?: string }>().tab === 'ringgroups';
  const defaultPBX = searchParams.get('pbx') || 'all';
  const [filterPBX, setFilterPBX] = useState(defaultPBX);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedExt, setSelectedExt] = useState<Extension[]>([]);
  const [selectedRG, setSelectedRG] = useState<RingGroup[]>([]);

  // Ring-group create dialog
  const emptyRgForm = {
    pbx_id: '',
    group_number: '',
    name: '',
    description: '',
    ring_strategy: 'ringall',
    ring_time: 20,
    members: '',
  };
  const [showRgDialog, setShowRgDialog] = useState(false);
  const [rgForm, setRgForm] = useState(emptyRgForm);

  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);

  const { data: pbxRes, isError: pbxError } = useQuery({
    ...pbxListQuery(selectedSiteId),
    staleTime: 60_000,
  });
  const pbxSystems: PBXSystem[] = pbxRes?.data.items ?? [];
  // An extension or ring group goes by the site of its PBX.
  const mayWriteAt = useMayWriteAt();
  const mayWriteAll = (permission: string, rows: { pbx_id?: string; pbx_system_id?: string }[]) =>
    rows.every((row) => mayWriteAt(permission, pbxSystems.find((p) => p.id === (row.pbx_id ?? row.pbx_system_id))?.site_id));

  const {
    data: extRes,
    isLoading: extLoading,
    isError: extError,
    error: extLoadError,
    refetch: refetchExt,
  } = useQuery({
    ...allExtensionsQuery(selectedSiteId),
    refetchInterval: pollUntilFinal(30_000),
  });
  const {
    data: rgRes,
    isLoading: rgLoading,
    isError: rgError,
    error: rgLoadError,
    refetch: refetchRG,
  } = useQuery({
    ...ringGroupsQuery(selectedSiteId),
    refetchInterval: pollUntilFinal(30_000),
  });

  const allExtensions: Extension[] = useMemo(
    () => extRes?.data.items ?? [],
    [extRes],
  );
  const allRingGroups: RingGroup[] = useMemo(
    () => rgRes?.data.items ?? [],
    [rgRes],
  );

  const extensions = useMemo(() => {
    let list = filterPBX === 'all' ? allExtensions : allExtensions.filter((e) => (e.pbx_id ?? e.pbx_system_id) === filterPBX);
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter(
        (e) =>
          e.extension_number?.toLowerCase().includes(q) ||
          (e.display_name || '').toLowerCase().includes(q) ||
          (e.caller_id_name || '').toLowerCase().includes(q),
      );
    }
    return list;
  }, [allExtensions, filterPBX, searchQuery]);

  const filteredGroups = useMemo(() => {
    let list = filterPBX === 'all' ? allRingGroups : allRingGroups.filter((g) => (g.pbx_id ?? g.pbx_system_id) === filterPBX);
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter(
        (g) =>
          g.name?.toLowerCase().includes(q) ||
          (g.group_number ?? g.extension_number)?.toLowerCase().includes(q),
      );
    }
    return list;
  }, [allRingGroups, filterPBX, searchQuery]);

  const hasActiveFilters = filterPBX !== 'all' || searchQuery !== '';

  // ── CSV export · serialize the loaded extension rows client-side ──

  function exportExtensionsCsv() {
    if (extensions.length === 0) return;
    const headers = ['extension_number', 'display_name', 'caller_id_name', 'extension_type', 'pbx', 'voicemail_enabled'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (v: unknown) => escapeCell(v);
    const rows = extensions.map((e) => {
      const pbx = pbxSystems.find((p) => p.id === (e.pbx_id ?? e.pbx_system_id));
      return [
        e.extension_number, e.display_name, e.caller_id_name, (e.settings?.tech as string) ?? '', pbx?.name ?? '', e.voicemail_enabled ? 'yes' : 'no',
      ].map(escape).join(',');
    });
    const csv = [headers.join(','), ...rows].join('\n');
    downloadCsv(`extensions-${localDate()}.csv`, csv);
  }

  // ── Bulk delete · confirm + per-extension DELETE with a summary toast.
  // Each extension is removed via /voip/pbx/{pbxId}/extensions/{number}.
  async function handleBulkDeleteExtensions() {
    if (selectedExt.length === 0) return;
    const confirmed = await confirm({
      title: t('ExtensionsPage.confirm.bulkDeleteExtensions.title', { count: selectedExt.length }),
      description: t('ExtensionsPage.confirm.bulkDeleteExtensions.body'),
      count: selectedExt.length,
      items: selectedExt.map((e) =>
        e.display_name ? `${e.extension_number} (${e.display_name})` : e.extension_number,
      ),
      confirmLabel: t('ExtensionsPage.confirm.bulkDeleteExtensions.action'),
      destructive: true,
    });
    if (!confirmed) return;
    const results = await Promise.allSettled(
      selectedExt.map((e) => {
        const pbxId = e.pbx_id ?? e.pbx_system_id;
        if (!pbxId) return Promise.reject(new Error('no pbx'));
        return voipApi.deletePBXExtension(pbxId, e.extension_number);
      }),
    );
    const summary = summariseBulkDelete(results, t);
    // The server says it in the reply (an older one's reply is empty): FreePBX's API deletes the
    // extension and leaves the User Manager account it made for it.
    const accountsStay = results.some((r) => r.status === 'fulfilled' && /User Manager/.test(String(r.value?.data?.message ?? '')));
    queryClient.invalidateQueries({ queryKey: ['voip-all-extensions'] });
    setSelectedExt([]);
    toast({
      title: t('ExtensionsPage.toasts.bulkDelete'),
      description: [summary.description, accountsStay && t('ExtensionsPage.toasts.accountsStay')].filter(Boolean).join(' '),
      variant: summary.failed > 0 ? 'destructive' : undefined,
      duration: accountsStay ? 15_000 : undefined,
    });
  }

  // ── Bulk voicemail off · per-extension PATCH with a summary toast.
  // There is no bulk "on": FreePBX turns voicemail on only with a PIN, and one PIN for every mailbox is no PIN.
  async function handleBulkDisableVoicemail() {
    if (selectedExt.length === 0) return;
    const results = await Promise.allSettled(
      selectedExt.map((e) => {
        const pbxId = e.pbx_id ?? e.pbx_system_id;
        if (!pbxId) return Promise.reject(new Error('no pbx'));
        return voipApi.updatePBXExtension(pbxId, e.extension_number, { voicemail_enabled: false });
      }),
    );
    const failures = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    const ok = results.length - failures.length;
    queryClient.invalidateQueries({ queryKey: ['voip-all-extensions'] });
    setSelectedExt([]);
    toast({
      title: t('ExtensionsPage.toasts.bulkAction'),
      description: [
        ok > 0 && t('ExtensionsPage.toasts.disableVoicemail', { count: ok }),
        failures.length > 0 && t('ExtensionsPage.toasts.someFailed', { count: failures.length, reason: getApiErrorMessage(failures[0].reason) }),
      ].filter(Boolean).join(' '),
      variant: failures.length > 0 ? 'destructive' : undefined,
    });
  }

  // ── Ring-group create · POST /voip/ring-groups ──
  const createRgMutation = useMutation({
    mutationFn: () => {
      const members = rgForm.members
        .split(',')
        .map((m) => m.trim())
        .filter(Boolean);
      return voipApi.createRingGroup({
        pbx_id: rgForm.pbx_id,
        group_number: rgForm.group_number.trim(),
        name: rgForm.name.trim(),
        description: rgForm.description || undefined,
        ring_strategy: rgForm.ring_strategy,
        ring_time: Number(rgForm.ring_time) || 20,
        members,
      });
    },
    onSuccess: () => {
      toast({ title: t('ExtensionsPage.toasts.ringGroupCreated') });
      setShowRgDialog(false);
      setRgForm(emptyRgForm);
      refetchRG();
    },
    onError: (err: unknown) =>
      toast({
        title: t('ExtensionsPage.toasts.ringGroupCreateFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      }),
  });

  // ── Ring-group bulk delete · DELETE /voip/ring-groups/{id} ──
  async function handleBulkDeleteRingGroups() {
    if (selectedRG.length === 0) return;
    const confirmed = await confirm({
      title: t('ExtensionsPage.confirm.bulkDeleteRingGroups.title', { count: selectedRG.length }),
      description: t('ExtensionsPage.confirm.bulkDeleteRingGroups.body'),
      count: selectedRG.length,
      items: selectedRG.map((g) => `${g.name} (#${g.group_number})`),
      confirmLabel: t('ExtensionsPage.confirm.bulkDeleteRingGroups.action'),
      destructive: true,
    });
    if (!confirmed) return;
    const results = await Promise.allSettled(
      selectedRG.map((g) => voipApi.deleteRingGroup(g.id)),
    );
    const summary = summariseBulkDelete(results, t);
    queryClient.invalidateQueries({ queryKey: ['voip-ring-groups'] });
    setSelectedRG([]);
    refetchRG();
    toast({
      title: t('ExtensionsPage.toasts.bulkDelete'),
      description: summary.description,
      variant: summary.failed > 0 ? 'destructive' : undefined,
    });
  }

  const extColumns: DataTableColumn<Extension>[] = [
    {
      id: 'extension',
      header: t('ExtensionsPage.columns.extension'),
      cell: (row) => (
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-muted">
            <Hash className="h-4 w-4 text-muted-foreground" />
          </div>
          <div>
            <p className="font-medium font-mono">{row.extension_number}</p>
            <p className="text-xs text-muted-foreground">
              {row.display_name || row.caller_id_name || '-'}
            </p>
          </div>
        </div>
      ),
      sortable: true,
    },
    {
      id: 'caller_id',
      header: t('ExtensionsPage.columns.callerId'),
      cell: (row) => <span className="text-sm">{row.caller_id_name || '-'}</span>,
    },
    {
      id: 'type',
      header: t('ExtensionsPage.columns.type'),
      // FreePBX's API does not send it (its web pages do); "SIP" for every extension was made up.
      cell: (row) => row.settings?.tech
        ? <Badge variant="outline">{row.settings.tech as string}</Badge>
        : <span className="text-sm text-muted-foreground">-</span>,
    },
    {
      id: 'pbx',
      header: t('ExtensionsPage.columns.pbx'),
      cell: (row) => {
        const pbx = pbxSystems.find((p) => p.id === (row.pbx_id ?? row.pbx_system_id));
        return <span className="text-sm text-muted-foreground">{pbx?.name || '-'}</span>;
      },
    },
    {
      id: 'voicemail',
      header: t('ExtensionsPage.columns.voicemail'),
      cell: (row) =>
        row.voicemail_enabled ? (
          <Badge variant="secondary" className="text-xs">
            {t('ExtensionsPage.voicemail.enabled')}
          </Badge>
        ) : (
          <span className="text-xs text-muted-foreground">-</span>
        ),
    },
  ];

  const rgColumns: DataTableColumn<RingGroup>[] = [
    {
      id: 'name',
      header: t('ExtensionsPage.columns.ringGroup'),
      cell: (row) => (
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-muted">
            <Users className="h-4 w-4 text-muted-foreground" />
          </div>
          <div>
            <p className="font-medium">{row.name}</p>
            <p className="text-xs text-muted-foreground font-mono">{row.group_number ?? row.extension_number}</p>
          </div>
        </div>
      ),
    },
    {
      id: 'strategy',
      header: t('ExtensionsPage.columns.strategy'),
      cell: (row) => <RingStrategyBadge strategy={row.ring_strategy} />,
    },
    {
      id: 'members',
      header: t('ExtensionsPage.columns.members'),
      cell: (row) => (
        <div className="flex items-center gap-2">
          <Badge variant="outline">{row.members?.length ?? 0}</Badge>
          <span className="text-xs text-muted-foreground truncate max-w-[140px]" title={row.members?.join(', ')}>
            {row.members?.slice(0, 3).join(', ')}
            {row.members && row.members.length > 3 ? '…' : ''}
          </span>
        </div>
      ),
    },
    {
      id: 'ring_time',
      header: t('ExtensionsPage.columns.ringTime'),
      cell: (row) => (
        <span className="text-sm">
          {t('ExtensionsPage.ringTimeSeconds', { seconds: row.ring_time ?? 25 })}
        </span>
      ),
    },
    {
      id: 'pbx',
      header: t('ExtensionsPage.columns.pbx'),
      cell: (row) => {
        const pbx = pbxSystems.find((p) => p.id === (row.pbx_id ?? row.pbx_system_id));
        return <span className="text-sm text-muted-foreground">{pbx?.name || '-'}</span>;
      },
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Hash}
        title={t('ExtensionsPage.header.title')}
        description={t('ExtensionsPage.header.description', {
          // A list that is not read yet, or could not be, has no count to give.
          extensions: !extRes ? '-' : t('common:Counted.extensions', { count: extensions.length }),
          ringGroups: !rgRes ? '-' : t('common:Counted.ringGroups', { count: filteredGroups.length }),
        })}
        onRefresh={() => {
          refetchExt();
          refetchRG();
        }}
        refreshing={extLoading || rgLoading}
        primaryAction={{
          label: t('VoIPPage.ringGroupsTab.addRingGroup'),
          icon: Plus,
          onClick: () => {
            // Default the PBX selector to the active filter (or the only PBX).
            const defaultPbx =
              filterPBX !== 'all' ? filterPBX : pbxSystems.length === 1 ? pbxSystems[0].id : '';
            setRgForm({ ...emptyRgForm, pbx_id: defaultPbx });
            setShowRgDialog(true);
          },
          disabled: !mayWriteGroups || pbxSystems.length === 0,
        }}
        secondaryActions={[
          { label: t('ExtensionsPage.actions.export'), icon: Download, onClick: exportExtensionsCsv, disabled: extensions.length === 0, hidden: showsRingGroups },
        ]}
      />

      <ViewOnlyNote show={!mayWriteGroups} />

      {(pbxError || extError || rgError) && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('ExtensionsPage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      <StatsGrid
        columns={2}
        isLoading={extLoading || rgLoading}
        stats={[
          {
            title: t('ExtensionsPage.stats.extensions.title'),
            value: extError && !extRes ? '-' : allExtensions.length,
            icon: Hash,
            variant: 'primary',
            description: t('ExtensionsPage.stats.extensions.description'),
          },
          {
            title: t('ExtensionsPage.stats.ringGroups.title'),
            value: rgError && !rgRes ? '-' : allRingGroups.length,
            icon: Users,
            variant: 'info',
            description: t('ExtensionsPage.stats.ringGroups.description'),
          },
        ]}
      />

      <PageToolbar>
        <SearchBar
          value={searchQuery}
          resultCount={showsRingGroups ? filteredGroups.length : extensions.length}
          onChange={setSearchQuery}
          placeholder={t('ExtensionsPage.toolbar.searchPlaceholder')}
          className="w-full sm:w-auto"
        />
        <Select value={filterPBX} onValueChange={setFilterPBX}>
          <SelectTrigger aria-label={t('common:filterLabels.pbx')} className="w-full sm:w-auto sm:min-w-[200px] sm:max-w-[280px]">
            <SelectValue placeholder={t('ExtensionsPage.toolbar.allPbxSystems')} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('ExtensionsPage.toolbar.allPbxSystems')}</SelectItem>
            {pbxSystems.map((p) => (
              <SelectItem key={p.id} value={p.id}>
                {p.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSearchQuery('');
              setFilterPBX('all');
            }}
          >
            {t('ExtensionsPage.toolbar.clearFilters')}
          </Button>
        )}
      </PageToolbar>

      <PageTabs
        basePath="/voip/extensions"
        tabs={[
          {
            value: 'extensions',
            label: t('ExtensionsPage.tabs.extensions'),
            count: !extRes ? undefined : extensions.length,
            content: (
              <>
                <DataTable
                  data={extensions} searchQuery={searchQuery}
                  columns={extColumns}
                  isLoading={extLoading}
                  error={extError ? extLoadError : undefined}
                  onRetry={() => void refetchExt()}
                  selectable={mayWrite}
                  selectedRows={selectedExt}
                  onSelectionChange={setSelectedExt}
                  getRowLabel={(row) =>
                    [row.extension_number, row.display_name || row.caller_id_name].filter(Boolean).join(' ')
                  }
                  searchable={false}
                  itemName={t('ExtensionsPage.tableItemName.extensions')}
                  paginated
                  defaultPageSize={25}
                  getRowId={(row) => row.id}
                  emptyState={filterPBX !== 'all' ? <NoResultsState onClear={() => setFilterPBX('all')} /> : (
                    <EmptyState
                      icon={Phone}
                      title={t('ExtensionsPage.empty.extensions.title')}
                      description={t('ExtensionsPage.empty.extensions.description')}
                    />
                  )}
                />
                <BulkActionsBar
                  selectedCount={selectedExt.length}
                  onClear={() => setSelectedExt([])}
                  actions={[
                    {
                      label: t('ExtensionsPage.bulk.disableVm'),
                      icon: PowerOff,
                      disabled: !mayWriteAll('voip.manage_phones', selectedExt),
                      onClick: handleBulkDisableVoicemail,
                    },
                    {
                      label: t('ExtensionsPage.bulk.delete'),
                      icon: Trash2,
                      variant: 'destructive',
                      disabled: !mayWriteAll('voip.manage_phones', selectedExt),
                      onClick: handleBulkDeleteExtensions,
                    },
                  ]}
                />
              </>
            ),
          },
          {
            value: 'ringgroups',
            label: t('ExtensionsPage.tabs.ringGroups'),
            count: !rgRes ? undefined : filteredGroups.length,
            content: (
              <>
                <DataTable
                  data={filteredGroups}
                  searchQuery={searchQuery}
                  columns={rgColumns}
                  isLoading={rgLoading}
                  error={rgError ? rgLoadError : undefined}
                  onRetry={() => void refetchRG()}
                  selectable={mayWriteGroups}
                  selectedRows={selectedRG}
                  onSelectionChange={setSelectedRG}
                  getRowLabel={(row) => row.name || String(row.group_number ?? row.extension_number ?? '')}
                  searchable={false}
                  itemName={t('ExtensionsPage.tableItemName.ringGroups')}
                  paginated
                  defaultPageSize={15}
                  getRowId={(row) => row.id}
                  emptyState={filterPBX !== 'all' ? <NoResultsState onClear={() => setFilterPBX('all')} /> : (
                    <EmptyState icon={Phone} title={t('ExtensionsPage.empty.ringGroups.title')} />
                  )}
                />
                <BulkActionsBar
                  selectedCount={selectedRG.length}
                  onClear={() => setSelectedRG([])}
                  actions={[
                    {
                      label: t('ExtensionsPage.bulk.delete'),
                      icon: Trash2,
                      variant: 'destructive',
                      disabled: !mayWriteAll('voip.manage_phones', selectedRG) && !mayWriteAll('voip.manage_extensions', selectedRG),
                      onClick: handleBulkDeleteRingGroups,
                    },
                  ]}
                />
              </>
            ),
          },
        ] satisfies PageTab[]}
      />

      {/* Add Ring Group dialog, mirrors the PBX extension-create form. */}
      <Dialog open={showRgDialog} onOpenChange={(o) => { if (!createRgMutation.isPending) setShowRgDialog(o); }}>
        <DialogContent className="sm:max-w-[480px]">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Users className="h-5 w-5" />
              {t('VoIPPage.ringGroupsTab.addRingGroup')}
            </DialogTitle>
            <DialogDescription>
              {t('VoIPPage.ringGroupsTab.cardDescription')}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createRgMutation.mutate(); }}>
          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label>{t('ExtensionsPage.columns.pbx')}<RequiredMark /></Label>
              <Select
                value={rgForm.pbx_id}
                onValueChange={(v) => setRgForm((f) => ({ ...f, pbx_id: v }))}
              >
                <SelectTrigger aria-required="true" aria-label={t('ExtensionsPage.columns.pbx')}>
                  <SelectValue placeholder={t('ExtensionsPage.ringGroupDialog.choosePbx')} />
                </SelectTrigger>
                <SelectContent>
                  {pbxSystems.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      {p.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-2">
                <Label>{t('VoIPPage.ringGroupDialog.groupNumber')}<RequiredMark /></Label>
                <CheckedInput check="dialNumber" required inputMode="numeric" aria-label={t('VoIPPage.ringGroupDialog.groupNumber')}
                  placeholder="600"
                  value={rgForm.group_number}
                  onChange={(e) => setRgForm((f) => ({ ...f, group_number: e.target.value }))}
                />
              </div>
              <div className="space-y-2">
                <Label>{t('ExtensionsPage.columns.ringTime')}</Label>
                <IntegerInput aria-label={t('ExtensionsPage.columns.ringTime')}
                  min={1}
                  max={300}
                  value={rgForm.ring_time}
                  onValueChange={(n) => setRgForm((f) => ({ ...f, ring_time: n }))}
                />
              </div>
            </div>
            <div className="space-y-2">
              <Label>{t('VoIPPage.ringGroupDialog.name')}<RequiredMark /></Label>
              <Input required aria-label={t('VoIPPage.ringGroupDialog.name')}
                value={rgForm.name}
                onChange={(e) => setRgForm((f) => ({ ...f, name: e.target.value }))}
              />
            </div>
            <div className="space-y-2">
              <Label>{t('ExtensionsPage.columns.strategy')}</Label>
              <Select
                value={rgForm.ring_strategy}
                onValueChange={(v) => setRgForm((f) => ({ ...f, ring_strategy: v }))}
              >
                <SelectTrigger aria-label={t('ExtensionsPage.columns.strategy')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {FREEPBX_RING_GROUP_STRATEGIES.map((s) => (
                    <SelectItem key={s} value={s}>{ringStrategyLabel(t, s)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>{t('ExtensionsPage.columns.members')}</Label>
              <Input aria-label={t('ExtensionsPage.columns.members')}
                placeholder="100, 101, 102"
                value={rgForm.members}
                onChange={(e) => setRgForm((f) => ({ ...f, members: e.target.value }))}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowRgDialog(false)}>
              {t('common:cancel')}
            </Button>
            <Button
              type="submit"
              disabled={
                !rgForm.pbx_id ||
                !rgForm.group_number.trim() ||
                netProblem('dialNumber', rgForm.group_number) ||
                !rgForm.name.trim() ||
                createRgMutation.isPending
              }
            >
              {createRgMutation.isPending ? t('common:loading') : t('common:create')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
