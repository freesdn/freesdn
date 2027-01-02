// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Phone Fleet List Page
 *
 * Full GDMS-style phone fleet table with:
 *  - Advanced filters (lifecycle, vendor, template, status, search)
 *  - Bulk operations (reboot, provision, firmware)
 *  - Lifecycle actions (onboard, decommission, maintenance)
 *  - Grid + Table views
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { refreshPhones } from './refreshPhones';
import { isPhoneOnline } from './phoneOnline';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useUIStore } from '@/stores';
import { useSiteStore } from '@/stores/siteStore';
import { useSiteAtOpening } from '@/hooks/useSiteAtOpening';
import {
  Phone, Plus, Upload, Wrench, XCircle,
  MoreHorizontal, Radar, Power, Settings,
  Eye, Trash2, CheckCircle, LayoutGrid, List,
  Plug, Loader2, AlertCircle, Wifi, WifiOff, KeyRound,
  Shield, Monitor, Hash, Globe, EyeOff, AlertTriangle,
  Link2,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Skeleton } from '@/components/ui/skeleton';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { EmptyState, ErrorState, NoResultsState } from '@/components/ui/empty-state';
import { Badge } from '@/components/ui/badge';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter,
  DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { Label, RequiredMark } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { voipApi, type BulkPhoneResult } from '@/lib/api';
import { useMayWrite, useMayWriteAt, ViewOnlyNote } from '@/components/auth/writeAccess';
import { PageHeader, PageToolbar } from '@/components/layout';
import { StatsGrid } from '@/components/ui/stats-grid';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { SearchBar } from '@/components/ui/search-bar';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { Download } from 'lucide-react';
import { PhoneStatusBadge, LifecycleBadge, ProvisionBadge, SIPIndicator, VendorLabel, formatTimeAgo } from './components';
import type { VoIPPhone } from './types';
import { rebootOutcomeKey } from './rebootOutcome';
import { getApiErrorMessage } from '@/lib/api/errors';
import { summariseBulkDelete } from '@/lib/bulk-result';
import { vendorLabel } from '@/components/ui/type-badge';
import { PRESSABLE_FOCUS, opensPage } from '@/lib/pressable';
import { cn, trimFormText } from '@/lib/utils';
import { useMinuteTick } from '@/hooks/useMinuteTick';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useViewPreference } from '@/hooks/useViewPreference';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import { formatPercent } from '@/lib/number';
import { localDate } from '@/lib/localInput';

import { pollUntilFinal } from '@/lib/api/liveRead';
import { wholeList } from '@/lib/api/readAllPages';
import { everyPhoneTemplate } from './voipQueries';
const EMPTY_NEW_PHONE = { name: '', mac_address: '', ip_address: '', vendor: 'grandstream', model: '', location: '' };

export default function PhonesListPage() {
  // Relative times ("5m ago") move on with the clock.
  useMinuteTick();
  const { t } = useTranslation('voip');
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const { toast } = useToast();
  const confirm = useConfirm();
  // The server's own rule for every change here (modules/voip/api.py).
  const mayWrite = useMayWrite('voip.manage_phones');
  // A row goes by its own site; deleting removes a record, which takes an "admin" level there.
  const mayWriteAt = useMayWriteAt();

  const [search, setSearch] = useState('');
  const [filterLifecycle, setFilterLifecycle] = useState(searchParams.get('lifecycle') || 'all');
  const [filterVendor, setFilterVendor] = useRememberedState<string>('filterVendor', 'all');
  const [filterStatus, setFilterStatus] = useRememberedState<string>('filterStatus', 'all');
  const [viewMode, setViewMode] = useViewPreference('phones', 'table', ['table', 'grid'] as const);
  const [showAddDialog, setShowAddDialog] = useState(searchParams.get('action') === 'add');
  // The address asks for the dialog once: left there, a reload or the browser's Back opened it again.
  useEffect(() => {
    if (!searchParams.has('action')) return;
    setSearchParams((now) => { now.delete('action'); return now; }, { replace: true });
  }, [searchParams, setSearchParams]);
  const [showOnboardDialog, setShowOnboardDialog] = useState(false);
  const [showBulkConnectDialog, setShowBulkConnectDialog] = useState(false);
  const [selectedPhone, setSelectedPhone] = useState<VoIPPhone | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkConnectCreds, setBulkConnectCreds] = useState({ username: 'admin', password: '' });
  const [showBulkPassword, setShowBulkPassword] = useState(false);
  const [bulkConnectResults, setBulkConnectResults] = useState<any>(null);
  // Phones a bulk action left with something to know: a failure, or a configuration that lacks something.
  const [bulkNotes, setBulkNotes] = useState<{ name: string; text: string }[]>([]);

  // Site context
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const newPhoneSite = useSiteAtOpening(showAddDialog);

  // ── Queries ──

  const { data: phonesRes, isLoading, isError: phonesError, error: phonesFailure, refetch } = useQuery({
    queryKey: ['voip-phones', filterLifecycle, filterVendor, filterStatus, search, { siteId: selectedSiteId }],
    queryFn: () => wholeList<VoIPPhone>(500, (offset) => voipApi.getPhones({
      limit: 500,
      offset,
      ...(selectedSiteId ? { site_id: selectedSiteId } : {}),
      status: filterStatus !== 'all' ? filterStatus : undefined,
      lifecycle_state: filterLifecycle !== 'all' ? filterLifecycle : undefined,
      vendor: filterVendor !== 'all' ? filterVendor : undefined,
      search: search || undefined,
    } as any)),
    refetchInterval: pollUntilFinal(30_000),
    staleTime: 10_000,
  });

  const phones: VoIPPhone[] = phonesRes?.data?.items ?? [];

  const { data: templatesRes, isError: templatesError } = useQuery({
    queryKey: ['voip-templates', 'names'],
    queryFn: () => everyPhoneTemplate(),
    staleTime: 60_000,
  });
  const templates = templatesRes?.data?.items ?? [];

  // ── Mutations ──

  const deleteMutation = useMutation({
    mutationFn: (id: string) => voipApi.deletePhone(id),
    onSuccess: () => refreshPhones(queryClient),
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.deleteFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const onboardMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => voipApi.onboardPhone(id, data),
    onSuccess: () => {
      refreshPhones(queryClient);
      setShowOnboardDialog(false);
      setSelectedPhone(null);
    },
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.onboardFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const decommissionMutation = useMutation({
    mutationFn: (id: string) => voipApi.decommissionPhone(id),
    onSuccess: () => refreshPhones(queryClient),
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.decommissionFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const maintenanceMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => voipApi.toggleMaintenance(id, enabled),
    onSuccess: () => refreshPhones(queryClient),
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.maintenanceFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const provisionMutation = useMutation({
    mutationFn: (id: string) => voipApi.provisionPhone(id, { force: true }),
    onSuccess: (res: any) => {
      refreshPhones(queryClient);
      // A phone that refused the reboot only fetches its new config if it
      // restarts inside the 15-minute provisioning window.
      if (res?.data?.rebooted === false) {
        toast({ title: t(rebootOutcomeKey(res.data.reboot_error)), variant: 'destructive' });
      }
      // The configuration was written, but without the password the phone registers with.
      if (res?.data?.sip_password_note) {
        toast({ title: t('PhoneDetailPage.toasts.noSipPassword'), description: res.data.sip_password_note, variant: 'destructive', duration: 15_000 });
      }
    },
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.provisionFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // A bulk reboot answers with the reboots queued (not phones back up), a bulk provision with the configurations
  // generated; either can leave some phones out, and the toast counts them.
  const bulkOutcome = (r: BulkPhoneResult | undefined, titleKey: string, descKey?: string) => {
    if (!r) return;
    const missed = r.failed + r.skipped;
    toast({
      title: t(titleKey, { succeeded: r.succeeded, total: r.total, count: r.total }),
      description: missed ? t('PhonesListPage.toasts.bulkMissed', { failed: r.failed, skipped: r.skipped }) : descKey ? t(descKey) : undefined,
      variant: r.failed ? 'destructive' : undefined,
    });
    const nameOf = (row: Record<string, string | undefined>) => phones.find((p) => p.id === row.phone_id)?.name || row.mac || row.phone_id || '-';
    setBulkNotes([
      ...(r.errors ?? []).map((row) => ({ name: nameOf(row), text: row.error })),
      ...(r.warnings ?? []).map((row) => ({ name: nameOf(row), text: row.warning ?? '' })),
    ].filter((row) => row.text));
  };

  const readOnlyMode = useUIStore((s) => s.readOnlyMode);
  const bulkRebootMutation = useMutation({
    mutationFn: (ids: string[]) => voipApi.bulkReboot(ids),
    onSuccess: (res) => {
      refreshPhones(queryClient);
      bulkOutcome(res?.data, 'PhonesListPage.toasts.bulkRebootQueued');
    },
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.bulkRebootFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const bulkProvisionMutation = useMutation({
    mutationFn: (ids: string[]) => voipApi.bulkProvision(ids),
    onSuccess: (res) => {
      refreshPhones(queryClient);
      bulkOutcome(res?.data, 'PhonesListPage.toasts.bulkProvisionDone', 'PhonesListPage.toasts.bulkProvisionDesc');
    },
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.bulkProvisionFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  const ask = useAskedRequest();
  const bulkConnectMutation = useMutation({
    mutationFn: ({ ids, username, password }: { ids: string[]; username: string; password: string }) =>
      ask((confirmed) => voipApi.bulkConnect(ids, username, password, confirmed)),
    onSuccess: (res) => {
      if (!res) return;
      const data = res.data;
      setBulkConnectResults(data);
      refreshPhones(queryClient);
      toast({
        title: t('PhonesListPage.toasts.bulkConnectComplete.title'),
        description: t('PhonesListPage.toasts.bulkConnectComplete.description', {
          succeeded: data.succeeded,
          failed: data.failed,
          skipped: data.skipped,
        }),
      });
    },
    onError: (err: any) => {
      toast({
        title: t('PhonesListPage.toasts.bulkConnectFailed'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  // ── Add Phone Dialog State ──
  const [newPhone, setNewPhone] = useState(EMPTY_NEW_PHONE);
  // A Cancel kept what was typed; the next Add phone opened with it.
  const openAddPhone = () => {
    setNewPhone(EMPTY_NEW_PHONE);
    setShowAddDialog(true);
  };

  const createMutation = useMutation({
    mutationFn: (data: any) => voipApi.createPhone(data),
    onSuccess: () => {
      refreshPhones(queryClient);
      setShowAddDialog(false);
      setNewPhone(EMPTY_NEW_PHONE);
    },
    onError: (err: any) => toast({ title: t('PhonesListPage.toasts.createFailed'), description: getApiErrorMessage(err), variant: 'destructive' }),
  });

  // Auto-link discovered phones to PBX extensions in one click.
  // Match rule: phone.sip_registrar → pbx.ip_address AND
  // phone.sip_user_id → extension.extension_number. Re-running is
  // safe, already-linked phones are skipped server-side.
  const autoLinkMutation = useMutation({
    mutationFn: () => voipApi.autoLinkPhones({
      site_id: selectedSiteId || undefined,
    }),
    onSuccess: (res: any) => {
      const d = res?.data;
      const counts = d?.counts || {};
      const linked = counts.linked || 0;
      // A phone whose PBX address matches two PBX systems is left out as well (conflicts).
      const skipped = (counts.skipped || 0) + (counts.conflicts || 0);
      const alreadyLinked = counts.already_linked || 0;
      refreshPhones(queryClient);
      if (linked > 0) {
        toast({
          title: t('PhonesListPage.toasts.autoLink.linked.title', { count: linked }),
          description: t('PhonesListPage.toasts.autoLink.linked.description', { alreadyLinked, skipped }),
        });
      } else if (alreadyLinked > 0 && skipped > 0) {
        toast({
          title: t('PhonesListPage.toasts.autoLink.none.title'),
          description: t('PhonesListPage.toasts.autoLink.linked.description', { alreadyLinked, skipped }),
        });
      } else if (alreadyLinked > 0) {
        toast({
          title: t('PhonesListPage.toasts.autoLink.allLinked.title'),
          description: t('PhonesListPage.toasts.autoLink.allLinked.description', { count: alreadyLinked, alreadyLinked }),
        });
      } else {
        toast({
          title: t('PhonesListPage.toasts.autoLink.none.title'),
          description: skipped > 0
            ? t('PhonesListPage.toasts.autoLink.none.skipped', { count: skipped, skipped })
            : t('PhonesListPage.toasts.autoLink.none.noSip'),
        });
      }
    },
    onError: (err: any) => toast({
      title: t('PhonesListPage.toasts.autoLink.failed'),
      description: getApiErrorMessage(err),
      variant: 'destructive',
    }),
  });

  // ── Onboard Dialog State ──
  const [onboardData, setOnboardData] = useState({
    name: '', config_template_id: '', location: '',
  });

  // ── CSV export · serialize the loaded phone rows client-side ──

  function exportPhonesCsv() {
    if (phones.length === 0) return;
    const headers = ['name', 'status', 'lifecycle_state', 'ip_address', 'mac_address', 'vendor', 'model', 'extension', 'firmware_version', 'location', 'last_seen'];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const escape = (v: unknown) => escapeCell(v);
    const rows = phones.map((p) => [
      p.name, p.status, p.lifecycle_state, p.ip_address, p.mac_address, p.vendor, p.model, p.extension, p.firmware_version, p.location, p.last_seen,
    ].map(escape).join(','));
    const csv = [headers.join(','), ...rows].join('\n');
    downloadCsv(`phones-${localDate()}.csv`, csv);
  }

  // ── Bulk delete · confirm + per-phone delete with a summary toast ──

  // Names for the confirmation list; a selected phone no longer in the
  // current page of results still shows by its id.
  function selectedPhoneNames(ids: string[]): string[] {
    return ids.map((id) => {
      const phone = phones.find((p) => p.id === id);
      return phone?.name || phone?.mac_address || id;
    });
  }

  async function handleBulkDelete() {
    if (selectedIds.length === 0) return;
    const ids = selectedIds;
    const confirmed = await confirm({
      title: t('PhonesListPage.confirm.bulkDelete.title', { count: ids.length }),
      description: t('PhonesListPage.confirm.bulkDelete.body'),
      count: ids.length,
      items: selectedPhoneNames(ids),
      confirmLabel: t('PhonesListPage.confirm.bulkDelete.action'),
      destructive: true,
    });
    if (!confirmed) return;
    const results = await Promise.allSettled(ids.map((id) => voipApi.deletePhone(id)));
    const summary = summariseBulkDelete(results, t);
    refreshPhones(queryClient);
    setSelectedIds([]);
    toast({
      title: t('PhonesListPage.toasts.bulkDelete.title'),
      description: summary.description,
      variant: summary.failed > 0 ? 'destructive' : undefined,
    });
  }

  // ── Column defs ──

  const columns: DataTableColumn<VoIPPhone>[] = useMemo(() => [
    {
      id: 'name',
      header: t('PhonesListPage.columns.device'),
      cell: (row) => (
        <div className="flex flex-col gap-0.5">
          <span title={row.name || row.mac_address || t('PhonesListPage.unnamed')} className="font-medium truncate max-w-[200px]">{row.name || row.mac_address || t('PhonesListPage.unnamed')}</span>
          <span className="text-xs text-muted-foreground">{row.model || row.vendor || ''}</span>
        </div>
      ),
      sortable: true,
    },
    {
      id: 'status',
      header: t('PhonesListPage.columns.status'),
      cell: (row) => (
        <div className="flex flex-col gap-1">
          <PhoneStatusBadge status={row.status} />
          <SIPIndicator registered={row.sip_registered} />
        </div>
      ),
    },
    {
      id: 'lifecycle',
      header: t('PhonesListPage.columns.lifecycle'),
      cell: (row) => <LifecycleBadge state={row.lifecycle_state} />,
    },
    {
      id: 'ip_mac',
      header: t('PhonesListPage.columns.network'),
      cell: (row) => (
        <div className="flex flex-col gap-0.5 text-xs font-mono">
          {row.ip_address && <span>{row.ip_address}</span>}
          {row.mac_address && <span className="text-muted-foreground">{row.mac_address}</span>}
        </div>
      ),
    },
    {
      id: 'vendor',
      header: t('PhonesListPage.columns.vendor'),
      cell: (row) => <VendorLabel vendor={row.vendor} />,
    },
    {
      id: 'extension',
      header: t('PhonesListPage.columns.extension'),
      cell: (row) => {
        // ``extension`` + ``extension_display`` populated when the
        // phone is linked to a FreePBX extension via auto-link or
        // manual onboard. Falls back to ``sip_user`` (what the phone
        // reports it's *trying* to register as) so the operator can
        // tell when a phone is registered but not yet bound.
        if (row.extension) {
          return (
            <div className="flex flex-col gap-0.5">
              <span className="font-mono text-sm">{row.extension}</span>
              {row.extension_display && row.extension_display !== row.extension && (
                <span title={row.extension_display} className="text-xs text-muted-foreground truncate max-w-[160px]">
                  {row.extension_display}
                </span>
              )}
              {row.pbx_system_name && (
                <span className="text-[10px] text-muted-foreground truncate max-w-[160px]" title={t('PhonesListPage.extension.onPbx', { name: row.pbx_system_name })}>
                  {t('PhonesListPage.extension.onPbx', { name: row.pbx_system_name })}
                </span>
              )}
            </div>
          );
        }
        if (row.sip_user) {
          return (
            <div className="flex flex-col gap-0.5">
              <span className="font-mono text-sm text-muted-foreground">{row.sip_user}</span>
              <span className="text-[10px] text-warning">{t('PhonesListPage.extension.unlinked')}</span>
            </div>
          );
        }
        return <span className="text-xs text-muted-foreground">-</span>;
      },
    },
    {
      id: 'firmware',
      header: t('PhonesListPage.columns.firmware'),
      cell: (row) => (
        <span className="text-xs font-mono">{row.firmware_version || '-'}</span>
      ),
    },
    {
      id: 'provision',
      header: t('PhonesListPage.columns.provisioning'),
      cell: (row) => <ProvisionBadge status={row.provision_status} />,
    },
    {
      id: 'location',
      header: t('PhonesListPage.columns.location'),
      accessorKey: 'location',
      cell: (row) => <span title={row.location || '-'} className="text-sm truncate max-w-[120px]">{row.location || '-'}</span>,
    },
    {
      id: 'last_seen',
      header: t('PhonesListPage.columns.lastSeen'),
      cell: (row) => <span className="text-xs text-muted-foreground">{formatTimeAgo(row.last_seen)}</span>,
    },
    {
      id: 'actions',
      header: '',
      cell: (row) => (
        // The row opens the phone on click. Without this, opening the menu
        // or choosing any item in it (React bubbles portal events to the
        // row) also navigated to the phone's page.
        <div onClick={(e) => e.stopPropagation()}>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon" className="h-8 w-8" aria-label={t('PhonesListPage.rowActions.menuFor', { name: row.name || row.mac_address })} title={t('PhonesListPage.rowActions.menuFor', { name: row.name || row.mac_address })}>
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={() => navigate(`/voip/phones/${row.id}`)}>
              <Eye className="h-4 w-4 mr-2" /> {t('PhonesListPage.rowActions.viewDetails')}
            </DropdownMenuItem>
            {row.lifecycle_state === 'discovered' && (
              <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id)} onClick={() => { setSelectedPhone(row); setShowOnboardDialog(true); setOnboardData({ name: row.name || '', config_template_id: '', location: row.location || '' }); }}>
                <Upload className="h-4 w-4 mr-2" /> {t('PhonesListPage.rowActions.onboard')}
              </DropdownMenuItem>
            )}
            {/* Onboarding leaves a phone in "onboarding": provisioning it is the next step. */}
            {(row.lifecycle_state === 'managed' || row.lifecycle_state === 'onboarding') && (
                <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id) || provisionMutation.isPending} onClick={async () => {
                  // Provisioning reboots the phone, so it asks first, as Reboot does.
                  const ok = await confirm({
                    title: t('PhoneDetailPage.confirmProvision.title', { name: row.name || row.mac_address || row.id }),
                    description: t('PhoneDetailPage.confirmProvision.body'),
                    confirmLabel: t('PhoneDetailPage.confirmProvision.action'),
                  });
                  if (ok) provisionMutation.mutate(row.id);
                }}>
                  <Settings className="h-4 w-4 mr-2" /> {row.lifecycle_state === 'managed' ? t('PhonesListPage.rowActions.reprovision') : t('PhoneDetailPage.actions.provision')}
                </DropdownMenuItem>
            )}
            {row.lifecycle_state === 'managed' && (
                <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id) || maintenanceMutation.isPending} onClick={() => maintenanceMutation.mutate({ id: row.id, enabled: true })}>
                  <Wrench className="h-4 w-4 mr-2" /> {t('PhonesListPage.rowActions.maintenanceMode')}
                </DropdownMenuItem>
            )}
            {row.lifecycle_state === 'maintenance' && (
              <DropdownMenuItem disabled={!mayWriteAt('voip.manage_phones', row.site_id) || maintenanceMutation.isPending} onClick={() => maintenanceMutation.mutate({ id: row.id, enabled: false })}>
                <CheckCircle className="h-4 w-4 mr-2" /> {t('PhonesListPage.rowActions.exitMaintenance')}
              </DropdownMenuItem>
            )}
            <DropdownMenuSeparator />
            {row.lifecycle_state !== 'decommissioned' && (
            <DropdownMenuItem
              disabled={!mayWriteAt('voip.manage_phones', row.site_id)}
              onClick={async () => {
                const name = row.name || row.mac_address || row.id;
                const ok = await confirm({
                  title: t('PhonesListPage.confirm.decommission.title', { name }),
                  description: t('PhonesListPage.confirm.decommission.body'),
                  confirmLabel: t('PhonesListPage.confirm.decommission.action'),
                  destructive: true,
                });
                if (ok) decommissionMutation.mutate(row.id);
              }}
              className="text-warning focus:text-warning"
            >
              <XCircle className="h-4 w-4 mr-2" /> {t('PhonesListPage.rowActions.decommission')}
            </DropdownMenuItem>
            )}
            <DropdownMenuItem
              disabled={!mayWriteAt('voip.manage_phones', row.site_id, 'admin')}
              onClick={async () => {
                const name = row.name || row.mac_address || row.id;
                const ok = await confirm({
                  title: t('PhonesListPage.confirm.delete.title', { name }),
                  description: t('PhonesListPage.confirm.bulkDelete.body'),
                  items: [name],
                  confirmLabel: t('PhonesListPage.confirm.delete.action'),
                  destructive: true,
                });
                if (ok) deleteMutation.mutate(row.id);
              }}
              className="text-destructive focus:text-destructive"
            >
              <Trash2 className="h-4 w-4 mr-2" /> {t('PhonesListPage.rowActions.delete')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        </div>
      ),
    },
  ], [t, navigate, provisionMutation, maintenanceMutation, decommissionMutation, deleteMutation, confirm, mayWriteAt]);

  // ── Render ──

  // ── Stats ──
  const onlineCount = phones.filter((p) => isPhoneOnline(p.status)).length;
  // A failed first read has no phones to count: say so rather than 0.
  const phonesUnknown = phonesError && !phonesRes;
  const phoneCount = (n: number): number | string => (phonesUnknown ? '-' : n);
  const managedCount = phones.filter((p) => p.lifecycle_state === 'managed').length;
  const sipRegisteredCount = phones.filter((p) => p.sip_registered).length;
  const hasActiveFilters =
    search !== '' || filterLifecycle !== 'all' || filterVendor !== 'all' || filterStatus !== 'all';
  // Filters that match nothing say so, rather than "No phones found" with Add and Discover. The grid view shows the
  // same state: it used to show nothing at all.
  const emptyState = phonesError ? (
    <ErrorState error={phonesFailure} onRetry={() => void refetch()} />
  ) : hasActiveFilters ? (
    <NoResultsState
      searchQuery={search || undefined}
      onClear={() => { setSearch(''); setFilterLifecycle('all'); setFilterVendor('all'); setFilterStatus('all'); }}
    />
  ) : (
    <EmptyState
      icon={Phone}
      title={t('PhonesListPage.empty.title')}
      action={mayWrite ? { label: t('PhonesListPage.actions.addPhone'), onClick: openAddPhone, icon: Plus } : undefined}
      secondaryAction={{ label: t('PhonesListPage.empty.discoverDevices'), onClick: () => navigate('/voip/discovery') }}
    />
  );

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Phone}
        title={t('PhonesListPage.header.title')}
        description={t('PhonesListPage.header.description', { count: isLoading || phonesUnknown ? ('-' as unknown as number) : phones.length })}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        primaryAction={{ label: t('PhonesListPage.actions.addPhone'), icon: Plus, onClick: openAddPhone, disabled: !mayWrite }}
        secondaryActions={[
          {
            label: autoLinkMutation.isPending ? t('PhonesListPage.actions.linking') : t('PhonesListPage.actions.autoLink'),
            icon: Link2,
            onClick: () => autoLinkMutation.mutate(),
            disabled: !mayWrite || autoLinkMutation.isPending,
          },
          { label: t('PhonesListPage.actions.discover'), icon: Radar, onClick: () => navigate('/voip/discovery') },
          { label: t('PhonesListPage.actions.export'), icon: Download, onClick: exportPhonesCsv, disabled: phones.length === 0 },
        ]}
      />

      <ViewOnlyNote show={!mayWrite} />

      {(phonesError || templatesError) && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-4 flex items-center gap-3">
            <AlertTriangle className="h-5 w-5 text-destructive" />
            <span className="text-sm">{t('PhonesListPage.errors.partialLoad')}</span>
          </CardContent>
        </Card>
      )}

      <StatsGrid
        columns={4}
        isLoading={isLoading}
        stats={[
          {
            title: t('PhonesListPage.stats.totalPhones.title'),
            value: phoneCount(phones.length),
            icon: Phone,
            variant: 'primary',
            description: hasActiveFilters ? t('PhonesListPage.stats.totalPhones.filtered') : t('PhonesListPage.stats.totalPhones.description'),
          },
          {
            title: t('PhonesListPage.stats.online.title'),
            value: phoneCount(onlineCount),
            icon: Wifi,
            variant: 'success',
            description: phonesUnknown ? undefined : phones.length > 0
              ? t('PhonesListPage.stats.online.reachable', { percent: Math.round((onlineCount / phones.length) * 100) })
              : t('PhonesListPage.stats.online.noPhones'),
          },
          {
            title: t('PhonesListPage.stats.managed.title'),
            value: phoneCount(managedCount),
            icon: CheckCircle,
            variant: 'info',
            description: t('PhonesListPage.stats.managed.description'),
          },
          {
            title: t('PhonesListPage.stats.sipRegistered.title'),
            value: phoneCount(sipRegisteredCount),
            icon: Plug,
            variant: 'success',
            description: t('PhonesListPage.stats.sipRegistered.description'),
          },
        ]}
      />

      <PageToolbar>
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder={t('PhonesListPage.filters.searchPlaceholder')}
          className="w-full sm:w-auto"
          resultCount={phonesRes?.data?.total ?? phones.length} resultsPending={isLoading}
        />
        <Select value={filterLifecycle} onValueChange={setFilterLifecycle}>
          <SelectTrigger aria-label={t('common:filterLabels.state')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]"><SelectValue placeholder={t('PhonesListPage.filters.lifecycle.placeholder')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('PhonesListPage.filters.lifecycle.all')}</SelectItem>
            <SelectItem value="discovered">{t('PhonesListPage.filters.lifecycle.discovered')}</SelectItem>
            <SelectItem value="onboarding">{t('PhonesListPage.filters.lifecycle.onboarding')}</SelectItem>
            <SelectItem value="managed">{t('PhonesListPage.filters.lifecycle.managed')}</SelectItem>
            <SelectItem value="maintenance">{t('PhonesListPage.filters.lifecycle.maintenance')}</SelectItem>
            <SelectItem value="firmware_updating">{t('PhonesListPage.filters.lifecycle.firmwareUpdating')}</SelectItem>
            <SelectItem value="decommissioned">{t('PhonesListPage.filters.lifecycle.decommissioned')}</SelectItem>
          </SelectContent>
        </Select>
        <Select value={filterVendor} onValueChange={setFilterVendor}>
          <SelectTrigger aria-label={t('common:filterLabels.vendor')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]"><SelectValue placeholder={t('PhonesListPage.filters.vendor.placeholder')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('PhonesListPage.filters.vendor.all')}</SelectItem>
            <SelectItem value="grandstream">Grandstream</SelectItem>
            <SelectItem value="yealink">Yealink</SelectItem>
            <SelectItem value="polycom">Polycom</SelectItem>
            <SelectItem value="cisco">Cisco</SelectItem>
            <SelectItem value="fanvil">Fanvil</SelectItem>
          </SelectContent>
        </Select>
        <Select value={filterStatus} onValueChange={setFilterStatus}>
          <SelectTrigger aria-label={t('common:filterLabels.status')} className="w-full sm:w-auto sm:min-w-[140px] sm:max-w-[280px]"><SelectValue placeholder={t('PhonesListPage.filters.status.placeholder')} /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t('PhonesListPage.filters.status.all')}</SelectItem>
            <SelectItem value="online">{t('PhonesListPage.filters.status.online')}</SelectItem>
            <SelectItem value="offline">{t('PhonesListPage.filters.status.offline')}</SelectItem>
            <SelectItem value="in_call">{t('PhonesListPage.filters.status.inCall')}</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSearch('');
              setFilterLifecycle('all');
              setFilterVendor('all');
              setFilterStatus('all');
            }}
          >
            {t('PhonesListPage.filters.clear')}
          </Button>
        )}
        <div className="ml-auto flex items-center gap-2">
          <Button
            aria-pressed={viewMode === 'table'}
            variant={viewMode === 'table' ? 'default' : 'outline'}
            size="icon" className="h-8 w-8"
            onClick={() => setViewMode('table')}
            aria-label={t('PhonesListPage.viewMode.table')} title={t('PhonesListPage.viewMode.table')}
          >
            <List className="h-4 w-4" />
          </Button>
          <Button
            aria-pressed={viewMode === 'grid'}
            variant={viewMode === 'grid' ? 'default' : 'outline'}
            size="icon" className="h-8 w-8"
            // The tiles show no ticks: a selection kept from the table would be taken by the bulk bar unseen.
            onClick={() => { setSelectedIds([]); setViewMode('grid'); }}
            aria-label={t('PhonesListPage.viewMode.grid')} title={t('PhonesListPage.viewMode.grid')}
          >
            <LayoutGrid className="h-4 w-4" />
          </Button>
        </div>
      </PageToolbar>

      {/* Table View */}
      {viewMode === 'grid' && phones.length === 0 && !isLoading ? (
        emptyState
      ) : viewMode === 'table' ? (
        <DataTable
          data={phones} searchQuery={search}
          columns={columns}
          isLoading={isLoading}
          selectable={mayWrite}
          selectedRows={phones.filter((p) => selectedIds.includes(p.id))}
          onSelectionChange={(rows) => setSelectedIds(rows.map((r) => r.id))}
          getRowId={(row) => row.id}
          getRowLabel={(row) => row.name || row.mac_address || row.id}
          onRowClick={(row) => navigate(`/voip/phones/${row.id}`)}
          rowHref={(row) => `/voip/phones/${row.id}`}
          searchable={false}
          itemName={t('PhonesListPage.itemName.phones')}
          paginated
          defaultPageSize={25}
          emptyState={emptyState}
        />
      ) : isLoading ? (
        <div role="status" aria-label={t('common:loading')} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-36 w-full rounded-lg" />)}
        </div>
      ) : (
        /* Grid View */
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
          {phones.map((phone) => (
            <Card key={phone.id} className={cn('cursor-pointer hover:border-primary/40 transition-colors', PRESSABLE_FOCUS)}
              {...opensPage(`/voip/phones/${phone.id}`, navigate)}>
              <CardContent noOffset className="p-4 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex-1 min-w-0">
                    <p title={phone.name || phone.mac_address || t('PhonesListPage.unnamed')} className="font-medium truncate">{phone.name || phone.mac_address || t('PhonesListPage.unnamed')}</p>
                    <p className="text-xs text-muted-foreground">{phone.model || vendorLabel(phone.vendor)}</p>
                  </div>
                  <PhoneStatusBadge status={phone.status} />
                </div>
                <div className="flex items-center gap-2">
                  <LifecycleBadge state={phone.lifecycle_state} />
                  <SIPIndicator registered={phone.sip_registered} />
                </div>
                <div className="text-xs text-muted-foreground space-y-0.5 font-mono">
                  {phone.ip_address && <p>{phone.ip_address}</p>}
                  {phone.mac_address && <p>{phone.mac_address}</p>}
                </div>
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <VendorLabel vendor={phone.vendor} />
                  <span>{formatTimeAgo(phone.last_seen)}</span>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <BulkActionsBar
        selectedCount={selectedIds.length}
        itemName={t('PhonesListPage.itemName.phone')}
        onClear={() => setSelectedIds([])}
        actions={[
          {
            label: t('PhonesListPage.bulkActions.connect'),
            icon: Plug,
            onClick: () => {
              setBulkConnectResults(null);
              setBulkConnectCreds({ username: 'admin', password: '' });
              setShowBulkPassword(false);
              setShowBulkConnectDialog(true);
            },
          },
          {
            label: t('PhonesListPage.bulkActions.reboot'),
            icon: Power,
            // One phone at a view-only site and the server refuses the whole batch.
            disabled: !phones.filter((p) => selectedIds.includes(p.id)).every((p) => mayWriteAt('voip.manage_phones', p.site_id)),
            // Confirm first. This fired straight from the bulk bar with no
            // prompt; the backend's required confirm flag (which the client
            // never sent) was the only thing preventing a one-click fleet-wide
            // reboot. Same confirmation dialog the bulk-delete action above
            // uses.
            onClick: async () => {
              // In read-only mode the server queues the reboots and the worker refuses each one, which nobody is told.
              if (readOnlyMode) {
                toast({ title: t('PhonesListPage.toasts.bulkRebootFailed'), description: t('PhonesListPage.readOnlyReboot'), variant: 'destructive' });
                return;
              }
              const ids = selectedIds;
              const confirmed = await confirm({
                title: t('PhonesListPage.confirm.bulkReboot.title', { count: ids.length }),
                description: t('PhonesListPage.confirm.bulkReboot.body'),
                count: ids.length,
                items: selectedPhoneNames(ids),
                confirmLabel: t('PhonesListPage.confirm.bulkReboot.action'),
                destructive: true,
              });
              if (!confirmed) return;
              bulkRebootMutation.mutate(ids);
            },
          },
          {
            label: t('PhonesListPage.bulkActions.provision'),
            icon: Upload,
            onClick: () => bulkProvisionMutation.mutate(selectedIds),
          },
          {
            label: t('PhonesListPage.bulkActions.delete'),
            icon: Trash2,
            variant: 'destructive',
            disabled: !phones.filter((p) => selectedIds.includes(p.id)).every((p) => mayWriteAt('voip.manage_phones', p.site_id, 'admin')),
            onClick: handleBulkDelete,
          },
        ]}
      />

      {/* Add Phone Dialog */}
      <Dialog open={showAddDialog} onOpenChange={(o) => { if (!createMutation.isPending) setShowAddDialog(o); }}>
        <DialogContent className="sm:max-w-[500px]">
          <DialogHeader>
            <DialogTitle>{t('PhonesListPage.addDialog.title')}</DialogTitle>
            <DialogDescription>{t('PhonesListPage.addDialog.description')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); createMutation.mutate({ ...trimFormText(newPhone), site_id: newPhoneSite ?? undefined }); }}>
          <div className="grid gap-4 py-4">
            <div className="grid gap-2">
              <Label>{t('PhonesListPage.addDialog.fields.name')}<RequiredMark /></Label>
              <Input required aria-label={t('PhonesListPage.addDialog.fields.name')} placeholder={t('PhonesListPage.addDialog.placeholders.name')} value={newPhone.name}
                onChange={(e) => setNewPhone({ ...newPhone, name: e.target.value })} />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PhonesListPage.addDialog.fields.macAddress')}</Label>
                <Input verbatim aria-label={t('PhonesListPage.addDialog.fields.macAddress')} placeholder="00:0B:82:xx:xx:xx" value={newPhone.mac_address}
                  onChange={(e) => setNewPhone({ ...newPhone, mac_address: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t('PhonesListPage.addDialog.fields.ipAddress')}</Label>
                <CheckedInput check="address" aria-label={t('PhonesListPage.addDialog.fields.ipAddress')} placeholder="192.168.1.100" value={newPhone.ip_address}
                  onChange={(e) => setNewPhone({ ...newPhone, ip_address: e.target.value })} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="grid gap-2">
                <Label>{t('PhonesListPage.addDialog.fields.vendor')}</Label>
                <Select value={newPhone.vendor} onValueChange={(v) => setNewPhone({ ...newPhone, vendor: v })}>
                  <SelectTrigger aria-label={t('PhonesListPage.addDialog.fields.vendor')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="grandstream">Grandstream</SelectItem>
                    <SelectItem value="yealink">Yealink</SelectItem>
                    <SelectItem value="polycom">Polycom</SelectItem>
                    <SelectItem value="cisco">Cisco</SelectItem>
                    <SelectItem value="fanvil">Fanvil</SelectItem>
                    <SelectItem value="other">{t('PhonesListPage.addDialog.vendorOther')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2">
                <Label>{t('PhonesListPage.addDialog.fields.model')}</Label>
                <Input verbatim aria-label={t('PhonesListPage.addDialog.fields.model')} placeholder="GRP2612" value={newPhone.model}
                  onChange={(e) => setNewPhone({ ...newPhone, model: e.target.value })} />
              </div>
            </div>
            <div className="grid gap-2">
              <Label>{t('PhonesListPage.addDialog.fields.location')}</Label>
              <Input aria-label={t('PhonesListPage.addDialog.fields.location')} placeholder={t('PhonesListPage.addDialog.placeholders.location')} value={newPhone.location}
                onChange={(e) => setNewPhone({ ...newPhone, location: e.target.value })} />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowAddDialog(false)}>{t('PhonesListPage.common.cancel')}</Button>
            <Button type="submit" disabled={!mayWrite || !newPhone.name?.trim() || netProblem('address', newPhone.ip_address)}>
              <Plus className="h-4 w-4 mr-2" /> {t('PhonesListPage.actions.addPhone')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Onboard Dialog */}
      <Dialog open={showOnboardDialog} onOpenChange={(o) => { if (!onboardMutation.isPending) setShowOnboardDialog(o); }}>
        <DialogContent className="sm:max-w-[500px]">
          <DialogHeader>
            <DialogTitle>{t('PhonesListPage.onboardDialog.title')}</DialogTitle>
            <DialogDescription>
              {t('PhonesListPage.onboardDialog.description', { name: selectedPhone?.name || selectedPhone?.mac_address })}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (selectedPhone) onboardMutation.mutate({
              id: selectedPhone.id,
              data: {
                name: onboardData.name || undefined,
                config_template_id: onboardData.config_template_id || undefined,
                location: onboardData.location || undefined,
              },
            }); }}>
          <div className="grid gap-4 py-4">
            <div className="grid gap-2">
              <Label>{t('PhonesListPage.onboardDialog.fields.deviceName')}</Label>
              <Input aria-label={t('PhonesListPage.onboardDialog.fields.deviceName')} value={onboardData.name}
                onChange={(e) => setOnboardData({ ...onboardData, name: e.target.value })} />
            </div>
            <div className="grid gap-2">
              <Label>{t('PhonesListPage.onboardDialog.fields.configTemplate')}</Label>
              <Select value={onboardData.config_template_id}
                onValueChange={(v) => setOnboardData({ ...onboardData, config_template_id: v })}>
                <SelectTrigger aria-label={t('PhonesListPage.onboardDialog.fields.configTemplate')}><SelectValue placeholder={t('PhonesListPage.onboardDialog.selectTemplate')} /></SelectTrigger>
                <SelectContent>
                  {templates.map((tpl: any) => (
                    <SelectItem key={tpl.id} value={tpl.id}>{tpl.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-2">
              <Label>{t('PhonesListPage.onboardDialog.fields.location')}</Label>
              <Input aria-label={t('PhonesListPage.onboardDialog.fields.location')} value={onboardData.location}
                onChange={(e) => setOnboardData({ ...onboardData, location: e.target.value })} />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setShowOnboardDialog(false)}>{t('PhonesListPage.common.cancel')}</Button>
            <Button disabled={onboardMutation.isPending} type="submit">
              {onboardMutation.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Upload className="h-4 w-4 mr-2" />} {t('PhonesListPage.rowActions.onboard')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Bulk Connect Dialog */}
      <Dialog open={showBulkConnectDialog} onOpenChange={(open) => {
        setShowBulkConnectDialog(open);
        if (!open) setBulkConnectResults(null);
      }}>
        <DialogContent className="sm:max-w-[640px] p-0 gap-0 overflow-hidden">
          {/* Header */}
          <div className="px-6 pt-6 pb-4">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2.5 text-lg">
                <div className="flex items-center justify-center h-9 w-9 rounded-lg bg-primary/10">
                  <Plug className="h-5 w-5 text-primary" />
                </div>
                {t('PhonesListPage.bulkConnect.title')}
              </DialogTitle>
              <DialogDescription className="text-sm leading-relaxed">
                {!bulkConnectResults
                  ? t('PhonesListPage.bulkConnect.descriptionForm', { count: selectedIds.length })
                  : t('PhonesListPage.bulkConnect.descriptionDone', { count: bulkConnectResults.total })}
              </DialogDescription>
            </DialogHeader>
          </div>

          <Separator />

          {!bulkConnectResults ? (
            /* ─── Credentials Form ─── */
            <>
              <div className="px-6 py-5 space-y-5">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label htmlFor="bulk-username" className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                      {t('PhonesListPage.bulkConnect.username')}
                    </Label>
                    <Input verbatim
                      id="bulk-username"
                      value={bulkConnectCreds.username}
                      onChange={(e) => setBulkConnectCreds({ ...bulkConnectCreds, username: e.target.value })}
                      placeholder="admin"
                      className="h-10"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="bulk-password" className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                      {t('PhonesListPage.bulkConnect.password')}
                    </Label>
                    <div className="relative">
                      <Input
                        id="bulk-password"
                        type={showBulkPassword ? 'text' : 'password'}
                        autoComplete="new-password"
                        value={bulkConnectCreds.password}
                        onChange={(e) => setBulkConnectCreds({ ...bulkConnectCreds, password: e.target.value })}
                        placeholder={t('PhonesListPage.bulkConnect.passwordPlaceholder')}
                        className="h-10 pr-10"
                      />
                      <Button aria-label={showBulkPassword ? t('common:hideSecret') : t('common:showSecret')} aria-pressed={showBulkPassword}
                        type="button" variant="ghost" size="icon"
                        className="absolute right-1 top-1/2 -translate-y-1/2 h-8 w-8 text-muted-foreground hover:text-foreground"
                        onClick={() => setShowBulkPassword(!showBulkPassword)}
                      >
                        {showBulkPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </Button>
                    </div>
                  </div>
                </div>

                {/* Info Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                  <div className="rounded-lg border bg-muted/30 p-3 text-center">
                    <Monitor className="h-4 w-4 mx-auto mb-1.5 text-muted-foreground" />
                    <p className="text-lg font-semibold">{selectedIds.length}</p>
                    <p className="text-[11px] text-muted-foreground">{t('PhonesListPage.bulkConnect.cards.devices')}</p>
                  </div>
                  <div className="rounded-lg border bg-muted/30 p-3 text-center">
                    <Shield className="h-4 w-4 mx-auto mb-1.5 text-muted-foreground" />
                    <p className="text-lg font-semibold">{t('PhonesListPage.bulkConnect.cards.autoValue')}</p>
                    <p className="text-[11px] text-muted-foreground">{t('PhonesListPage.bulkConnect.cards.saveCredentials')}</p>
                  </div>
                  <div className="rounded-lg border bg-muted/30 p-3 text-center">
                    <Globe className="h-4 w-4 mx-auto mb-1.5 text-muted-foreground" />
                    <p className="text-lg font-semibold">{t('PhonesListPage.bulkConnect.cards.fullValue')}</p>
                    <p className="text-[11px] text-muted-foreground">{t('PhonesListPage.bulkConnect.cards.configSync')}</p>
                  </div>
                </div>

                <div className="flex items-start gap-3 rounded-lg border border-primary/20 bg-primary/5 p-3">
                  <KeyRound className="h-4 w-4 mt-0.5 shrink-0 text-primary" />
                  <p className="text-xs text-muted-foreground leading-relaxed">
                    {t('PhonesListPage.bulkConnect.infoText')}
                  </p>
                </div>
              </div>

              <Separator />

              <div className="flex items-center justify-between px-6 py-4 bg-muted/20">
                <Button variant="ghost" onClick={() => setShowBulkConnectDialog(false)}>{t('PhonesListPage.common.cancel')}</Button>
                <Button
                  size="lg"
                  onClick={() => bulkConnectMutation.mutate({
                    ids: selectedIds,
                    username: bulkConnectCreds.username,
                    password: bulkConnectCreds.password,
                  })}
                  disabled={!selectedIds.length || !bulkConnectCreds.password || bulkConnectMutation.isPending}
                  className="min-w-[200px]"
                >
                  {bulkConnectMutation.isPending ? (
                    <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> {t('PhonesListPage.bulkConnect.connecting', { count: selectedIds.length })}</>
                  ) : (
                    <><Plug className="h-4 w-4 mr-2" /> {t('PhonesListPage.bulkConnect.connectButton', { count: selectedIds.length })}</>
                  )}
                </Button>
              </div>
            </>
          ) : (
            /* ─── Results View ─── */
            <>
              {/* Summary Stats */}
              <div className="px-6 py-4 space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
                  <div className="rounded-lg border border-success/20 bg-success/5 p-3 text-center">
                    <div className="flex items-center justify-center gap-1.5 mb-1">
                      <CheckCircle className="h-4 w-4 text-success" />
                      <span className="text-2xl font-bold text-success">{bulkConnectResults.succeeded}</span>
                    </div>
                    <p className="text-[11px] font-medium text-success/70 uppercase tracking-wider">{t('PhonesListPage.bulkConnect.results.connected')}</p>
                  </div>
                  <div className={`rounded-lg border p-3 text-center ${
                    bulkConnectResults.failed > 0
                      ? 'border-destructive/20 bg-destructive/5'
                      : 'border-border bg-muted/30'
                  }`}>
                    <div className="flex items-center justify-center gap-1.5 mb-1">
                      <XCircle className={`h-4 w-4 ${bulkConnectResults.failed > 0 ? 'text-destructive' : 'text-muted-foreground/40'}`} />
                      <span className={`text-2xl font-bold ${bulkConnectResults.failed > 0 ? 'text-destructive' : 'text-muted-foreground'}`}>
                        {bulkConnectResults.failed}
                      </span>
                    </div>
                    <p className={`text-[11px] font-medium uppercase tracking-wider ${bulkConnectResults.failed > 0 ? 'text-destructive' : 'text-muted-foreground'}`}>
                      {t('PhonesListPage.bulkConnect.results.failed')}
                    </p>
                  </div>
                  <div className={`rounded-lg border p-3 text-center ${
                    bulkConnectResults.skipped > 0
                      ? 'border-warning/20 bg-warning/5'
                      : 'border-border bg-muted/30'
                  }`}>
                    <div className="flex items-center justify-center gap-1.5 mb-1">
                      <AlertCircle className={`h-4 w-4 ${bulkConnectResults.skipped > 0 ? 'text-warning' : 'text-muted-foreground/40'}`} />
                      <span className={`text-2xl font-bold ${bulkConnectResults.skipped > 0 ? 'text-warning' : 'text-muted-foreground'}`}>
                        {bulkConnectResults.skipped}
                      </span>
                    </div>
                    <p className={`text-[11px] font-medium uppercase tracking-wider ${bulkConnectResults.skipped > 0 ? 'text-warning' : 'text-muted-foreground'}`}>
                      {t('PhonesListPage.bulkConnect.results.skipped')}
                    </p>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>{t('PhonesListPage.bulkConnect.results.successRate')}</span>
                    <span className="font-mono font-medium">
                      {formatPercent((bulkConnectResults.succeeded / bulkConnectResults.total) * 100, 0)}
                    </span>
                  </div>
                  <Progress
                    value={(bulkConnectResults.succeeded / bulkConnectResults.total) * 100}
                    className="h-1.5"
                  />
                </div>
              </div>

              <Separator />

              {/* Per-phone results table */}
              <div className="px-6 pt-3 pb-1">
                <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  {t('PhonesListPage.bulkConnect.results.deviceResults')}
                </p>
              </div>
              <ScrollArea className="h-[300px]">
                <div className="px-6 pb-4 space-y-1.5">
                  {bulkConnectResults.results?.map((r: any, _i: number) => (
                    <div
                      key={r.phone_id}
                      className={`group flex items-center gap-3 rounded-lg border px-3.5 py-2.5 transition-colors hover:bg-accent/50 ${
                        r.status === 'connected'
                          ? 'border-success/20 bg-success/5'
                          : r.status === 'error' || r.status === 'skipped'
                          ? 'border-destructive/20 bg-destructive/5'
                          : 'border-warning/20 bg-warning/5'
                      }`}
                    >
                      {/* Status icon */}
                      <div className={`flex items-center justify-center h-8 w-8 rounded-full shrink-0 ${
                        r.status === 'connected'
                          ? 'bg-success/10'
                          : r.status === 'error' || r.status === 'skipped'
                          ? 'bg-destructive/10'
                          : 'bg-warning/10'
                      }`}>
                        {r.status === 'connected' ? (
                          <Wifi className="h-4 w-4 text-success" />
                        ) : r.status === 'error' || r.status === 'skipped' ? (
                          <WifiOff className="h-4 w-4 text-destructive" />
                        ) : (
                          <AlertCircle className="h-4 w-4 text-warning" />
                        )}
                      </div>

                      {/* Device name & IP */}
                      <div className="flex-1 min-w-0">
                        <p title={r.name || r.ip_address || r.phone_id} className="text-sm font-medium truncate">
                          {r.name || r.ip_address || r.phone_id}
                        </p>
                        <div className="flex items-center gap-2 mt-0.5">
                          {r.ip_address && (
                            <span className="text-[11px] font-mono text-muted-foreground">{r.ip_address}</span>
                          )}
                          {r.model && (
                            <>
                              <span className="text-muted-foreground/30">·</span>
                              <span className="text-[11px] text-muted-foreground">{r.model}</span>
                            </>
                          )}
                        </div>
                      </div>

                      {/* SIP extension */}
                      {r.sip_account && (
                        <div className="hidden sm:flex items-center gap-1.5 shrink-0">
                          <Hash className="h-3 w-3 text-muted-foreground/50" />
                          <span className="text-xs font-mono text-muted-foreground">{r.sip_account}</span>
                        </div>
                      )}

                      {/* SIP badge */}
                      {r.sip_registered && (
                        <Badge variant="outline" className="shrink-0 h-6 text-[10px] font-medium border-info/30 text-info bg-info/5">
                          SIP
                        </Badge>
                      )}

                      {/* Auth status */}
                      <div className="shrink-0 ml-1">
                        {r.authenticated ? (
                          <Badge variant="outline" className="h-6 text-[10px] font-medium border-success/30 text-success bg-success/5">
                            <CheckCircle className="h-3 w-3 mr-1" /> {t('PhonesListPage.bulkConnect.results.authenticated')}
                          </Badge>
                        ) : r.error ? (
                          <Badge variant="outline" className="h-6 text-[10px] font-medium border-destructive/30 text-destructive bg-destructive/5 max-w-[140px]">
                            <XCircle className="h-3 w-3 mr-1 shrink-0" />
                            <span title={r.error} className="truncate">{r.error}</span>
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="h-6 text-[10px] font-medium border-warning/30 text-warning bg-warning/5">
                            {statusText(t, r.status)}
                          </Badge>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>

              <Separator />

              <div className="flex items-center justify-between px-6 py-4 bg-muted/20">
                <p className="text-xs text-muted-foreground">
                  {t('PhonesListPage.bulkConnect.results.summary', { count: bulkConnectResults.total, succeeded: bulkConnectResults.succeeded, total: bulkConnectResults.total })}
                </p>
                <Button onClick={() => {
                  setShowBulkConnectDialog(false);
                  setBulkConnectResults(null);
                }}>
                  {t('PhonesListPage.common.done')}
                </Button>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* What a bulk reboot or provision says about single phones; the toast only counts them. */}
      <Dialog open={bulkNotes.length > 0} onOpenChange={(open) => { if (!open) setBulkNotes([]); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t('PhonesListPage.bulkActions.notesTitle')}</DialogTitle>
            <DialogDescription>{t('PhonesListPage.bulkActions.notesDescription')}</DialogDescription>
          </DialogHeader>
          <ul className="max-h-[50vh] space-y-2 overflow-y-auto">
            {bulkNotes.map((row, i) => (
              <li key={i} className="flex items-start gap-2 rounded-md border p-3 text-sm">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
                <div className="min-w-0">
                  <p className="font-medium break-words">{row.name}</p>
                  <p className="text-xs text-muted-foreground break-words">{row.text}</p>
                </div>
              </li>
            ))}
          </ul>
          <div className="flex justify-end">
            <Button onClick={() => setBulkNotes([])}>{t('PhonesListPage.common.done')}</Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
