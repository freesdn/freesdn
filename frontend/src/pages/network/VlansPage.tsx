// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - VLAN Management Page
 * 
 * Interface for viewing and managing VLANs.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useSiteStore } from '@/stores/siteStore';
import {
  RefreshCw,
  Plus,
  Pencil,
  Trash2,
  Network,
  Server,
  AlertCircle,
  MoreHorizontal,
  CheckCircle,
  XCircle,
  Loader2,
  ArrowRightLeft,
  Download,
  Link2,
} from 'lucide-react';
import { DataTable, DataTableColumn } from '@/components/ui/data-table';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem, type NetCheck } from '@/lib/netInput';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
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
import { networkApi, Vlan, VlanCreate, VlanUpdate } from '@/lib/api';
import { cn } from '@/lib/utils';
import { PageHeader, PageTabs, PageToolbar } from '@/components/layout';
import { useMayWrite, useMayWriteAt, useSiteAllows, ViewOnlyNote } from '@/components/auth/writeAccess';
import { RightsNote } from './RightsNote';
import { StatsGrid } from '@/components/ui/stats-grid';
import { StatusBadge } from '@/components/ui/status-indicator';
import { BulkActionsBar } from '@/components/ui/bulk-actions-bar';
import { EmptyState, ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import { SearchBar } from '@/components/ui/search-bar';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { downloadCsv, escapeCell } from '@/lib/csv';
import { getApiErrorMessage, isOutcomeUnknown } from '@/lib/api/errors';
import { readControllerDelete, readControllerWarningCode, readControllerWrite, NOT_CREATED_BY_FREESDN } from '@/lib/api/controllerSync';
import { SiteField } from './SiteField';
import { SiteLine, useSiteOfRow } from './siteOfRow';
import { VlanManageDialog } from './VlanManageDialog';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useRecordOnly } from '@/hooks/useRecordOnly';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import { formatPercent } from '@/lib/number';
import { localDate } from '@/lib/localInput';
import { wholeList } from '@/lib/api/readAllPages';

// DHCP Status badge · uses canonical StatusBadge
function DhcpBadge({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation('network');
  return (
    <StatusBadge variant={enabled ? 'success' : 'neutral'} hideIcon size="sm">
      {enabled ? (
        <span className="inline-flex items-center gap-1">
          <CheckCircle className="h-3 w-3" /> {t('VlansPage.dhcp.enabled')}
        </span>
      ) : (
        <span className="inline-flex items-center gap-1">
          <XCircle className="h-3 w-3" /> {t('VlansPage.dhcp.disabled')}
        </span>
      )}
    </StatusBadge>
  );
}

// VLAN Form Dialog
interface VlanFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  vlan?: Vlan;
  onSubmit: (data: VlanCreate | VlanUpdate) => void;
  isLoading?: boolean;
}

const vlanForm = (vlan?: Vlan): VlanCreate => ({
  vlan_id: vlan?.vlan_id || 1,
  name: vlan?.name || '',
  description: vlan?.description || '',
  dhcp_enabled: vlan?.dhcp_enabled || false,
  dhcp_start: vlan?.dhcp_start || '',
  dhcp_end: vlan?.dhcp_end || '',
  gateway: vlan?.gateway || '',
  subnet_mask: vlan?.subnet_mask || '',
});

function VlanFormDialog({ open, onOpenChange, vlan, onSubmit, isLoading }: VlanFormDialogProps) {
  const { t } = useTranslation('network');
  const isEditing = !!vlan;
  // A VLAN without a site goes to no controller and nobody can find it again, so "All sites" has to pick one.
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const asksSite = !isEditing && !selectedSiteId;
  const [formData, setFormData] = useState<VlanCreate>(() => vlanForm(vlan));

  // Reset form when dialog opens or vlan prop changes
  useEffect(() => {
    if (open) {
      setFormData(vlanForm(vlan));
    }
  }, [open, vlan]);

  // As the server judges it: only a value that was changed. A record from before the check can still be renamed.
  const stored = vlanForm(vlan);
  const refused = (check: NetCheck, field: 'gateway' | 'subnet_mask' | 'dhcp_start' | 'dhcp_end') =>
    formData[field] !== stored[field] && netProblem(check, formData[field]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!vlan) {
      onSubmit(formData);
      return;
    }
    // Only what was changed is sent: FreeSDN's record can be older than the controller, and a new gateway would bring
    // the old name back there. A save without a change is sent too, for the controller to be asked again.
    const before = vlanForm(vlan);
    onSubmit(Object.fromEntries(
      Object.entries(formData).filter(([field, value]) => value !== before[field as keyof VlanCreate]),
    ) as VlanUpdate);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[500px]">
        <DialogHeader>
          <DialogTitle>{isEditing ? t('VlansPage.form.editTitle') : t('VlansPage.form.createTitle')}</DialogTitle>
          <DialogDescription>
            {isEditing
              ? t('VlansPage.form.editDescription')
              : t('VlansPage.form.createDescription')}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={handleSubmit}>
          <div className="grid gap-4 py-4">
            {asksSite && (
              <SiteField
                value={formData.site_id}
                onChange={(site_id) => setFormData((prev) => ({ ...prev, site_id }))}
              />
            )}
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="vlan_id">{t('VlansPage.form.vlanId')}</Label>
                <IntegerInput
                  id="vlan_id"
                  min={1}
                  max={4094}
                  value={formData.vlan_id || null}
                  onValueChange={(n) => setFormData({ ...formData, vlan_id: n })}
                  disabled={isEditing}
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="name">{t('VlansPage.form.name')}</Label>
                <Input
                  id="name"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  placeholder={t('VlansPage.form.namePlaceholder')}
                  required
                />
              </div>
            </div>
            
            <div className="space-y-2">
              <Label htmlFor="description">{t('VlansPage.form.description')}</Label>
              <Input
                id="description"
                value={formData.description}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder={t('VlansPage.form.descriptionPlaceholder')}
              />
            </div>

            {/* The controller gets the VLAN ID, name and description only (SORT E248). */}
            <p role="note" className="text-xs text-muted-foreground">{t('VlansPage.form.recordOnlyNote')}</p>
            <div className="space-y-2">
              <Label htmlFor="gateway">{t('VlansPage.form.gateway')}</Label>
              <CheckedInput check="hostAddress"
                id="gateway"
                value={formData.gateway}
                onChange={(e) => setFormData({ ...formData, gateway: e.target.value })}
                placeholder={t('VlansPage.form.gatewayPlaceholder')}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="subnet_mask">{t('VlansPage.form.subnetMask')}</Label>
              <CheckedInput check="netmask"
                id="subnet_mask"
                value={formData.subnet_mask}
                onChange={(e) => setFormData({ ...formData, subnet_mask: e.target.value })}
                placeholder={t('VlansPage.form.subnetMaskPlaceholder')}
              />
            </div>

            <div className="flex items-center justify-between gap-3 rounded-lg border p-4">
              <div className="space-y-0.5">
                <Label>{t('VlansPage.form.dhcpServer')}</Label>
                <p className="text-sm text-muted-foreground">
                  {t('VlansPage.form.dhcpServerHelp')}
                </p>
              </div>
              <Switch aria-label={t('VlansPage.form.dhcpServer')}
                checked={formData.dhcp_enabled}
                onCheckedChange={(checked) => setFormData({ ...formData, dhcp_enabled: checked })}
              />
            </div>

            {formData.dhcp_enabled && (
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="dhcp_start">{t('VlansPage.form.dhcpStart')}</Label>
                  <CheckedInput check="hostAddress"
                    id="dhcp_start"
                    value={formData.dhcp_start}
                    onChange={(e) => setFormData({ ...formData, dhcp_start: e.target.value })}
                    placeholder={t('VlansPage.form.dhcpStartPlaceholder')}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="dhcp_end">{t('VlansPage.form.dhcpEnd')}</Label>
                  <CheckedInput check="hostAddress"
                    id="dhcp_end"
                    value={formData.dhcp_end}
                    onChange={(e) => setFormData({ ...formData, dhcp_end: e.target.value })}
                    placeholder={t('VlansPage.form.dhcpEndPlaceholder')}
                  />
                </div>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t('VlansPage.form.cancel')}
            </Button>
            <Button type="submit" disabled={isLoading || (asksSite && !formData.site_id) || refused('hostAddress', 'gateway') || refused('netmask', 'subnet_mask') || (formData.dhcp_enabled && (refused('hostAddress', 'dhcp_start') || refused('hostAddress', 'dhcp_end')))}>
              {isLoading ? (
                <>
                  <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                  {isEditing ? t('VlansPage.form.saving') : t('VlansPage.form.creating')}
                </>
              ) : (
                isEditing ? t('VlansPage.form.saveChanges') : t('VlansPage.form.createSubmit')
              )}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// Main component
/** One VLAN to create on the controllers that lack it. */
interface CopyJob { name: string; sourceId: string; targetIds: string[] }

const vlanLabel = (item: { vlan_id: number; name?: string | null }) => `${item.vlan_id} ${item.name ?? ''}`.trim();

export default function VlansPage() {
  const { t } = useTranslation('network');
  // The server's own rule for every change here (network.py).
  const siteAllows = useSiteAllows('write');
  const mayWrite = useMayWrite('config:write') && siteAllows;
  // With all sites on screen the rows are of different sites, and the server asks for the row's own.
  const mayWriteAt = useMayWriteAt();
  const mayWriteRow = (vlan: Vlan) => mayWrite && mayWriteAt('config:write', vlan.site_id);
  const siteOf = useSiteOfRow();
  const queryClient = useQueryClient();
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const ask = useAskedRequest();
  const recordOnly = useRecordOnly();
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editingVlan, setEditingVlan] = useState<Vlan | undefined>();
  // The step "manage this VLAN"; notCreated when an edit was just saved only in FreeSDN.
  const [managing, setManaging] = useState<{ vlan: Vlan; notCreated: boolean } | null>(null);
  const [deletingVlan, setDeletingVlan] = useState<Vlan | undefined>();
  const [selected, setSelected] = useState<Vlan[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [dhcpFilter, setDhcpFilter] = useRememberedState<string>('dhcpFilter', 'all');

  // Fetch VLANs
  const { data, isLoading, error: failure, isLoadingError, isRefetchError, dataUpdatedAt, refetch } = useQuery({
    queryKey: ['vlans', { siteId: selectedSiteId }],
    queryFn: () => wholeList(500, (skip) => networkApi.vlans.list({ site_id: selectedSiteId ?? undefined, skip, limit: 500 })),
  });

  const allVlans: Vlan[] = data?.data?.items || [];
  const vlans = allVlans.filter((v) => {
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const hay = `${v.vlan_id} ${v.name} ${v.description || ''} ${v.gateway || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (dhcpFilter === 'enabled' && !v.dhcp_enabled) return false;
    if (dhcpFilter === 'disabled' && v.dhcp_enabled) return false;
    return true;
  });
  const hasActiveFilters = searchQuery !== '' || dhcpFilter !== 'all';
  // A create or edit is kept in FreeSDN even when the controller did not confirm it (controller_synced: false).
  // Say so, with the controller's reason, instead of closing the dialog as if the controller had it.
  const warnUnconfirmed = (res: { data?: Vlan }) => {
    const warning = readControllerWrite(res);
    if (warning === null) return;
    toast({
      title: t('VlansPage.toast.savedUnconfirmedTitle'),
      description: t('VlansPage.toast.savedUnconfirmed', {
        name: `${res.data?.vlan_id ?? ''} ${res.data?.name ?? ''}`.trim(),
        warning: warning || t('VlansPage.toast.noReason'),
      }),
      variant: 'destructive',
    });
  };
  // 502 outcome_unknown: the controller's answer was lost, but FreeSDN saved its record. Shown as saved with a
  // warning, the list read again and the dialog closed, so a second submit does not make the VLAN twice.
  const savedButUnknown = (err: unknown, vlan: { vlan_id?: number; name?: string } | undefined) => {
    queryClient.invalidateQueries({ queryKey: ['vlans'] });
    toast({
      title: t('VlansPage.toast.savedUnconfirmedTitle'),
      description: t('VlansPage.toast.savedOutcomeUnknown', {
        name: `${vlan?.vlan_id ?? ''} ${vlan?.name ?? ''}`.trim(),
        warning: getApiErrorMessage(err, t('VlansPage.toast.noReason')),
      }),
      variant: 'destructive',
    });
  };
  const createMutation = useMutation({
    mutationFn: (data: VlanCreate) => networkApi.vlans.create(data),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['vlans'] });
      setCreateDialogOpen(false);
      warnUnconfirmed(res);
    },
    onError: (err: any, data) => {
      if (isOutcomeUnknown(err)) {
        setCreateDialogOpen(false);
        savedButUnknown(err, data);
        return;
      }
      toast({ title: t('VlansPage.toast.errorTitle'), description: getApiErrorMessage(err, t('VlansPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  // Update mutation
  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: VlanUpdate }) =>
      networkApi.vlans.update(id, data),
    onSuccess: (res, { id }) => {
      queryClient.invalidateQueries({ queryKey: ['vlans'] });
      const edited = editingVlan;
      setEditingVlan(undefined);
      // FreeSDN has no record of creating this VLAN on the controller, so the edit stayed in FreeSDN: say so in
      // the step that lets it go there, rather than a toast that closes on its own.
      if (readControllerWarningCode(res) === NOT_CREATED_BY_FREESDN) {
        const saved = res.data ?? edited;
        if (saved) {
          setManaging({ vlan: { ...(edited ?? saved), ...saved, id }, notCreated: true });
          return;
        }
      }
      warnUnconfirmed(res);
    },
    onError: (err: any, { data }) => {
      if (isOutcomeUnknown(err)) {
        const edited = editingVlan;
        setEditingVlan(undefined);
        savedButUnknown(err, { vlan_id: edited?.vlan_id, name: data.name ?? edited?.name });
        return;
      }
      toast({ title: t('VlansPage.toast.errorTitle'), description: getApiErrorMessage(err, t('VlansPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  // Delete mutation
  const deleteMutation = useMutation({
    // One of several (inBulk) only says that it was kept; a single one offers to remove the record alone.
    mutationFn: async ({ vlan, inBulk }: { vlan: Vlan; inBulk?: boolean }) => {
      const res = await ask((confirmed) => networkApi.vlans.delete(vlan.id, { confirmed }));
      const outcome = readControllerDelete(res);
      if (inBulk || outcome.kind !== 'kept') return res;
      const warning = outcome.warning ?? t('VlansPage.toast.noReason');
      await recordOnly(t('VlansPage.toast.deleteKept', { name: `${vlan.vlan_id} ${vlan.name}`, warning }), () =>
        networkApi.vlans.delete(vlan.id, { localOnly: true }));
      return undefined;
    },
    onSuccess: (res, { vlan }) => {
      queryClient.invalidateQueries({ queryKey: ['vlans'] });
      setDeletingVlan(undefined);
      if (!res) return;
      // The delete went to the controller first. When it did not confirm,
      // say so: either FreeSDN removed its record anyway (the VLAN may still
      // be live there) or it kept the record.
      const outcome = readControllerDelete(res);
      if (outcome.kind === 'deleted') return;
      const name = `${vlan.vlan_id} ${vlan.name}`;
      const warning = outcome.warning ?? t('VlansPage.toast.noReason');
      toast({
        title: t('VlansPage.toast.controllerUnconfirmed'),
        description: outcome.kind === 'kept'
          ? t('VlansPage.toast.deleteKept', { name, warning })
          : t('VlansPage.toast.deleteUnconfirmed', { name, warning }),
        variant: 'destructive',
      });
    },
    onError: (err: any) => {
      toast({ title: t('VlansPage.toast.errorTitle'), description: getApiErrorMessage(err, t('VlansPage.toast.operationFailed')), variant: 'destructive' });
    },
  });

  const { toast } = useToast();
  const confirm = useConfirm();

  // VLAN Alignment query
  const {
    data: alignment,
    isLoading: alignmentLoading,
    error: alignmentError,
    refetch: refetchAlignment,
  } = useQuery({
    queryKey: ['vlan-alignment', selectedSiteId],
    queryFn: async () => {
      if (!selectedSiteId) return null;
      const response = await networkApi.getVlanAlignment(selectedSiteId);
      return response.data;
    },
    enabled: !!selectedSiteId,
    staleTime: 30000,
  });

  // What "Sync all" copies: a VLAN goes only to controllers that lack it, from one that has it with matching
  // settings. VLANs whose settings differ are left alone, so the plan can be empty below a 100% score.
  const copyPlan: CopyJob[] = [];
  for (const item of alignment?.items ?? []) {
    if (item.all_aligned) continue;
    const source = (item.controllers ?? []).find((c: any) => c.present && c.network_id && !c.differs);
    const targetIds = (item.controllers ?? []).filter((c: any) => !c.present).map((c: any) => c.controller_id);
    if (!source || targetIds.length === 0) continue;
    copyPlan.push({ name: vlanLabel(item), sourceId: source.network_id, targetIds });
  }

  // One after the other: they go to the same controllers. The endpoint answers 200 with a result per controller, so a
  // refusal is in the answer. One message at the end says what failed, by VLAN and controller.
  const distributeMutation = useMutation({
    mutationFn: async (plan: CopyJob[]) => {
      const failed: { name: string; reason: string }[] = [];
      let total = 0;
      for (const { name, sourceId, targetIds } of plan) {
        total += targetIds.length;
        try {
          const { data } = await networkApi.distributeVlan(sourceId, targetIds);
          for (const r of (data?.results ?? []) as { controller_name: string; success: boolean; message?: string | null }[]) {
            if (!r.success) failed.push({ name: `${name} (${r.controller_name})`, reason: r.message || t('VlansPage.toast.noReason') });
          }
        } catch (err) {
          targetIds.forEach(() => failed.push({ name, reason: getApiErrorMessage(err) }));
        }
      }
      return { total, failed };
    },
    onSuccess: ({ total, failed }, plan) => {
      if (failed.length === 0) {
        toast({ title: t('VlansPage.toast.copied'), description: t('VlansPage.toast.copiedOnlyName', { names: plan.map((p) => p.name).join(', ') }) });
        return;
      }
      const byReason = new Map<string, Set<string>>();
      for (const { name, reason } of failed) byReason.set(reason, (byReason.get(reason) ?? new Set()).add(name));
      toast({
        title: t('common:BulkRun.failed', { failed: failed.length, total }),
        description: [...byReason].map(([reason, names]) => `${[...names].join(', ')}: ${reason}`).join('\n'),
        variant: 'destructive',
      });
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['vlan-alignment'] });
      queryClient.invalidateQueries({ queryKey: ['vlans'] });
    },
  });

  // Table columns
  const columns: DataTableColumn<Vlan>[] = [
    {
      id: 'vlan_id',
      header: t('VlansPage.columns.vlanId'),
      cell: (vlan: Vlan) => (
        <div className="flex items-center gap-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/10">
            <span className="text-sm font-bold text-primary">{vlan.vlan_id}</span>
          </div>
        </div>
      ),
    },
    {
      id: 'name',
      header: t('VlansPage.columns.name'),
      cell: (vlan: Vlan) => (
        <div>
          <div className="font-medium">{vlan.name}</div>
          {vlan.description && (
            <div className="text-xs text-muted-foreground">{vlan.description}</div>
          )}
        </div>
      ),
    },
    ...(allVlans.some(siteOf) ? [{
      id: 'site',
      header: t('SiteField.label'),
      cell: (vlan: Vlan) => <span className="whitespace-nowrap text-sm">{siteOf(vlan) ?? '-'}</span>,
    }] : []),
    {
      id: 'gateway',
      header: t('VlansPage.columns.gateway'),
      cell: (vlan: Vlan) => (
        <span className="font-mono text-sm">{vlan.gateway || '-'}</span>
      ),
    },
    {
      id: 'subnet_mask',
      header: t('VlansPage.columns.subnet'),
      cell: (vlan: Vlan) => (
        <span className="font-mono text-sm text-muted-foreground">
          {vlan.subnet_mask || '-'}
        </span>
      ),
    },
    {
      id: 'dhcp_enabled',
      header: t('VlansPage.columns.dhcp'),
      cell: (vlan: Vlan) => <DhcpBadge enabled={vlan.dhcp_enabled} />,
    },
    {
      id: 'dhcp_range',
      header: t('VlansPage.columns.dhcpRange'),
      cell: (vlan: Vlan) => (
        <span className="font-mono text-xs text-muted-foreground">
          {vlan.dhcp_enabled && vlan.dhcp_start && vlan.dhcp_end
            ? `${vlan.dhcp_start} - ${vlan.dhcp_end}`
            : '-'}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (vlan: Vlan) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="sm" aria-label={t('VlansPage.actions.menuFor', { vlanId: vlan.vlan_id, name: vlan.name })}>
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem disabled={!mayWriteRow(vlan)} onClick={() => setEditingVlan(vlan)}>
              <Pencil className="mr-2 h-4 w-4" />
              {t('VlansPage.actions.edit')}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!mayWriteRow(vlan)} onClick={() => setManaging({ vlan, notCreated: false })}>
              <Link2 className="mr-2 h-4 w-4" />
              {t('VlansPage.manage.action')}
            </DropdownMenuItem>
            <DropdownMenuItem
              disabled={!mayWriteRow(vlan)}
              onClick={() => setDeletingVlan(vlan)}
              className="text-destructive focus:text-destructive"
            >
              <Trash2 className="mr-2 h-4 w-4" />
              {t('VlansPage.actions.delete')}
            </DropdownMenuItem>
            <RightsNote inMenu show={mayWrite && !mayWriteRow(vlan)} />
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    },
  ];

  if (isLoadingError) {
    return (
      <div className="space-y-6">
        <PageHeader
          icon={Network}
          title={t('VlansPage.header.title')}
          description={t('VlansPage.header.description')}
        />
        <ErrorState error={failure} message={t('VlansPage.errors.loadFailed')} onRetry={() => refetch()} />
      </div>
    );
  }

  const dhcpEnabledCount = allVlans.filter((v) => v.dhcp_enabled).length;
  const withGatewayCount = allVlans.filter((v) => v.gateway).length;
  const vlanRange =
    allVlans.length > 0
      ? `${Math.min(...allVlans.map((v) => v.vlan_id))}-${Math.max(...allVlans.map((v) => v.vlan_id))}`
      : '-';

  // Export (client-side CSV from loaded/filtered rows)
  const handleExport = () => {
    const rows = vlans;
    if (rows.length === 0) return;
    const headers = [
      'vlan_id',
      'name',
      'description',
      'gateway',
      'subnet_mask',
      'dhcp_enabled',
      'dhcp_start',
      'dhcp_end',
    ];
    // Route through the shared guarded escaper: it adds the spreadsheet
    // formula-injection neutralisation this local copy
    // lacked, and also quotes on a bare CR.
    const esc = (val: unknown) => escapeCell(val);
    const csv = [
      headers.join(','),
      ...rows.map((v) =>
        [
          v.vlan_id,
          v.name,
          v.description ?? '',
          v.gateway ?? '',
          v.subnet_mask ?? '',
          v.dhcp_enabled,
          v.dhcp_start ?? '',
          v.dhcp_end ?? '',
        ]
          .map(esc)
          .join(','),
      ),
    ].join('\n');
    downloadCsv(`vlans-${localDate()}.csv`, csv);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={Network}
        title={t('VlansPage.header.title')}
        description={t('VlansPage.header.description')}
        onRefresh={() => refetch()}
        refreshing={isLoading}
        secondaryActions={[{ label: t('VlansPage.actions.export'), icon: Download, onClick: handleExport, disabled: vlans.length === 0 }]}
        primaryAction={{
          label: t('VlansPage.actions.addVlan'),
          icon: Plus,
          onClick: () => setCreateDialogOpen(true),
          disabled: !mayWrite,
        }}
      />
      <StaleReadBanner show={isRefetchError} updatedAt={dataUpdatedAt} onRetry={() => void refetch()} />

      <ViewOnlyNote show={!mayWrite} />

      <PageTabs
        basePath="/vlans"
        tabs={[
          {
            value: 'vlans',
            label: t('VlansPage.tabs.vlans'),
            content: (
              <div className="space-y-6">
                <StatsGrid
            columns={4}
            isLoading={isLoading}
            stats={[
              {
                title: t('VlansPage.stats.totalVlans'),
                value: allVlans.length,
                icon: Network,
                variant: 'default',
                description: t('VlansPage.stats.rangeValue', { range: vlanRange }),
              },
              {
                title: t('VlansPage.stats.dhcpEnabled'),
                value: dhcpEnabledCount,
                icon: Server,
                variant: 'success',
                description:
                  allVlans.length > 0
                    ? t('VlansPage.stats.percentOfVlans', { percent: Math.round((dhcpEnabledCount / allVlans.length) * 100) })
                    : t('VlansPage.stats.noVlans'),
              },
              {
                title: t('VlansPage.stats.withGateway'),
                value: withGatewayCount,
                icon: Network,
                variant: 'info',
                description: t('VlansPage.stats.routedVlans'),
              },
              {
                title: t('VlansPage.stats.vlanRange'),
                value: vlanRange,
                icon: Network,
                variant: 'default',
                description: t('VlansPage.stats.lowestHighestId'),
              },
            ]}
          />

          <PageToolbar>
            <SearchBar
              value={searchQuery}
              resultCount={vlans.length}
              onChange={setSearchQuery}
              placeholder={t('VlansPage.toolbar.searchPlaceholder')}
              className="w-full sm:w-auto"
            />
            <Select value={dhcpFilter} onValueChange={setDhcpFilter}>
              <SelectTrigger aria-label={t('common:filterLabels.dhcp')} className="w-full sm:w-auto sm:min-w-[160px] sm:max-w-[280px]">
                <SelectValue placeholder={t('VlansPage.toolbar.allDhcp')} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('VlansPage.toolbar.allDhcp')}</SelectItem>
                <SelectItem value="enabled">{t('VlansPage.toolbar.dhcpEnabled')}</SelectItem>
                <SelectItem value="disabled">{t('VlansPage.toolbar.dhcpDisabled')}</SelectItem>
              </SelectContent>
            </Select>
            {hasActiveFilters && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSearchQuery('');
                  setDhcpFilter('all');
                }}
              >
                {t('VlansPage.toolbar.clearFilters')}
              </Button>
            )}
          </PageToolbar>

          <DataTable
            data={vlans} searchQuery={searchQuery}
            columns={columns}
            isLoading={isLoading}
            selectable={mayWrite}
            onSelectionChange={setSelected}
            selectedRows={selected}
            searchable={false}
            itemName={t('VlansPage.itemNamePlural')}
            getRowId={(row) => row.id}
            getRowLabel={vlanLabel}
          />

                <BulkActionsBar
                  selectedCount={selected.length}
                  itemName={t('VlansPage.itemName')}
                  onClear={() => setSelected([])}
                  actions={[
                    {
                      label: t('VlansPage.actions.delete'),
                      icon: Trash2,
                      variant: 'destructive',
                      disabled: !selected.every(mayWriteRow),
                      onClick: async () => {
                        if (selected.length === 0) return;
                        const targets = [...selected];
                        const ok = await confirm({
                          title: t('VlansPage.confirm.bulkDelete.title', { count: targets.length }),
                          description: t('VlansPage.confirm.bulkDelete.body'),
                          count: targets.length,
                          items: targets.map((v) => [`${v.vlan_id} ${v.name}`, siteOf(v)].filter(Boolean).join(' · ')),
                          confirmLabel: t('VlansPage.confirm.bulkDelete.action', { count: targets.length }),
                          destructive: true,
                        });
                        if (!ok) return;
                        setSelected([]);
                        // One after the other: the server may ask about one, and a second question would replace the first.
                        for (const vlan of targets) await deleteMutation.mutateAsync({ vlan, inBulk: true }).catch(() => undefined);
                      },
                    },
                  ]}
                />
              </div>
            ),
          },
          {
            value: 'alignment',
            label: t('VlansPage.tabs.alignment'),
            hidden: !alignmentError && !(alignment && alignment.total_controllers >= 2),
            badge:
              alignment && alignment.alignment_score < 1.0 ? (
                <Badge variant="destructive" className="text-xs">
                  {formatPercent(alignment.alignment_score * 100, 0)}
                </Badge>
              ) : undefined,
            content: (
              <div className="space-y-4">
                {!selectedSiteId && (
                  <EmptyState
                    icon={Network}
                    title={t('VlansPage.alignment.noSiteTitle')}
                    description={t('VlansPage.alignment.noSiteDescription')}
                  />
                )}
                {alignmentError && !alignment && (
                  <ErrorState error={alignmentError} onRetry={() => void refetchAlignment()} />
                )}
                {alignmentLoading && (
                  <div className="space-y-4">
                    <Skeleton className="h-24 rounded-xl" />
                    <Skeleton className="h-[320px] rounded-xl" />
                  </div>
                )}
                {alignment && !alignment.items?.length && (
                  <EmptyState icon={Network} title={t('VlansPage.alignment.noVlansTitle')} description={t('VlansPage.alignment.noVlansDescription')} />
                )}
                {alignment && alignment.items?.length > 0 && (
                  <div className="space-y-4">
                    {/* Score card · symmetric padding via direct div (Card's CardContent default has pt-0 on sm+) */}
                    <Card>
                      <div className="flex items-center justify-between p-6">
                        <div>
                          <h3 className="text-lg font-semibold">{t('VlansPage.alignment.scoreTitle')}</h3>
                          <p className="text-muted-foreground text-sm">
                            {t('VlansPage.alignment.scoreSummary', { vlans: t('common:Counted.vlans', { count: alignment.total_vlans }), controllers: t('common:Counted.controllers', { count: alignment.total_controllers }) })}
                          </p>
                        </div>
                        <div
                          className={cn(
                            'text-3xl font-bold',
                            alignment.alignment_score >= 1.0
                              ? 'text-success'
                              : alignment.alignment_score >= 0.7
                                ? 'text-warning'
                                : 'text-destructive',
                          )}
                        >
                          {formatPercent(alignment.alignment_score * 100, 0)}
                        </div>
                      </div>
                    </Card>

                    {/* Alignment matrix */}
                    <Card>
                      <CardHeader>
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="min-w-0 flex-1 basis-60">
                            <CardTitle>{t('VlansPage.alignment.matrixTitle')}</CardTitle>
                            <CardDescription>
                              {t('VlansPage.alignment.matrixDescription')}
                            </CardDescription>
                          </div>
                          {alignment.alignment_score < 1.0 && (
                            <Button
                              size="sm"
                              disabled={!mayWrite || distributeMutation.isPending || copyPlan.length === 0}
                              onClick={async () => {
                                const plan = copyPlan;
                                const ok = await confirm({
                                  title: t('VlansPage.confirm.syncAll.title'),
                                  description: t('VlansPage.confirm.syncAll.body'),
                                  count: plan.length,
                                  items: plan.map((p) => p.name),
                                  confirmLabel: t('VlansPage.confirm.syncAll.action'),
                                });
                                if (!ok) return;
                                distributeMutation.mutate(plan);
                              }}
                            >
                              {distributeMutation.isPending ? (
                                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                              ) : (
                                <ArrowRightLeft className="mr-2 h-4 w-4" />
                              )}
                              {t('VlansPage.alignment.syncAll')}
                            </Button>
                          )}
                        </div>
                        {alignment.alignment_score < 1.0 && copyPlan.length === 0 && (
                          <p className="text-sm text-muted-foreground">{t('VlansPage.alignment.nothingToCopy')}</p>
                        )}
                      </CardHeader>
                      <CardContent>
                        <div className="overflow-x-auto">
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead className="min-w-[80px]">{t('VlansPage.alignment.columnVlan')}</TableHead>
                                <TableHead className="min-w-[120px]">{t('VlansPage.alignment.columnName')}</TableHead>
                                {((alignment.items?.length ?? 0) > 0
                                  ? alignment.items[0].controllers ?? []
                                  : []
                                ).map((c: any) => (
                                  <TableHead
                                    key={c.controller_id}
                                    className="text-center min-w-[120px]"
                                  >
                                    {c.controller_name}
                                  </TableHead>
                                ))}
                                <TableHead>{t('VlansPage.alignment.columnStatus')}</TableHead>
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {(alignment.items ?? []).map((item: any) => (
                                <TableRow key={item.vlan_id}>
                                  <TableCell className="font-mono font-medium">
                                    {item.vlan_id}
                                  </TableCell>
                                  <TableCell>{item.name}</TableCell>
                                  {(item.controllers ?? []).map((ctrl: any) => (
                                    <TableCell
                                      key={ctrl.controller_id}
                                      className="text-center"
                                    >
                                      {ctrl.present && !ctrl.differs ? (
                                        <Badge variant="default" className="text-xs">
                                          {t('VlansPage.alignment.present')}
                                        </Badge>
                                      ) : ctrl.present && ctrl.differs ? (
                                        <div className="flex flex-col items-center gap-1">
                                          <Badge
                                            variant="secondary"
                                            className="text-xs border-warning text-warning"
                                          >
                                            {t('VlansPage.alignment.different')}
                                          </Badge>
                                          <span className="text-[10px] text-muted-foreground">
                                            {ctrl.subnet || t('VlansPage.alignment.noSubnet')}
                                            {ctrl.dhcp_enabled ? ' +DHCP' : ''}
                                          </span>
                                        </div>
                                      ) : (
                                        <div className="flex flex-col items-center gap-1">
                                          <Badge variant="destructive" className="text-xs">
                                            {t('VlansPage.alignment.missing')}
                                          </Badge>
                                          {(() => {
                                            const source = (item.controllers ?? []).find(
                                              (c: any) => c.present && c.network_id,
                                            );
                                            if (!source) return null;
                                            return (
                                              <Button
                                                size="sm"
                                                variant="outline"
                                                className="text-xs h-6"
                                                disabled={!mayWrite || distributeMutation.isPending}
                                                onClick={() =>
                                                  distributeMutation.mutate([{
                                                    name: vlanLabel(item),
                                                    sourceId: source.network_id,
                                                    targetIds: [ctrl.controller_id],
                                                  }])
                                                }
                                              >
                                                {t('VlansPage.alignment.copy')}
                                              </Button>
                                            );
                                          })()}
                                        </div>
                                      )}
                                    </TableCell>
                                  ))}
                                  <TableCell>
                                    {item.all_aligned ? (
                                      <CheckCircle role="img" aria-label={t('VlansPage.alignment.aligned')} className="h-4 w-4 text-success" />
                                    ) : (
                                      <AlertCircle role="img" aria-label={t('VlansPage.alignment.notAligned')} className="h-4 w-4 text-warning" />
                                    )}
                                  </TableCell>
                                </TableRow>
                              ))}
                            </TableBody>
                          </Table>
                        </div>
                      </CardContent>
                    </Card>
                  </div>
                )}
              </div>
            ),
          },
        ]}
      />

      {/* Create Dialog */}
      <VlanFormDialog
        open={createDialogOpen}
        onOpenChange={setCreateDialogOpen}
        onSubmit={(data) => {
          const payload = data as VlanCreate;
          createMutation.mutate({
            ...payload,
            site_id: payload.site_id ?? selectedSiteId ?? undefined,
          });
        }}
        isLoading={createMutation.isPending}
      />

      <VlanManageDialog
        vlan={managing?.vlan ?? null}
        notCreated={managing?.notCreated ?? false}
        onOpenChange={(open) => { if (!open) setManaging(null); }}
      />

      {/* Edit Dialog */}
      <VlanFormDialog
        open={!!editingVlan}
        onOpenChange={(open) => !open && setEditingVlan(undefined)}
        vlan={editingVlan}
        onSubmit={(data) =>
          editingVlan && updateMutation.mutate({ id: editingVlan.id, data: data as VlanUpdate })
        }
        isLoading={updateMutation.isPending}
      />

      {/* Delete Confirmation */}
      <AlertDialog open={!!deletingVlan} onOpenChange={(open) => !open && setDeletingVlan(undefined)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('VlansPage.deleteDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('VlansPage.deleteDialog.description', { vlanId: deletingVlan?.vlan_id, name: deletingVlan?.name })}
              <SiteLine name={siteOf(deletingVlan)} />
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('VlansPage.form.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => deletingVlan && deleteMutation.mutate({ vlan: deletingVlan })}
              className="bg-destructive hover:bg-destructive/90"
            >
              {deleteMutation.isPending ? t('VlansPage.deleteDialog.deleting') : t('VlansPage.actions.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
