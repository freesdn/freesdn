// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - PBS (Proxmox Backup Server) Tab
 * Shows backup prune preview, prune execution, and restore capabilities
 * for PVE storage that uses PBS as a backend.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { keepCount as keepCountOf, keepFieldBad } from '@/lib/pruneKeep';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Archive,
  Trash2,
  RefreshCw,
  AlertTriangle,
  Shield,
  Loader2,
} from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Skeleton } from '@/components/ui/skeleton';
import { ErrorState } from '@/components/ui/empty-state';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
import { useToast } from '@/hooks/use-toast';
import { hypervisorApi } from '@/lib/api';
import { formatBytes, formatTimestamp } from './helpers';
import type { HypervisorNode, HypervisorStorage } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { cn } from '@/lib/utils';
import { useRememberedState } from '@/hooks/useRememberedState';
import { useKeptChoice } from '@/hooks/useKeptChoice';

import { pollUntilFinal } from '@/lib/api/liveRead';
interface PBSTabProps {
  controllerId: string;
  nodes: HypervisorNode[];
}

export function PBSTab({ controllerId, nodes }: PBSTabProps) {
  const { t } = useTranslation('hypervisor');
  // The server's own rule for a prune (adapter_proxmox_backup.py).
  const mayWrite = useMayWrite('hypervisor:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();

  // State
  const [selectedNode, setSelectedNode] = useState(nodes[0]?.node || '');
  useEffect(() => {
    if (!selectedNode && nodes.length > 0) setSelectedNode(nodes[0].node);
  }, [nodes, selectedNode]);
  const [selectedStorage, setSelectedStorage] = useState('');
  const [vmidFilter, setVmidFilter] = useRememberedState<string>('pbsVmidFilter', '');
  const [pruneDialog, setPruneDialog] = useState(false);
  const [pruneKeepLast, setPruneKeepLast] = useState('3');
  const [pruneKeepDaily, setPruneKeepDaily] = useState('7');
  const [pruneKeepWeekly, setPruneKeepWeekly] = useState('4');
  const [pruneKeepMonthly, setPruneKeepMonthly] = useState('3');

  // Fetch storage pools for the selected node to find PBS-type storages
  const { data: storageResp, isLoading: storageLoading, isError: storageError, error: storageErr } = useQuery({
    queryKey: ['hypervisor', 'storage', controllerId, selectedNode],
    queryFn: () => hypervisorApi.getStorage(controllerId, selectedNode),
    enabled: !!controllerId && !!selectedNode,
  });
  // Backend errors silently rendered as
  // "no PBS storage found", operator couldn't tell whether they
  // really had no PBS or whether the API was down. The isError
  // banner below surfaces the failure mode explicitly.
  const storagePools: HypervisorStorage[] = (storageResp?.data as any) || [];
  // All backup-capable storages for display
  const backupStorages = storagePools.filter(
    (s: any) => s.content?.includes('backup') || s.storage_type === 'pbs',
  );
  // PBS storages support prune preview; others do not
  const pbsStorages = backupStorages.filter(
    (s: any) => s.storage_type === 'pbs',
  );

  // Auto-select first PBS storage (prefer PBS, fall back to any backup storage)
  // A picked store counts only on a node that has it; on another node it read "not PBS".
  const picked = backupStorages.some((s: any) => s.storage === selectedStorage) ? selectedStorage : '';
  // The one shown is kept by its name: Proxmox lists the stores in an order of its own.
  const effectiveStorage = useKeptChoice([...pbsStorages, ...backupStorages].map((s: any) => s.storage as string), picked);
  // An open prune belongs to the store and node it was opened for.
  useEffect(() => { setPruneDialog(false); }, [effectiveStorage, selectedNode]);
  const effectiveStorageObj = backupStorages.find((s: any) => s.storage === effectiveStorage);
  const isPbs = effectiveStorageObj?.storage_type === 'pbs';

  // Fetch prune preview
  const parsedVmid = vmidFilter ? parseInt(vmidFilter, 10) : undefined;
  const {
    data: pruneResp,
    isLoading: pruneLoading,
    isError: pruneError,
    error: pruneFailure,
    refetch: refetchPrune,
  } = useQuery({
    queryKey: ['hypervisor', 'prune-preview', controllerId, selectedNode, effectiveStorage, parsedVmid],
    queryFn: () =>
      hypervisorApi.getPrunePreview(
        controllerId,
        selectedNode,
        effectiveStorage,
        parsedVmid && !isNaN(parsedVmid) ? parsedVmid : undefined,
      ),
    enabled: !!controllerId && !!selectedNode && !!effectiveStorage && isPbs,
    retry: false,
    refetchInterval: pollUntilFinal(60_000),
  });
  const pruneItems: any[] = (pruneResp?.data as any) || [];

  // Proxmox removes only what it marks "remove". Every other mark (keep, protected, renamed) stays.
  const isRemoved = (i: any): boolean => i.mark === 'remove' || !!i['remove'];
  const removeCount = pruneItems.filter(isRemoved).length;
  const keepCount = pruneItems.length - removeCount;
  // Without a read there is no number: not while it loads, not after it failed, not for a store that is not PBS.
  const countsKnown = isPbs && !!pruneResp && !pruneError;

  // The dialog's own preview, with the keep values it will stage. The counts above follow the storage's retention
  // (and fail where none is set); the prune deletes by these values, so the dialog shows what they remove before
  // anything is staged (cce63f946 takes them on the preview).
  const toKeep = keepCountOf;
  const anyKeepBad = [pruneKeepLast, pruneKeepDaily, pruneKeepWeekly, pruneKeepMonthly].some(keepFieldBad);
  const dialogKeep = {
    keep_last: toKeep(pruneKeepLast),
    keep_daily: toKeep(pruneKeepDaily),
    keep_weekly: toKeep(pruneKeepWeekly),
    keep_monthly: toKeep(pruneKeepMonthly),
  };
  // A keep field holding anything but 1 to 365 blocks the preview and the prune: the count it means is not sent.
  const anyKeep = !anyKeepBad && Object.values(dialogKeep).some((v) => v !== undefined);
  const dialogVmid = parsedVmid && !isNaN(parsedVmid) ? parsedVmid : undefined;
  const {
    data: dialogPreviewResp,
    isFetching: dialogPreviewLoading,
    isError: dialogPreviewFailed,
    error: dialogPreviewError,
  } = useQuery({
    queryKey: ['hypervisor', 'prune-preview', controllerId, selectedNode, effectiveStorage, dialogVmid, dialogKeep],
    queryFn: () => hypervisorApi.getPrunePreview(controllerId, selectedNode, effectiveStorage, dialogVmid, dialogKeep),
    enabled: pruneDialog && !!controllerId && !!selectedNode && !!effectiveStorage && isPbs && anyKeep,
    retry: false,
  });
  const dialogItems: any[] = Array.isArray(dialogPreviewResp?.data) ? (dialogPreviewResp?.data as any[]) : [];
  const dialogRemove = dialogItems.filter(isRemoved).length;
  const dialogPreviewReady = anyKeep && !!dialogPreviewResp && !dialogPreviewLoading && !dialogPreviewFailed;

  // Prune mutation
  const pruneMut = useMutation({
    mutationFn: () =>
      // STAGED -- see BackupAgeTab. The direct prune endpoint refuses this
      // as catastrophic, so this button always returned HTTP 400.
      hypervisorApi.stageBackupPrune(controllerId, {
        node: selectedNode,
        storage: effectiveStorage,
        ...dialogKeep,
        vmid: dialogVmid,
      }),
    onSuccess: () => {
      toast({ title: t('PBSTab.toast.pruneStaged.title'), description: t('PBSTab.toast.pruneStaged.description') });
      setPruneDialog(false);
      queryClient.invalidateQueries({ queryKey: ['pending-changes'] });
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'prune-preview'] });
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'storage-content'] });
    },
    onError: (err: any) => {
      toast({ title: t('PBSTab.toast.pruneFailed.title'), description: getApiErrorMessage(err, t('PBSTab.toast.pruneFailed.description')), variant: 'destructive' });
    },
  });

  return (
    <div className="space-y-4">
      {storageError && (
        <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {t('PBSTab.storageError.prefix')}{String(getApiErrorMessage(storageErr, t('PBSTab.storageError.unknown')))}.
          {' '}{t('PBSTab.storageError.suffix')}
        </div>
      )}
      {/* Controls */}
      <div className="flex flex-wrap items-center gap-4">
        <div className="flex items-center gap-2">
          <Label className="text-sm whitespace-nowrap">{t('PBSTab.controls.nodeLabel')}</Label>
          <Select value={selectedNode} onValueChange={setSelectedNode}>
            <SelectTrigger aria-label={t('PBSTab.controls.nodeLabel')} className="w-auto min-w-[180px] max-w-[280px]">
              <SelectValue placeholder={t('PBSTab.controls.nodePlaceholder')} />
            </SelectTrigger>
            <SelectContent>
              {nodes.map((n) => (
                <SelectItem key={n.node} value={n.node}>
                  {n.node}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="flex items-center gap-2">
          <Label className="text-sm whitespace-nowrap">{t('PBSTab.controls.storageLabel')}</Label>
          <Select value={effectiveStorage} onValueChange={setSelectedStorage}>
            <SelectTrigger aria-label={t('PBSTab.controls.storageLabel')} className="w-auto min-w-[180px] max-w-[280px]">
              <SelectValue placeholder={t('PBSTab.controls.storagePlaceholder')} />
            </SelectTrigger>
            <SelectContent>
              {backupStorages.length === 0 && storageResp ? (
                <SelectItem value="_none" disabled>
                  {t('PBSTab.controls.noBackupStorage')}
                </SelectItem>
              ) : (
                backupStorages.map((s: any) => (
                  <SelectItem key={s.storage} value={s.storage}>
                    {s.storage} ({s.storage_type})
                  </SelectItem>
                ))
              )}
            </SelectContent>
          </Select>
        </div>

        <div className="flex items-center gap-2">
          <Label className="text-sm whitespace-nowrap">{t('PBSTab.controls.vmidLabel')}</Label>
          <Input inputMode="numeric" aria-label={t('PBSTab.controls.vmidLabel')}
            value={vmidFilter}
            onChange={(e) => setVmidFilter(e.target.value.replace(/\D/g, ''))}
            placeholder={t('PBSTab.controls.vmidPlaceholder')}
            className="w-[100px]"
          />
        </div>

        <Button variant="outline" size="sm" aria-label={t('HypervisorPage.rowAction', { action: t('PBSTab.actions.refresh'), name: t('HypervisorPage.tabs.pbs') })} onClick={() => refetchPrune()}>
          <RefreshCw className="h-3.5 w-3.5 mr-1" /> {t('PBSTab.actions.refresh')}
        </Button>

        <Button
          variant="destructive"
          size="sm"
          onClick={() => setPruneDialog(true)}
          disabled={!mayWrite || !effectiveStorage || !isPbs}
        >
          <Trash2 className="h-3.5 w-3.5 mr-1" /> {t('PBSTab.actions.pruneBackups')}
        </Button>
      </div>

      {/* Summary Cards */}
      <p className="text-xs text-muted-foreground">{t('PBSTab.summary.storageRetention')}</p>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card>
          <CardContent noOffset className="text-center">
            <p className="text-xs text-muted-foreground mb-1">{t('PBSTab.summary.totalBackups')}</p>
            <p className="text-2xl font-bold">{countsKnown ? pruneItems.length : '-'}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent noOffset className="text-center">
            <p className="text-xs text-muted-foreground mb-1">{t('PBSTab.summary.keep')}</p>
            <p className={cn('text-2xl font-bold', countsKnown && 'text-success')}>{countsKnown ? keepCount : '-'}</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent noOffset className="text-center">
            <p className="text-xs text-muted-foreground mb-1">{t('PBSTab.summary.remove')}</p>
            <p className={cn('text-2xl font-bold', countsKnown && 'text-destructive')}>{countsKnown ? removeCount : '-'}</p>
          </CardContent>
        </Card>
      </div>

      {/* Prune Preview Table */}
      {storageLoading ? (
        <Skeleton className="h-64" />
      ) : storageError && !effectiveStorage ? null : !effectiveStorage ? (
        <Card>
          <CardContent noOffset className="py-8 text-center">
            <Archive className="h-10 w-10 mx-auto text-muted-foreground mb-2" />
            <p className="text-sm font-medium mb-1">{t('PBSTab.empty.noStorage.title')}</p>
            <p className="text-xs text-muted-foreground">
              {t('PBSTab.empty.noStorage.description')}
            </p>
          </CardContent>
        </Card>
      ) : !isPbs ? (
        <Card>
          <CardContent noOffset className="py-8 text-center">
            <Archive className="h-10 w-10 mx-auto text-muted-foreground mb-2" />
            <p className="text-sm font-medium mb-1">{t('PBSTab.empty.notPbs.title')}</p>
            <p className="text-xs text-muted-foreground">
              <strong>{effectiveStorage}</strong> ({effectiveStorageObj?.storage_type}) {t('PBSTab.empty.notPbs.description')}
              {pbsStorages.length === 0 && ` ${t('PBSTab.empty.notPbs.noPbsConfigured')}`}
            </p>
          </CardContent>
        </Card>
      ) : pruneLoading ? (
        <Skeleton className="h-64" />
      ) : pruneError ? (
        <ErrorState error={pruneFailure} message={t('PBSTab.pruneError')} onRetry={() => refetchPrune()} />
      ) : pruneItems.length === 0 ? (
        <Card>
          <CardContent noOffset className="py-8 text-center">
            <Archive className="h-10 w-10 mx-auto text-muted-foreground mb-2" />
            <p className="text-sm text-muted-foreground">
              {!effectiveStorage
                ? t('PBSTab.empty.noStorageOnNode')
                : vmidFilter
                  ? t('PBSTab.empty.noSnapshotsForVmid', { vmid: vmidFilter })
                  : t('PBSTab.empty.noSnapshots')}
            </p>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium">{t('PBSTab.table.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('PBSTab.table.vmid')}</TableHead>
                  <TableHead>{t('PBSTab.table.type')}</TableHead>
                  <TableHead>{t('PBSTab.table.created')}</TableHead>
                  <TableHead>{t('PBSTab.table.size')}</TableHead>
                  <TableHead>{t('PBSTab.table.mark')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pruneItems.map((item: any, idx: number) => {
                  const removed = isRemoved(item);
                  return (
                    <TableRow key={idx} className={removed ? 'bg-destructive/5' : ''}>
                      <TableCell className="font-mono text-xs">{item.vmid ?? '-'}</TableCell>
                      <TableCell className="text-xs">{item.type || item.ctype || '-'}</TableCell>
                      <TableCell className="text-xs">
                        {formatTimestamp(item.ctime)}
                      </TableCell>
                      <TableCell className="text-xs tabular-nums">
                        {item.size ? formatBytes(item.size) : '-'}
                      </TableCell>
                      <TableCell>
                        {removed ? (
                          <Badge variant="destructive" className="gap-1 text-xs">
                            <Trash2 className="h-3 w-3" /> {t('PBSTab.mark.remove')}
                          </Badge>
                        ) : (
                          <Badge variant="default" className="gap-1 text-xs">
                            <Shield className="h-3 w-3" /> {t(item.mark === 'protected' ? 'PBSTab.mark.protected' : 'PBSTab.mark.keep')}
                          </Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Prune Confirmation Dialog */}
      <Dialog open={pruneDialog} onOpenChange={(o) => { if (!pruneMut.isPending) setPruneDialog(o); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <AlertTriangle className="h-5 w-5 text-warning" />
              {t('PBSTab.dialog.title')}
            </DialogTitle>
            <DialogDescription>
              {t('PBSTab.dialog.descriptionPrefix')}{' '}
              <strong>{effectiveStorage}</strong> ({selectedNode}).
              {' '}{t('PBSTab.dialog.descriptionSuffix')}
            </DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <Label className="text-xs">{t('PBSTab.dialog.keepLast')}</Label>
              <Input aria-label={t('PBSTab.dialog.keepLast')}
                type="number"
                min={1}
                max={365}
                aria-invalid={keepFieldBad(pruneKeepLast)}
                value={pruneKeepLast}
                onChange={(e) => setPruneKeepLast(e.target.value)}
              />
            </div>
            <div>
              <Label className="text-xs">{t('PBSTab.dialog.keepDaily')}</Label>
              <Input aria-label={t('PBSTab.dialog.keepDaily')}
                type="number"
                min={1}
                max={365}
                aria-invalid={keepFieldBad(pruneKeepDaily)}
                value={pruneKeepDaily}
                onChange={(e) => setPruneKeepDaily(e.target.value)}
              />
            </div>
            <div>
              <Label className="text-xs">{t('PBSTab.dialog.keepWeekly')}</Label>
              <Input aria-label={t('PBSTab.dialog.keepWeekly')}
                type="number"
                min={1}
                max={365}
                aria-invalid={keepFieldBad(pruneKeepWeekly)}
                value={pruneKeepWeekly}
                onChange={(e) => setPruneKeepWeekly(e.target.value)}
              />
            </div>
            <div>
              <Label className="text-xs">{t('PBSTab.dialog.keepMonthly')}</Label>
              <Input aria-label={t('PBSTab.dialog.keepMonthly')}
                type="number"
                min={1}
                max={365}
                aria-invalid={keepFieldBad(pruneKeepMonthly)}
                value={pruneKeepMonthly}
                onChange={(e) => setPruneKeepMonthly(e.target.value)}
              />
            </div>
          </div>

          <p className="text-xs text-muted-foreground">
            {dialogVmid ? <>{t('PBSTab.dialog.filteringToVmid')} <strong>{vmidFilter}</strong></> : t('PBSTab.dialog.allGuests')}
          </p>

          <p className="text-sm" role="status" data-testid="prune-dialog-preview">
            {anyKeepBad
              ? t('PBSTab.dialog.keepRange')
              : !anyKeep
              ? t('PBSTab.dialog.previewNeedsKeep')
              : dialogPreviewLoading
                ? t('PBSTab.dialog.previewLoading')
                : dialogPreviewFailed
                  ? t('PBSTab.dialog.previewFailed', { reason: getApiErrorMessage(dialogPreviewError) })
                  : dialogRemove === 0
                    ? t('PBSTab.dialog.previewNothing', { count: dialogItems.length })
                    : t('PBSTab.dialog.previewResult', { remove: dialogRemove, count: dialogItems.length })}
          </p>

          <DialogFooter>
            <Button variant="outline" onClick={() => setPruneDialog(false)}>
              {t('PBSTab.actions.cancel')}
            </Button>
            <Button
              variant="destructive"
              onClick={() => pruneMut.mutate()}
              disabled={pruneMut.isPending || !dialogPreviewReady || dialogRemove === 0}
            >
              {pruneMut.isPending ? (
                <Loader2 className="h-4 w-4 mr-1 animate-spin" />
              ) : (
                <Trash2 className="h-4 w-4 mr-1" />
              )}
              {t('PBSTab.actions.pruneNow')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
