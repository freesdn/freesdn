// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Backup Age Tab
 * Shows backup age report with configurable threshold alerting
 * and PBS prune functionality.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { keepCount, keepFieldBad, PRUNE_KEEP_MAX } from '@/lib/pruneKeep';
import type { TFunction } from 'i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle, XCircle, ChevronDown, ChevronRight, Scissors, Eye, Loader2, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import { DestructiveConfirmDialog } from '@/components/ui/destructive-confirm-dialog';
import { ErrorState } from '@/components/ui/empty-state';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Label } from '@/components/ui/label';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useToast } from '@/hooks/use-toast';
import { hypervisorApi } from '@/lib/api';
import { formatBytes } from './helpers';
import { backupAgeStatus, backupAgeCounts } from './backupAge';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';
import { cn } from '@/lib/utils';
import { useRememberedState } from '@/hooks/useRememberedState';

import { pollUntilFinal } from '@/lib/api/liveRead';
interface BackupAgeTabProps {
  controllerId: string;
  nodes: { node: string }[];
}

const buildThresholdOptions = (t: TFunction) => [
  { value: '12', label: t('BackupAgeTab.thresholds.12h') },
  { value: '24', label: t('BackupAgeTab.thresholds.24h') },
  { value: '48', label: t('BackupAgeTab.thresholds.48h') },
  { value: '72', label: t('BackupAgeTab.thresholds.72h') },
  { value: '168', label: t('BackupAgeTab.thresholds.7d') },
];

function formatAge(hours: number | null | undefined, t: TFunction): string {
  if (hours == null) return t('BackupAgeTab.age.never');
  if (hours < 1) return formatUnit(hours * 60, 'minute');
  if (hours < 24) return formatUnit(hours, 'hour', 1);
  // Rounded before it is split: 47.6 hours read "1d 24h".
  const whole = Math.round(hours);
  const days = Math.floor(whole / 24);
  const h = whole % 24;
  return `${formatUnit(days, 'day')} ${formatUnit(h, 'hour')}`;
}

export function BackupAgeTab({ controllerId, nodes }: BackupAgeTabProps) {
  const { t } = useTranslation('hypervisor');
  // The server's own rule for a prune (adapter_proxmox_backup.py).
  const mayWrite = useMayWrite('hypervisor:write');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const thresholdOptions = buildThresholdOptions(t);
  const [thresholdHours, setThresholdHours] = useRememberedState<string>('backupThresholdHours', '24');

  const { data: reportResp, isLoading, isError, error: failure, refetch } = useQuery({
    queryKey: ['hypervisor', 'backup-age', controllerId, thresholdHours],
    queryFn: () => hypervisorApi.getBackupAgeReport(controllerId, parseInt(thresholdHours)),
    enabled: !!controllerId,
    refetchInterval: pollUntilFinal(60_000),
  });
  const report: any = reportResp?.data || {};
  const vms: any[] = report?.vms || report?.guests || [];

  // One storage that does not answer leaves every older guest "Unknown", so the report names it.
  const failures: { node: string; storage?: string | null }[] = report.read_failures ?? [];
  const notRead = [...new Set(failures.map((f) => (f.storage
    ? t('BackupAgeTab.errors.storageOnNode', { storage: f.storage, node: f.node })
    : f.node === 'cluster' ? t('BackupAgeTab.errors.nodeList') : f.node)))];

  const statusOf = (v: any) => backupAgeStatus(v, report.complete ?? true);
  const counts = backupAgeCounts({ ...report, vms });
  const totalVMs = counts.total;
  const neverBacked = counts.never;
  const stale = counts.stale;
  const ok = counts.ok;
  const sorted = [...vms].sort((a: any, b: any) => {
    const order = { unknown: 4, never: 3, stale: 2, ok: 1 };
    const difference = order[statusOf(b)] - order[statusOf(a)];
    return difference || (b.age_hours ?? Infinity) - (a.age_hours ?? Infinity);
  });

  // ── Prune section state ─────────────────────────────────────────────
  const [pruneExpanded, setPruneExpanded] = useState(false);
  // Prune is irreversible; the typed-confirm dialog replaces the
  // bare confirm() one-click trap.
  const [pruneConfirmOpen, setPruneConfirmOpen] = useState(false);
  const [pruneNode, setPruneNode] = useState(nodes[0]?.node || '');
  useEffect(() => {
    if (!pruneNode && nodes.length > 0) setPruneNode(nodes[0].node);
  }, [nodes, pruneNode]);
  const [pruneStorage, setPruneStorage] = useState('');
  const [pruneVmid, setPruneVmid] = useState('');
  const [keepLast, setKeepLast] = useState('');
  const [keepHourly, setKeepHourly] = useState('');
  const [keepDaily, setKeepDaily] = useState('');
  const [keepWeekly, setKeepWeekly] = useState('');
  const [keepMonthly, setKeepMonthly] = useState('');
  const [keepYearly, setKeepYearly] = useState('');
  const [prunePreview, setPrunePreview] = useState<any[] | null>(null);
  // A preview answers for the values it was asked with: once any of them changes it no longer shows what the
  // prune would delete, so it goes.
  useEffect(() => {
    setPrunePreview(null);
  }, [pruneNode, pruneStorage, pruneVmid, keepLast, keepHourly, keepDaily, keepWeekly, keepMonthly, keepYearly]);
  const toKeep = keepCount;
  const anyKeepBad = [keepLast, keepHourly, keepDaily, keepWeekly, keepMonthly, keepYearly].some(keepFieldBad);
  const keepValues = () => ({
    keep_last: toKeep(keepLast),
    keep_hourly: toKeep(keepHourly),
    keep_daily: toKeep(keepDaily),
    keep_weekly: toKeep(keepWeekly),
    keep_monthly: toKeep(keepMonthly),
    keep_yearly: toKeep(keepYearly),
  });

  // What the confirmation names: the values the prune deletes by, and the guests it covers.
  const keepText = Object.entries(keepValues())
    .filter(([, value]) => value !== undefined)
    .map(([key, value]) => `${t(`BackupAgeTab.prune.${key.replace(/_(\w)/, (_m, c: string) => c.toUpperCase())}`)}: ${value}`)
    .join(', ');

  // Fetch storage pools for the selected prune node
  const { data: storageResp, isLoading: storageLoading, isError: storageError, refetch: refetchStorage } = useQuery({
    queryKey: ['hypervisor', 'storage', controllerId, pruneNode],
    queryFn: () => hypervisorApi.getStorage(controllerId, pruneNode),
    enabled: !!controllerId && !!pruneNode && pruneExpanded,
  });
  const storagePools: any[] = (storageResp?.data || []).filter(
    (s: any) => s.content?.includes('backup')
  );

  const prunePreviewMutation = useMutation({
    mutationFn: () => {
      if (!pruneNode || !pruneStorage) throw new Error(t('BackupAgeTab.errors.selectNodeStorage'));
      return hypervisorApi.getPrunePreview(
        controllerId, pruneNode, pruneStorage,
        pruneVmid ? parseInt(pruneVmid) : undefined,
        keepValues(),
      );
    },
    onSuccess: (resp) => {
      const data = resp?.data;
      setPrunePreview(Array.isArray(data) ? data : []);
    },
    onError: (err: any) => {
      toast({ title: t('BackupAgeTab.toast.previewFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  const pruneNowMutation = useMutation({
    mutationFn: () => {
      if (!pruneNode || !pruneStorage) throw new Error(t('BackupAgeTab.errors.selectNodeStorage'));
      // STAGED. The direct prune endpoint refuses this outright -- prune
      // permanently deletes backup archives, and the direct path runs no
      // pre-flight -- so "Prune Now" returned HTTP 400 on every click. The
      // operator applies the staged change from the Pending Changes drawer,
      // which carries the confirmed=true second factor.
      return hypervisorApi.stageBackupPrune(controllerId, {
        node: pruneNode,
        storage: pruneStorage,
        ...keepValues(),
        vmid: pruneVmid ? parseInt(pruneVmid) : undefined,
      });
    },
    onSuccess: () => {
      toast({
        title: t('BackupAgeTab.toast.pruneStaged.title'),
        description: t('BackupAgeTab.toast.pruneStaged.description'),
      });
      setPrunePreview(null);
      queryClient.invalidateQueries({ queryKey: ['pending-changes'] });
      queryClient.invalidateQueries({ queryKey: ['hypervisor', 'backup-age'] });
    },
    onError: (err: any) => {
      toast({ title: t('BackupAgeTab.toast.pruneFailed'), description: getApiErrorMessage(err), variant: 'destructive' });
    },
  });

  return (
    <div className="space-y-4">
      {isError && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {t('BackupAgeTab.errors.loadBanner')}
          <button onClick={() => refetch()} className="underline ml-2">{t('BackupAgeTab.actions.retry')}</button>
        </div>
      )}
      {/* Controls */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <Label className="text-sm">{t('BackupAgeTab.labels.threshold')}</Label>
          <Select value={thresholdHours} onValueChange={setThresholdHours}>
            <SelectTrigger aria-label={t('BackupAgeTab.labels.threshold')} className="w-auto min-w-[140px] max-w-[280px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {thresholdOptions.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>{opt.label}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {isLoading ? (
        <Skeleton className="h-64" />
      ) : isError ? (
        <ErrorState error={failure} message={t('BackupAgeTab.errors.loadReport')} onRetry={() => refetch()} />
      ) : (
        <>
          {report.complete === false && (
            <div role="status" className="rounded-md border border-warning/40 bg-warning/10 p-3 text-sm">
              {t('BackupAgeTab.errors.incomplete')}
              {notRead.length > 0 && (
                <span className="mt-1 block break-words">{t('BackupAgeTab.errors.notRead', { places: notRead.join(', ') })}</span>
              )}
            </div>
          )}
          {/* Summary Cards */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <Card>
              <CardContent noOffset className="text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('BackupAgeTab.summary.totalVMs')}</p>
                <p className="text-2xl font-bold">{totalVMs}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent noOffset className="text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('BackupAgeTab.summary.backedUpOk')}</p>
                <p className="text-2xl font-bold text-success">{ok}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent noOffset className="text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('BackupAgeTab.summary.stale')}</p>
                <p className="text-2xl font-bold text-warning">{stale}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent noOffset className="text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('BackupAgeTab.summary.neverBackedUp')}</p>
                <p className="text-2xl font-bold text-destructive">{neverBacked}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent noOffset className="text-center">
                <p className="text-xs text-muted-foreground mb-1">{t('BackupAgeTab.summary.unknown')}</p>
                <p className="text-2xl font-bold text-warning">{counts.unknown}</p>
              </CardContent>
            </Card>
          </div>

          {/* VM Table */}
          {sorted.length === 0 ? (
            <p className="text-sm text-muted-foreground text-center py-8">{t('BackupAgeTab.empty.noVMs')}</p>
          ) : (
            <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('BackupAgeTab.table.vmid')}</TableHead>
                  <TableHead>{t('BackupAgeTab.table.name')}</TableHead>
                  <TableHead>{t('BackupAgeTab.table.node')}</TableHead>
                  <TableHead>{t('BackupAgeTab.table.lastBackup')}</TableHead>
                  <TableHead>{t('BackupAgeTab.table.age')}</TableHead>
                  <TableHead>{t('BackupAgeTab.table.status')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sorted.map((vm: any) => (
                  <TableRow key={vm.vmid}>
                    <TableCell className="font-mono text-xs">{vm.vmid}</TableCell>
                    <TableCell className="font-medium text-sm">{vm.name || '-'}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{vm.node || '-'}</TableCell>
                    <TableCell className="text-xs">
                      {vm.last_backup_time
                        ? formatDateTime(new Date(typeof vm.last_backup_time === 'number' ? vm.last_backup_time * 1000 : vm.last_backup_time))
                        : '-'}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs tabular-nums">{statusOf(vm) === 'unknown' && vm.age_hours == null ? t('BackupAgeTab.status.unknown') : formatAge(vm.age_hours, t)}</TableCell>
                    <TableCell>
                      {statusOf(vm) === 'unknown' ? (
                        <Badge variant="outline" className="gap-1 whitespace-nowrap text-xs">
                          <AlertTriangle className="h-3 w-3" /> {t('BackupAgeTab.status.unknown')}
                        </Badge>
                      ) : statusOf(vm) === 'ok' ? (
                        <Badge variant="default" className="gap-1 whitespace-nowrap text-xs">
                          <CheckCircle className="h-3 w-3" /> {t('BackupAgeTab.status.ok')}
                        </Badge>
                      ) : statusOf(vm) === 'stale' ? (
                        <Badge variant="secondary" className="gap-1 whitespace-nowrap text-xs bg-warning/10 text-warning border-warning/20">
                          <AlertTriangle className="h-3 w-3" /> {t('BackupAgeTab.status.stale')}
                        </Badge>
                      ) : (
                        <Badge variant="destructive" className="gap-1 whitespace-nowrap text-xs">
                          <XCircle className="h-3 w-3" /> {t('BackupAgeTab.status.never')}
                        </Badge>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            </div>
          )}
        </>
      )}

      {/* ── Prune Backups Section ──────────────────────────────────────── */}
      <Card>
        <CardHeader
          className={cn('pb-2 cursor-pointer', PRESSABLE_FOCUS)}
          onClick={() => setPruneExpanded(!pruneExpanded)} {...pressable(() => setPruneExpanded(!pruneExpanded), { expanded: pruneExpanded })}
        >
          <CardTitle className="text-sm flex items-center gap-2">
            {pruneExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
            <Scissors className="h-4 w-4 text-muted-foreground" />
            {t('BackupAgeTab.prune.title')}
          </CardTitle>
        </CardHeader>
        {pruneExpanded && (
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.node')}</Label>
                <Select value={pruneNode} onValueChange={(v) => { setPruneNode(v); setPruneStorage(''); setPrunePreview(null); }}>
                  <SelectTrigger aria-label={t('BackupAgeTab.prune.node')} className="h-8">
                    <SelectValue placeholder={t('BackupAgeTab.prune.selectNode')} />
                  </SelectTrigger>
                  <SelectContent>
                    {nodes.map((n) => (
                      <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.storage')}</Label>
                <Select value={pruneStorage} onValueChange={(v) => { setPruneStorage(v); setPrunePreview(null); }}>
                  <SelectTrigger aria-label={t('BackupAgeTab.prune.storage')} className="h-8">
                    <SelectValue placeholder={t(storageLoading ? 'BackupAgeTab.prune.loadingStorage' : 'BackupAgeTab.prune.selectStorage')} />
                  </SelectTrigger>
                  <SelectContent>
                    {storagePools.map((s: any) => (
                      <SelectItem key={s.storage} value={s.storage}>{s.storage}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {storageResp && storagePools.length === 0 && (
                  <p className="mt-1 text-xs text-muted-foreground">{t('BackupAgeTab.prune.noStorage')}</p>
                )}
              </div>
            </div>
            {storageError && (
              <p role="alert" className="text-xs text-destructive">
                {t('BackupAgeTab.errors.loadStorage')}
                <button type="button" onClick={() => void refetchStorage()} className="ml-2 underline">{t('BackupAgeTab.actions.retry')}</button>
              </p>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.keepLast')}</Label>
                <Input aria-label={t('BackupAgeTab.prune.keepLast')} className="h-8" type="number" min={1} max={PRUNE_KEEP_MAX} aria-invalid={keepFieldBad(keepLast)} value={keepLast} onChange={(e) => setKeepLast(e.target.value)} placeholder="-" />
              </div>
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.keepHourly')}</Label>
                <Input aria-label={t('BackupAgeTab.prune.keepHourly')} className="h-8" type="number" min={1} max={PRUNE_KEEP_MAX} aria-invalid={keepFieldBad(keepHourly)} value={keepHourly} onChange={(e) => setKeepHourly(e.target.value)} placeholder="-" />
              </div>
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.keepDaily')}</Label>
                <Input aria-label={t('BackupAgeTab.prune.keepDaily')} className="h-8" type="number" min={1} max={PRUNE_KEEP_MAX} aria-invalid={keepFieldBad(keepDaily)} value={keepDaily} onChange={(e) => setKeepDaily(e.target.value)} placeholder="-" />
              </div>
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.keepWeekly')}</Label>
                <Input aria-label={t('BackupAgeTab.prune.keepWeekly')} className="h-8" type="number" min={1} max={PRUNE_KEEP_MAX} aria-invalid={keepFieldBad(keepWeekly)} value={keepWeekly} onChange={(e) => setKeepWeekly(e.target.value)} placeholder="-" />
              </div>
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.keepMonthly')}</Label>
                <Input aria-label={t('BackupAgeTab.prune.keepMonthly')} className="h-8" type="number" min={1} max={PRUNE_KEEP_MAX} aria-invalid={keepFieldBad(keepMonthly)} value={keepMonthly} onChange={(e) => setKeepMonthly(e.target.value)} placeholder="-" />
              </div>
              <div>
                <Label className="text-xs">{t('BackupAgeTab.prune.keepYearly')}</Label>
                <Input aria-label={t('BackupAgeTab.prune.keepYearly')} className="h-8" type="number" min={1} max={PRUNE_KEEP_MAX} aria-invalid={keepFieldBad(keepYearly)} value={keepYearly} onChange={(e) => setKeepYearly(e.target.value)} placeholder="-" />
              </div>
            </div>
            {anyKeepBad && <p role="alert" className="text-xs text-destructive">{t('BackupAgeTab.prune.keepRange')}</p>}

            <div>
              <Label className="text-xs">{t('BackupAgeTab.prune.vmidFilter')}</Label>
              <Input aria-label={t('BackupAgeTab.prune.vmidFilter')}
                className="h-8 w-[120px]"
                type="number" min={100}
                value={pruneVmid}
                onChange={(e) => setPruneVmid(e.target.value.replace(/\D/g, ''))}
                placeholder={t('BackupAgeTab.prune.allVMs')}
              />
            </div>

            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => prunePreviewMutation.mutate()}
                disabled={!pruneNode || !pruneStorage || prunePreviewMutation.isPending || anyKeepBad}
              >
                {prunePreviewMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />
                ) : (
                  <Eye className="h-3.5 w-3.5 mr-1" />
                )}
                {t('BackupAgeTab.actions.preview')}
              </Button>
              <Button
                size="sm"
                variant="destructive"
                onClick={() => setPruneConfirmOpen(true)}
                // A keep value of 0 (or anything not above 0) is "not set" and is not sent, so only a value above 0
                // counts: "0" in every field used to enable this and stage a prune with no keep values at all.
                disabled={!mayWrite || !pruneNode || !pruneStorage || pruneNowMutation.isPending || anyKeepBad || !Object.values(keepValues()).some((v) => v !== undefined)}
              >
                {pruneNowMutation.isPending ? (
                  <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />
                ) : (
                  <Trash2 className="h-3.5 w-3.5 mr-1" />
                )}
                {t('BackupAgeTab.actions.pruneNow')}
              </Button>
              <DestructiveConfirmDialog
                open={pruneConfirmOpen}
                onOpenChange={setPruneConfirmOpen}
                title={t('BackupAgeTab.dialog.title')}
                description={t('BackupAgeTab.dialog.description', {
                  storage: pruneStorage, node: pruneNode, keep: keepText,
                  guests: pruneVmid ? `VMID ${pruneVmid}` : t('BackupAgeTab.dialog.allGuests'),
                })}
                confirmationText={pruneStorage || 'PRUNE'}
                confirmLabel={t('BackupAgeTab.dialog.confirmLabel')}
                isPending={pruneNowMutation.isPending}
                onConfirm={() => {
                  pruneNowMutation.mutate();
                  setPruneConfirmOpen(false);
                }}
              />
            </div>

            {/* Prune preview results */}
            {prunePreview !== null && (
              <div className="border rounded-md overflow-hidden">
                {prunePreview.length === 0 ? (
                  <p className="text-sm text-muted-foreground text-center py-4">{t('BackupAgeTab.empty.noBackups')}</p>
                ) : (
                  <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="text-xs">{t('BackupAgeTab.previewTable.backup')}</TableHead>
                        <TableHead className="text-xs">{t('BackupAgeTab.previewTable.vmid')}</TableHead>
                        <TableHead className="text-xs">{t('BackupAgeTab.previewTable.size')}</TableHead>
                        <TableHead className="text-xs">{t('BackupAgeTab.previewTable.date')}</TableHead>
                        <TableHead className="text-xs">{t('BackupAgeTab.previewTable.action')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {prunePreview.map((item: any, idx: number) => {
                        const willRemove = item.mark === 'remove' || item.type === 'remove' || item.remove;
                        return (
                          <TableRow key={idx} className={willRemove ? 'bg-destructive/10' : ''}>
                            <TableCell className="font-mono text-[10px] max-w-[300px] truncate" title={item.volid || item.archive || item.filename}>
                              {item.volid || item.archive || item.filename || '-'}
                            </TableCell>
                            <TableCell className="font-mono text-xs">{item.vmid || '-'}</TableCell>
                            <TableCell className="text-xs">{item.size ? formatBytes(item.size) : '-'}</TableCell>
                            <TableCell className="text-xs">
                              {item.ctime
                                ? formatDateTime(new Date(typeof item.ctime === 'number' ? item.ctime * 1000 : item.ctime))
                                : '-'}
                            </TableCell>
                            <TableCell>
                              {willRemove ? (
                                <Badge variant="destructive" className="text-[10px]">{t('BackupAgeTab.previewTable.remove')}</Badge>
                              ) : (
                                <Badge variant="default" className="text-[10px]">{t('BackupAgeTab.previewTable.keep')}</Badge>
                              )}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                  </div>
                )}
              </div>
            )}
          </CardContent>
        )}
      </Card>
    </div>
  );
}
