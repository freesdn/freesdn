// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hypervisor Module - Templates Tab
 * Lists VM/CT templates with "Deploy from template" action.
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation } from '@tanstack/react-query';
import { FileBox, Server, Cpu, MemoryStick, HardDrive, Rocket, Loader2 } from 'lucide-react';
import { useMayOperate } from '../useMayOperate';
import { useUIStore } from '@/stores';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { EmptyState, ErrorState, StaleReadBanner } from '@/components/ui/empty-state';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { hypervisorApi } from '@/lib/api';
import type { HypervisorTabProps } from './types';
import type { HypervisorVM } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { formatDecimal } from '@/lib/number';
import { guestIdOk, guestNameOk } from './helpers';
import { useStableRequestIds } from './stableRequestIds';
import { isRefusedReceipt, RefusedReceipt } from './RefusedReceipt';

export function TemplatesTab({ controllerId, nodes, queryClient }: HypervisorTabProps) {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const { toast } = useToast();

  // Fetch all VMs + CTs to find templates
  const { data: allVmsResp, isLoading: vmsLoading, isError: vmsError, error: vmsFailure, refetch: refetchVms, dataUpdatedAt: vmsUpdatedAt } = useQuery({
    queryKey: ['hypervisor', 'templates', controllerId, 'qemu'],
    queryFn: () => hypervisorApi.getAllVMs(controllerId, 'qemu'),
    enabled: !!controllerId,
  });
  const { data: allCtsResp, isLoading: ctsLoading, isError: ctsError, error: ctsFailure, refetch: refetchCts, dataUpdatedAt: ctsUpdatedAt } = useQuery({
    queryKey: ['hypervisor', 'templates', controllerId, 'lxc'],
    queryFn: () => hypervisorApi.getAllVMs(controllerId, 'lxc'),
    enabled: !!controllerId,
  });

  const templates: HypervisorVM[] = [
    ...(allVmsResp?.data || []).filter((v) => v.template),
    ...(allCtsResp?.data || []).filter((v) => v.template),
  ];

  // Deploy dialog state
  const [deployFrom, setDeployFrom] = useState<HypervisorVM | null>(null);
  const [deployName, setDeployName] = useState('');
  const [deployNode, setDeployNode] = useState('');
  const [deployFull, setDeployFull] = useState(true);
  const [, setDeployStart] = useState(false);
  const [deployNewId, setDeployNewId] = useState('');

  // Fetch next VMID when deploy dialog opens
  const { data: nextIdResp } = useQuery({
    queryKey: ['hypervisor', 'nextid', controllerId],
    queryFn: () => hypervisorApi.getNextVMID(controllerId),
    enabled: !!deployFrom,
  });

  // The ID to deploy as: what was typed, else Proxmox's next free ID. Until 2026-12-08 an ID below 100 was sent as
  // typed and an empty field before the next ID arrived sent 0; Deploy now waits for a valid guest ID, as Clone does.
  const deployId = deployNewId.trim() || String(nextIdResp?.data?.vmid ?? '');
  const deployIdOk = guestIdOk(deployId);
  const deployNameOk = !deployName.trim() || guestNameOk(deployName.trim());

  // The same deployment tried again reuses its request id (a second id would stage a second clone); another VMID,
  // name or node is another request.
  const { idFor, reset: resetRequestIds } = useStableRequestIds();
  const cloneMutation = useMutation({
    retry: false,
    mutationFn: (template: HypervisorVM) => {
      const data = {
        newid: Number(deployId),
        name: deployName.trim() || undefined,
        target: deployNode || undefined,
        full: deployFull,
      };
      return hypervisorApi.cloneVM(controllerId, template.node, template.vm_type, template.vmid, {
        ...data,
        request_id: idFor(JSON.stringify([template.node, template.vm_type, template.vmid, data])),
      });
    },
    // A 202 only says FreeSDN took the request: the receipt says whether Proxmox did. Anything but "applied" has not
    // started, so the dialog stays open and says so.
    onSuccess: (response, template) => {
      queryClient.invalidateQueries({ queryKey: ['hypervisor'] });
      if (response.data.status !== 'applied') return;
      toast({ title: t('TemplatesTab.toast.deployStarted.title'), description: t('TemplatesTab.toast.deployStarted.description', { name: template.name }) });
      setDeployFrom(null);
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    onError: (err: any) => {
      toast({ title: t('TemplatesTab.toast.deployFailed.title'), description: `${t('HypervisorPage.toast.operationResponseLost')} ${getApiErrorMessage(err)}`, variant: 'destructive' });
    },
  });
  const deployReceipt = cloneMutation.data?.data;

  const isLoading = vmsLoading || ctsLoading;
  const isError = vmsError || ctsError;

  const retry = () => { if (vmsError) void refetchVms(); if (ctsError) void refetchCts(); };

  // A refresh that failed leaves the templates, and the deploy dialog somebody may have open.
  if ((vmsError && !allVmsResp) || (ctsError && !allCtsResp)) {
    return <ErrorState message={getApiErrorMessage(vmsFailure ?? ctsFailure, t('TemplatesTab.error.fetch'))} onRetry={retry} />;
  }

  if (isLoading) {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        {[1, 2, 3].map((i) => <Skeleton key={i} className="h-40" />)}
      </div>
    );
  }

  const stale = (
    <StaleReadBanner show={isError} updatedAt={Math.min(vmsError ? vmsUpdatedAt : Infinity, ctsError ? ctsUpdatedAt : Infinity)} onRetry={retry} className="mb-4" />
  );

  if (templates.length === 0) {
    return (
      <>
        {stale}
        <EmptyState
          icon={FileBox}
          title={t('TemplatesTab.empty.title')}
          description={t('TemplatesTab.empty.description')}
        />
      </>
    );
  }

  return (
    <>
      {stale}
      {readOnly && <p className="mb-4 text-sm text-muted-foreground">{t('DeleteGuestDialog.readOnly')}</p>}
      <div className="grid gap-4 grid-cols-1 md:grid-cols-2 lg:grid-cols-3">
        {templates.map((tpl) => (
          <Card key={`${tpl.node}-${tpl.vmid}`} className="group">
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileBox className="h-4 w-4 text-muted-foreground" />
                  <CardTitle className="text-sm">{tpl.name || t('TemplatesTab.card.fallbackName', { vmid: tpl.vmid })}</CardTitle>
                </div>
                <Badge variant="outline" className="text-[10px]">
                  {tpl.vm_type === 'lxc' ? 'CT' : 'VM'} #{tpl.vmid}
                </Badge>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2 text-xs">
                <div className="flex items-center gap-1 text-muted-foreground">
                  <Server className="h-3 w-3" /> {tpl.node}
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <Cpu className="h-3 w-3" /> {t('TemplatesTab.card.cores', { count: tpl.cpu_cores })}
                </div>
                <div className="flex items-center gap-1 text-muted-foreground">
                  <MemoryStick className="h-3 w-3" /> {t('TemplatesTab.card.memoryMb', { value: tpl.memory_mb })}
                </div>
              </div>
              {tpl.disk_gb > 0 && (
                <div className="flex items-center gap-1 text-xs text-muted-foreground">
                  <HardDrive className="h-3 w-3" /> {t('TemplatesTab.card.diskGb', { value: formatDecimal(tpl.disk_gb, 1) })}
                </div>
              )}
              {tpl.tags.length > 0 && (
                <div className="flex gap-1 flex-wrap">
                  {tpl.tags.map((tag) => (
                    <Badge key={tag} variant="secondary" className="text-[10px] px-1">{tag}</Badge>
                  ))}
                </div>
              )}
              <Button
                disabled={!mayOperate || readOnly}
                size="sm"
                className="w-full"
                aria-label={t('HypervisorPage.rowAction', { action: t('TemplatesTab.actions.deploy'), name: tpl.name || tpl.vmid })}
                onClick={() => {
                  setDeployFrom(tpl);
                  setDeployName(`${tpl.name || 'vm'}-${Date.now().toString(36)}`);
                  setDeployNode(tpl.node);
                  setDeployFull(true);
                  setDeployStart(false);
                  setDeployNewId('');
                  resetRequestIds();
                  cloneMutation.reset();
                }}
              >
                <Rocket className="h-3.5 w-3.5 mr-1" /> {t('TemplatesTab.actions.deploy')}
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Deploy from Template Dialog */}
      <Dialog open={!!deployFrom} onOpenChange={(open) => { if (!open) setDeployFrom(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t('TemplatesTab.dialog.title')}</DialogTitle>
            <DialogDescription>
              {t('TemplatesTab.dialog.description', {
                name: deployFrom?.name,
                vmid: deployFrom?.vmid,
                target: deployFrom?.vm_type === 'lxc'
                  ? t('TemplatesTab.dialog.targetContainer')
                  : t('TemplatesTab.dialog.targetVm'),
              })}
            </DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (deployFrom && deployIdOk && deployNameOk) cloneMutation.mutate(deployFrom); }}>
          <div className="space-y-4">
            <div>
              <Label>{t('TemplatesTab.dialog.newVmid')}</Label>
              <Input aria-label={t('TemplatesTab.dialog.newVmid')}
                type="number"
                // Empty means Proxmox's next free ID (the placeholder); showing that ID as the value made the field
                // impossible to clear, so typing after a clear appended to it.
                value={deployNewId}
                onChange={(e) => setDeployNewId(e.target.value)}
                placeholder={t('TemplatesTab.dialog.nextPlaceholder', { vmid: nextIdResp?.data?.vmid ?? '...' })}
                min={100}
                aria-invalid={!deployIdOk}
              />
            </div>
            <div>
              <Label>{t('TemplatesTab.dialog.name')}</Label>
              <Input aria-label={t('TemplatesTab.dialog.name')} value={deployName} onChange={(e) => setDeployName(e.target.value)} aria-invalid={!deployNameOk} />
              {!deployNameOk && <p className="text-xs text-destructive mt-1">{t('GuestName.invalid')}</p>}
            </div>
            <div>
              <Label>{t('TemplatesTab.dialog.targetNode')}</Label>
              <Select value={deployNode} onValueChange={setDeployNode}>
                <SelectTrigger aria-label={t('TemplatesTab.dialog.targetNode')}><SelectValue placeholder={t('TemplatesTab.dialog.sameNode')} /></SelectTrigger>
                <SelectContent>
                  {nodes.filter((n) => n.status === 'online').map((n) => (
                    <SelectItem key={n.node} value={n.node}>{n.node}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center gap-2">
              <Checkbox id="deploy-full" checked={deployFull} onCheckedChange={(v) => setDeployFull(!!v)} />
              <Label htmlFor="deploy-full">{t('TemplatesTab.dialog.fullClone')}</Label>
            </div>
            {deployReceipt && isRefusedReceipt(deployReceipt) && <RefusedReceipt controllerId={controllerId} receipt={deployReceipt} />}
            {deployReceipt && !isRefusedReceipt(deployReceipt) && deployReceipt.status !== 'applied' && (
              <p role="alert" className="rounded border border-warning/40 p-3 text-sm">{t('TemplatesTab.dialog.waiting')}</p>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setDeployFrom(null)}>{t('TemplatesTab.actions.cancel')}</Button>
            <Button type="submit" disabled={!deployIdOk || !deployNameOk || cloneMutation.isPending}>
              {cloneMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {cloneMutation.isPending ? t('TemplatesTab.actions.deploying') : t('TemplatesTab.actions.deploy')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
