// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { Loader2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { hypervisorApi, type BulkVMTarget, type BulkActionResult } from '@/lib/api';
import { isRefusedReceipt, RefusedReceipt } from '../RefusedReceipt';
import { getApiErrorMessage } from '@/lib/api/errors';
import { newHypervisorRequestId, reviewedGuestDigest } from '@/lib/api/hypervisor';
import { useUIStore } from '@/stores';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

type ReviewedTarget = BulkVMTarget & { request_id: string; expected_digest: string; summary: string };
/** The bulk answer carries no reason yet; RefusedReceipt then reads it from the change itself. */
type DeleteReceipt = BulkActionResult & { failure_reason?: string | null };

/** Mount once per explicit review. Selection, refresh and retries cannot change its intent. */
export function DeleteGuestDialog({ controllerId, targets, onClose }: {
  controllerId: string; targets: BulkVMTarget[]; onClose: () => void;
}) {
  const { t } = useTranslation('hypervisor');
  const queryClient = useQueryClient();
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const [intent] = useState(() => ({ controllerId, targets: targets.map((target) => ({
    node: target.node, vm_type: target.vm_type, vmid: target.vmid, request_id: newHypervisorRequestId(),
  })) }));
  const [review, setReview] = useState<ReviewedTarget[] | null>(null);
  /** Why a guest cannot be deleted, by its request id. */
  const [problems, setProblems] = useState<Record<string, string>>({});
  const reviewFailed = Object.keys(problems).length > 0;
  const [typed, setTyped] = useState('');
  const [receipts, setReceipts] = useState<DeleteReceipt[] | null>(null);
  const controllerChanged = controllerId !== intent.controllerId;
  useEffect(() => {
    let cancelled = false;
    const found: Record<string, string> = {};
    void Promise.all(intent.targets.map(async (target) => {
      const refuse = (why: string) => { found[target.request_id] = why; return null; };
      try {
        const { data: config } = await hypervisorApi.getVMConfig(intent.controllerId, target.node, target.vm_type, target.vmid);
        const digest = reviewedGuestDigest(config);
        if (config.lock) return refuse(t('DeleteGuestDialog.locked', { lock: String(config.lock) }));
        if (![undefined, 0, false, '0'].some((value) => value === config.protection)) return refuse(t('DeleteGuestDialog.protected'));
        if (!digest) return refuse(t('DeleteGuestDialog.unverified'));
        // Show relevant identity and disks without copying password/cloud-init fields.
        const identity = String(config.name ?? config.hostname ?? target.vmid);
        const disks = Object.entries(config).filter(([key]) => /^(scsi|virtio|ide|sata|mp)\d+$|^rootfs$/.test(key))
          .map(([key, value]) => `${key}: ${String(value)}`).join('\n');
        return { ...target, expected_digest: digest, summary: `${identity}\n${disks}` };
      } catch (error) {
        return refuse(getApiErrorMessage(error, t('DeleteGuestDialog.unverified')));
      }
    })).then((value) => {
      if (cancelled) return;
      const reviewed = value.filter((target) => target !== null);
      // All or nothing: one guest that cannot be deleted stops the whole request.
      if (reviewed.length === intent.targets.length) setReview(reviewed);
      else setProblems(found);
    });
    return () => { cancelled = true; };
    // The words of the reasons are those of the language the review ran in.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intent]);
  const mutation = useMutation({
    retry: false,
    mutationFn: async (): Promise<DeleteReceipt[]> => {
      if (!review || controllerChanged || readOnly || typed !== 'DELETE') throw new Error('Deletion not reviewed');
      const payload = review.map(({ node, vm_type, vmid, request_id, expected_digest }) => ({ node, vm_type, vmid, request_id, expected_digest }));
      if (payload.length === 1) {
        const target = payload[0];
        const { data } = await hypervisorApi.deleteVM(intent.controllerId, target.node, target.vm_type, target.vmid, {
          request_id: target.request_id, expected_digest: target.expected_digest,
        });
        return [{ ...data, node: target.node, success: data.status === 'applied' }];
      }
      return (await hypervisorApi.bulkAction(intent.controllerId, { action: 'delete', targets: payload })).data;
    },
    onSuccess: (data) => { setReceipts(data); queryClient.invalidateQueries({ queryKey: ['hypervisor'] }); },
  });
  return <Dialog open onOpenChange={(open) => { if (!open && !mutation.isPending) onClose(); }}>
    <DialogContent className="sm:max-w-xl">
      <DialogHeader>
        <DialogTitle>{t('DeleteGuestDialog.title')}</DialogTitle>
        <DialogDescription>{t('DeleteGuestDialog.warning')}</DialogDescription>
      </DialogHeader>
      <p className="text-sm">{t('DeleteGuestDialog.limit')}</p>
      <div className="max-h-60 overflow-auto space-y-2">
        {(review ?? intent.targets).map((target) => <div key={target.request_id} className="rounded border p-2 text-sm">
          <p>{target.vm_type === 'lxc' ? 'CT' : 'VM'} {target.vmid} · {target.node}</p>
          {'summary' in target && typeof target.summary === 'string' && <pre className="whitespace-pre-wrap wrap-anywhere text-xs">{target.summary}</pre>}
          {problems[target.request_id] && <p className="break-words text-destructive">{problems[target.request_id]}</p>}
          <p className="font-mono text-xs">{target.request_id}</p>
        </div>)}
      </div>
      {!review && !reviewFailed && <p role="status">{t('DeleteGuestDialog.loading')}</p>}
      {(reviewFailed || controllerChanged) && <p role="alert">{t('DeleteGuestDialog.reviewFailed')}</p>}
      {readOnly && <p role="alert">{t('DeleteGuestDialog.readOnly')}</p>}
      {mutation.isError && <p role="alert">{t('HypervisorPage.toast.operationResponseLost')}</p>}
      {mutation.isError && <p className="text-sm">{getApiErrorMessage(mutation.error)}</p>}
      {receipts && <div role="status" className="space-y-2 text-sm">
        {receipts.some((r) => r.status === 'applied') && <p>{t('DeleteGuestDialog.accepted')}</p>}
        {receipts.map((r) => {
          const kind = intent.targets.find((target) => target.vmid === r.vmid)?.vm_type === 'lxc' ? 'CT' : 'VM';
          const receipt = { status: r.status ?? '', change_id: r.change_id ?? '', failure_reason: r.failure_reason };
          return <div key={r.request_id ?? r.vmid} data-receipt className="space-y-1 rounded border p-2">
            <p className="font-medium">{kind} {r.vmid} · {r.node}</p>
            {isRefusedReceipt(receipt) && r.change_id
              ? <RefusedReceipt controllerId={intent.controllerId} receipt={receipt} />
              : <p>{t(r.status === 'applied' ? 'DeleteGuestDialog.sent' : r.status === 'pending' ? 'DeleteGuestDialog.waiting' : r.change_id ? 'DeleteGuestDialog.unclear' : 'DeleteGuestDialog.notAccepted')}</p>}
            {r.error && <p>{r.error}</p>}
            {!isRefusedReceipt(receipt) && r.change_id && <p className="font-mono text-xs wrap-anywhere">{r.change_id}</p>}
          </div>;
        })}
      </div>}
      <Label htmlFor="delete-guest-confirm">{t('DeleteGuestDialog.type')}</Label>
      <Input id="delete-guest-confirm" value={typed} onChange={(event) => setTyped(event.target.value)} autoComplete="off" />
      <DialogFooter>
        <Button variant="outline" disabled={mutation.isPending} onClick={onClose}>{t(receipts ? 'BulkActionBar.results.close' : 'HypervisorPage.actions.cancel')}</Button>
        <Button variant="destructive" disabled={!review?.length || reviewFailed || controllerChanged || readOnly || typed !== 'DELETE' || mutation.isPending || receipts !== null}
          onClick={() => mutation.mutate()}>{mutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('DeleteGuestDialog.submit')}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
