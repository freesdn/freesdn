// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { hypervisorApi } from '@/lib/api';
import { newHypervisorRequestId, type FirewallReviewIntent } from '@/lib/api/hypervisor';
import { getApiErrorMessage } from '@/lib/api/errors';
import { isRefusedReceipt, RefusedReceipt } from '../RefusedReceipt';
import { useUIStore } from '@/stores';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';

type Props = { controllerId: string; originControllerId?: string; currentTarget?: FirewallReviewIntent['target']; intent: FirewallReviewIntent; onClose: () => void; onTracked: () => void };
const identity = (t: FirewallReviewIntent['target']) => [t.scope, t.node ?? '', t.vm_type ?? '', t.vmid ?? ''].join(':');
export function FirewallOperationDialog({ controllerId, intent, originControllerId = controllerId, currentTarget = intent.target, onClose, onTracked }: Props) {
  const { t } = useTranslation('hypervisor');
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const [frozen] = useState(() => ({ controllerId: originControllerId, intent: structuredClone(intent), requestId: newHypervisorRequestId() }));
  const [confirmation, setConfirmation] = useState('');
  const [recovery, setRecovery] = useState(false);
  const changed = controllerId !== frozen.controllerId || originControllerId !== frozen.controllerId || identity(currentTarget) !== identity(frozen.intent.target) || JSON.stringify(intent) !== JSON.stringify(frozen.intent);
  const name = identity(frozen.intent.target);
  const review = useMutation({ retry: false, gcTime: 0, mutationFn: () => {
    if (changed) throw new Error('Firewall target changed');
    return hypervisorApi.reviewFirewallOperation(frozen.controllerId, frozen.intent);
  } });
  const reviewed = review.data?.data;
  const valid = !!reviewed && /^[a-f0-9]{64}$/.test(reviewed.expected_digest)
    && identity(reviewed.target) === name && reviewed.action === frozen.intent.action;
  const mutation = useMutation({ retry: false, gcTime: 0, mutationFn: () => {
    if (!valid || !reviewed || changed || readOnly || confirmation !== name || !recovery) throw new Error('Firewall review unavailable');
    return hypervisorApi.submitFirewallOperation(frozen.controllerId, { ...frozen.intent,
      request_id: frozen.requestId, expected_digest: reviewed.expected_digest, force: true, confirmed: true, recovery_confirmed: true });
  // A 202 can carry a failed change (FreeSDN's recheck or Proxmox refused it): stay open and say why.
  }, onSuccess: (response) => { if (!isRefusedReceipt(response.data)) onTracked(); } });
  const pending = review.isPending || mutation.isPending;
  return <Dialog open onOpenChange={(open) => { if (!open && !pending) onClose(); }}>
    <DialogContent className="sm:max-w-3xl max-h-[90vh] overflow-y-auto">
      <DialogHeader><DialogTitle>{t('FirewallOps.title')}</DialogTitle><DialogDescription>{t('FirewallOps.warning')}</DialogDescription></DialogHeader>
      <p className="font-mono text-sm">{name} / {frozen.intent.action}</p>
      {valid && <>
        <div className="grid gap-3 md:grid-cols-2">
          <div><h3>{t('FirewallOps.before')}</h3><pre className="max-h-64 overflow-auto text-xs whitespace-pre-wrap">{JSON.stringify(reviewed.before, null, 2)}</pre></div>
          <div><h3>{t('FirewallOps.desired')}</h3><pre className="max-h-64 overflow-auto text-xs whitespace-pre-wrap">{JSON.stringify(reviewed.desired, null, 2)}</pre></div>
        </div>
        <ul className="list-disc pl-5 text-sm">{reviewed.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>
        <Label htmlFor="firewall-confirm">{t('FirewallOps.confirm', { target: name })}</Label>
        <Input id="firewall-confirm" value={confirmation} disabled={pending} autoComplete="off" onChange={(e) => setConfirmation(e.target.value)} />
        <label className="flex items-center gap-2 text-sm"><Checkbox checked={recovery} disabled={pending} onCheckedChange={(v) => setRecovery(v === true)} />{t('FirewallOps.recovery')}</label>
      </>}
      {readOnly && <p role="alert">{t('DeleteGuestDialog.readOnly')}</p>}
      {(changed || review.isError || mutation.isError || (reviewed && !valid)) && <p role="alert" className="text-sm text-destructive">{t('FirewallOps.error')}</p>}
      {/* The server's own words, e.g. Proxmox refusing a write because the configuration changed since the review. */}
      {review.isError && <p className="text-sm">{getApiErrorMessage(review.error)}</p>}
      {mutation.isError && <p className="text-sm">{getApiErrorMessage(mutation.error)}</p>}
      {mutation.data && isRefusedReceipt(mutation.data.data) && <RefusedReceipt controllerId={frozen.controllerId} receipt={mutation.data.data} />}
      <DialogFooter>
        <Button variant="outline" disabled={pending} onClick={onClose}>{t('common:cancel')}</Button>
        <Button variant="outline" disabled={pending || changed || !!reviewed} onClick={() => review.mutate()}>{t('FirewallOps.review')}</Button>
        <Button variant="destructive" disabled={!valid || pending || changed || readOnly || confirmation !== name || !recovery || !!mutation.data} onClick={() => mutation.mutate()}>{t('FirewallOps.submit')}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
