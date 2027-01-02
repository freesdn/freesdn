// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useRef, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { statusText } from '@/lib/statusText';
import { ProviderTaskDetailText } from '@/components/gateways/ProviderTaskDetailText';
import { isRefusedReceipt, RefusedReceipt } from '../RefusedReceipt';
import { hypervisorApi } from '@/lib/api';
import { getApiErrorMessage } from '@/lib/api/errors';
import { newHypervisorRequestId, type CertificateReviewIntent } from '@/lib/api/hypervisor';
import { useUIStore } from '@/stores';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Checkbox } from '@/components/ui/checkbox';
import { Textarea } from '@/components/ui/textarea';
import { formatDateTime } from '@/lib/formatLocale';
import { tooLong } from '@/lib/intake';
import { pemProblem } from '@/lib/pemText';

/** The words of the buttons that open this dialog; it showed the server's own, "renew", in every language. */
const ACTION = {
  upload: 'CertificatesTab.actions.uploadCertificate',
  renew: 'CertificatesTab.actions.renew',
  delete: 'CertificateOperationDialog.remove',
} as const;

export function CertificateOperationDialog({ controllerId, node, action, onClose, onTracked }: {
  controllerId: string; node: string; action: 'upload' | 'delete' | 'renew'; onClose: () => void; onTracked: () => void;
}) {
  const { t } = useTranslation('hypervisor');
  const client = useQueryClient();
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const [target] = useState(() => ({ controllerId, node, action, request_id: newHypervisorRequestId() }));
  const draft = useRef<CertificateReviewIntent | null>(null);
  const [frozen, setFrozen] = useState(false);
  const [cert, setCert] = useState('');
  const [key, setKey] = useState('');
  const [overwrite, setOverwrite] = useState(false);
  const [restart, setRestart] = useState(false);
  const [acmeForce, setAcmeForce] = useState(false);
  const [confirmation, setConfirmation] = useState('');
  const changed = controllerId !== target.controllerId || node !== target.node || action !== target.action;
  // Secrets remain only in this dialog's memory and outgoing requests. Do not
  // put them in query keys, persistent stores, receipts, or review rendering.
  const review = useMutation({
    retry: false, gcTime: 0,
    mutationFn: () => {
      if (!draft.current || changed) throw new Error('Certificate target changed');
      return hypervisorApi.reviewCertificate(target.controllerId, target.node, draft.current);
    },
    onSuccess: () => { setCert(''); setKey(''); },
    // Nothing was approved, so the certificate and options can be corrected and reviewed again.
    onError: () => { draft.current = null; setFrozen(false); },
  });
  const reviewed = review.data?.data;
  const valid = reviewed && /^[a-f0-9]{64}$/.test(reviewed.expected_digest)
    && reviewed.snapshot.node === target.node && reviewed.snapshot.action === target.action;
  // A certificate on a node FreeSDN does not talk to directly: FreeSDN cannot check the result itself, so the change
  // ends "Result not known" and holds later Proxmox writes until it is marked resolved (lab run
  // 2026-12-08). Proxmox's proxying node may also refuse that node's reads (596) for up to a minute afterwards.
  const offEndpoint = !!valid && reviewed.snapshot.endpoint_node !== target.node;
  const mutation = useMutation({
    retry: false, gcTime: 0,
    mutationFn: () => {
      if (!draft.current || !valid || !reviewed || readOnly || changed || confirmation !== target.node) throw new Error('Certificate review unavailable');
      const body = { ...draft.current, expected_digest: reviewed.expected_digest, request_id: target.request_id, force: true, confirmed: true };
      switch (target.action) {
        case 'upload': return hypervisorApi.uploadCustomCertificate(target.controllerId, target.node, body);
        case 'delete': return hypervisorApi.deleteCustomCertificate(target.controllerId, target.node, body);
        case 'renew': return hypervisorApi.renewAcmeCertificate(target.controllerId, target.node, body);
      }
    },
    onSuccess: () => {
      draft.current = null; setCert(''); setKey('');
      client.invalidateQueries({ queryKey: ['hypervisor', 'certificates', target.controllerId, target.node] }); onTracked();
    },
  });
  const certProblem = pemProblem(cert, 'certificate') ?? tooLong(cert, 65536);
  const keyProblem = pemProblem(key, 'privateKey') ?? tooLong(key, 32768);
  const pending = review.isPending || mutation.isPending;
  const yesNo = (value: unknown) => t(value ? 'common:yes' : 'common:no');
  const close = () => { if (!pending) { draft.current = null; setCert(''); setKey(''); onClose(); } };
  const startReview = () => {
    if (!draft.current) {
      draft.current = { action: target.action, certificates: cert, key, overwrite, restart, acme_force: acmeForce };
      setFrozen(true);
    }
    review.mutate();
  };
  return <Dialog open onOpenChange={(open) => { if (!open) close(); }}>
    <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
      <DialogHeader><DialogTitle>{t('CertificateOperationDialog.title')}</DialogTitle><DialogDescription>{t('CertificateOperationDialog.warning')}</DialogDescription></DialogHeader>
      <p className="font-semibold">{t(ACTION[target.action])} · {target.node}</p>
      <p className="text-sm">{t('CertificateOperationDialog.limits')}</p>
      <p className="text-sm">{t(target.action === 'renew' ? 'CertificateOperationDialog.acmeWarning' : 'CertificateOperationDialog.restartWarning')}</p>
      {!reviewed && <fieldset disabled={frozen || pending || changed} className="space-y-3">
        {target.action === 'upload' && <>
          <div><Label htmlFor="certificate-pem">{t('CertificatesTab.dialog.certLabel')}</Label><Textarea id="certificate-pem" className="font-mono text-xs" value={cert} onChange={(e) => setCert(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={certProblem ? true : undefined} aria-describedby={certProblem ? 'certificate-pem-problem' : undefined} />{certProblem && <p id="certificate-pem-problem" role="alert" className="mt-1 text-sm text-destructive">{certProblem}</p>}</div>
          <div><Label htmlFor="certificate-key">{t('CertificatesTab.dialog.keyLabel')}</Label><Textarea id="certificate-key" className="font-mono text-xs" value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={keyProblem ? true : undefined} aria-describedby={keyProblem ? 'certificate-key-problem' : undefined} />{keyProblem && <p id="certificate-key-problem" role="alert" className="mt-1 text-sm text-destructive">{keyProblem}</p>}</div>
          <div className="flex gap-2"><Checkbox id="certificate-overwrite" checked={overwrite} onCheckedChange={(v) => setOverwrite(v === true)} /><Label htmlFor="certificate-overwrite">{t('CertificatesTab.dialog.forceOverwrite')}</Label></div>
        </>}
        {target.action !== 'renew' && <div className="flex gap-2"><Checkbox id="certificate-restart" checked={restart} onCheckedChange={(v) => setRestart(v === true)} /><Label htmlFor="certificate-restart">{t('CertificatesTab.dialog.restartServices')}</Label></div>}
        {target.action === 'renew' && <div className="flex gap-2"><Checkbox id="certificate-acme-force" checked={acmeForce} onCheckedChange={(v) => setAcmeForce(v === true)} /><Label htmlFor="certificate-acme-force">{t('CertificateOperationDialog.acmeForce')}</Label></div>}
      </fieldset>}
      {!reviewed && <Button onClick={startReview} disabled={pending || changed || (target.action === 'upload' && !draft.current && (!cert || !!certProblem || !!keyProblem))}>{t('CertificateOperationDialog.review')}</Button>}
      {(review.isError || (review.isSuccess && !valid)) && <p role="alert">{t('CertificateOperationDialog.reviewFailed')}</p>}
      {review.isError && <p className="text-sm">{getApiErrorMessage(review.error)}</p>}
      {valid && reviewed && <div className="space-y-3 text-sm">
        <p>{t('CertificateOperationDialog.endpoint')}: {reviewed.snapshot.endpoint_node}</p>
        {offEndpoint && <p className="text-warning">{t('CertificateOperationDialog.offEndpoint', { node: target.node, endpoint: reviewed.snapshot.endpoint_node })}</p>}
        <p>{t('CertificateOperationDialog.options', { overwrite: yesNo(reviewed.snapshot.overwrite), restart: yesNo(reviewed.snapshot.restart), acmeForce: yesNo(reviewed.snapshot.acme_force) })}</p>
        {reviewed.snapshot.candidate && <div><h3 className="font-semibold">{t('CertificateOperationDialog.candidate')}</h3><p>{reviewed.snapshot.candidate.subject}</p><p>{reviewed.snapshot.candidate.san.join(', ')}</p><p>{formatDateTime(new Date(reviewed.snapshot.candidate.notafter * 1000))}</p><p className="font-mono wrap-anywhere">{reviewed.snapshot.candidate.fingerprint}</p></div>}
        <details><summary>{t('CertificateOperationDialog.current')}</summary>{Object.entries(reviewed.snapshot.inventory).map(([name, info]) => <p className="wrap-anywhere font-mono text-xs" key={name}>{name} · {info.fingerprint}</p>)}</details>
        {target.action === 'renew' && <p>{t('CertificateOperationDialog.domains')}: {reviewed.snapshot.expected_domains.join(', ')}</p>}
        <div><Label htmlFor="certificate-confirm">{t('CertificateOperationDialog.confirm', { node: target.node })}</Label><Input id="certificate-confirm" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} disabled={pending || !!mutation.data} autoComplete="off" /></div>
      </div>}
      <p className="font-mono text-xs wrap-anywhere">{target.controllerId} · {target.request_id}</p>
      {changed && <p role="alert">{t('CertificateOperationDialog.changed')}</p>}
      {readOnly && <p role="alert">{t('DeleteGuestDialog.readOnly')}</p>}
      {mutation.isError && <p role="alert">{t('CertificateOperationDialog.retry')}</p>}
      {mutation.isError && <p className="text-sm">{getApiErrorMessage(mutation.error)}</p>}
      {mutation.data && isRefusedReceipt(mutation.data.data) && <RefusedReceipt controllerId={target.controllerId} receipt={mutation.data.data} />}
      {mutation.data && !isRefusedReceipt(mutation.data.data) && <div role="status"><p>{t('CertificateOperationDialog.receipt')}</p>{offEndpoint && <p>{t('CertificateOperationDialog.afterOffEndpoint', { node: target.node })}</p>}<p>{statusText(t, mutation.data.data.status)} · <span className="font-mono">{mutation.data.data.change_id}</span>{mutation.data.data.provider_task ? <> · {statusText(t, mutation.data.data.provider_task.status)}</> : null}</p><ProviderTaskDetailText detail={mutation.data.data.provider_task?.detail} className="text-sm" /></div>}
      <DialogFooter><Button variant="outline" disabled={pending} onClick={close}>{t('HypervisorPage.actions.close')}</Button><Button disabled={!valid || pending || changed || readOnly || !!mutation.data || confirmation !== target.node} onClick={() => mutation.mutate()}>{t('CertificateOperationDialog.submit')}</Button></DialogFooter>
    </DialogContent>
  </Dialog>;
}
