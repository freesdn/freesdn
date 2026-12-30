// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { hypervisorApi, type HypervisorBackupJob, type HypervisorNode } from '@/lib/api';
import { newHypervisorRequestId, type BackupJobReviewIntent, type BackupJobSettings } from '@/lib/api/hypervisor';
import { getApiErrorMessage } from '@/lib/api/errors';
import { useUIStore } from '@/stores';
import { isRefusedReceipt, RefusedReceipt } from '../RefusedReceipt';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { Checkbox } from '@/components/ui/checkbox';

interface Props {
  open: boolean; onClose: () => void; onTracked: () => void; controllerId: string;
  nodes: HypervisorNode[]; editJob?: HypervisorBackupJob | null; deleteJob?: HypervisorBackupJob | null;
}
/** "" is a mode or compression the job itself does not set: it takes the node's. */
type Draft = Omit<BackupJobSettings, 'mode' | 'compress'> & { mode: BackupJobSettings['mode'] | ''; compress: BackupJobSettings['compress'] | '' };
/** What is sent: the server keeps what is left out, and refuses "". */
const sentSettings = ({ mode, compress, ...rest }: Draft) =>
  ({ ...rest, ...(mode && { mode }), ...(compress && { compress }) }) as BackupJobSettings;

export function BackupJobDialog(props: Props) {
  return props.open ? <ReviewedBackupJob {...props} /> : null;
}
function ReviewedBackupJob({ controllerId, nodes, editJob, deleteJob, onClose, onTracked }: Props) {
  const { t } = useTranslation('hypervisor');
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const action = deleteJob ? 'delete' : editJob ? 'update' : 'create';
  const job = deleteJob ?? editJob;
  const [target] = useState<{ controllerId: string; action: BackupJobReviewIntent['action']; job_id: string; request_id: string }>(() => {
    const request_id = newHypervisorRequestId();
    return { controllerId, action, job_id: job?.id ?? `freesdn-${request_id}`, request_id };
  });
  const [settings, setSettings] = useState<Draft>(() => ({
    node: job?.node ?? nodes[0]?.node ?? '', storage: job?.storage ?? 'local',
    schedule: job?.schedule ?? 'sat 02:00', vmid: job?.vmid ?? '',
    mode: (job ? job.mode || '' : 'snapshot') as Draft['mode'],
    compress: (job ? (job.compress === 'none' ? '0' : job.compress || '') : 'zstd') as Draft['compress'],
    enabled: job?.enabled ?? false,
  }));
  const [confirmation, setConfirmation] = useState('');
  const [frozen, setFrozen] = useState(false);
  const intent = useRef<BackupJobReviewIntent | null>(null);
  const changed = target.controllerId !== controllerId || target.action !== action || (!!job && target.job_id !== job.id);
  const review = useMutation({
    retry: false, gcTime: 0,
    mutationFn: () => {
      if (!intent.current || changed) throw new Error('Backup job target changed');
      return hypervisorApi.reviewBackupJob(target.controllerId, intent.current);
    },
    // Nothing was approved, so the settings can be corrected and reviewed again.
    onError: () => { intent.current = null; setFrozen(false); },
  });
  const reviewed = review.data?.data;
  const desired = reviewed?.snapshot.desired;
  const valid = Boolean(!!reviewed && /^[a-f0-9]{64}$/.test(reviewed.expected_digest)
    && reviewed.snapshot.action === target.action && reviewed.snapshot.job_id === target.job_id
    && (action === 'delete' ? desired === null : desired && typeof desired === 'object'
      && Object.entries(sentSettings(settings)).every(([key, value]) => {
        const actual = (desired as Record<string, unknown>)[key];
        return key === 'enabled' ? actual === Number(value) : key === 'vmid'
          ? actual === String(value).split(',').sort((a, b) => Number(a) - Number(b)).join(',') : actual === value;
      })));
  const mutation = useMutation({
    retry: false, gcTime: 0,
    mutationFn: () => {
      if (!intent.current || !valid || !reviewed || changed || readOnly || confirmation !== target.job_id) throw new Error('Backup job review unavailable');
      const body = { ...intent.current, request_id: target.request_id, expected_digest: reviewed.expected_digest, force: true, confirmed: true };
      if (target.action === 'create') return hypervisorApi.createBackupJob(target.controllerId, body);
      if (target.action === 'update') return hypervisorApi.updateBackupJob(target.controllerId, target.job_id, body);
      return hypervisorApi.deleteBackupJob(target.controllerId, target.job_id, body);
    },
    onSuccess: (response) => { if (!isRefusedReceipt(response.data)) onTracked(); },
  });
  const pending = review.isPending || mutation.isPending;
  const startReview = () => {
    if (!intent.current) {
      intent.current = { action: target.action, job_id: target.job_id, settings: target.action === 'delete' ? null : sentSettings(settings) };
      setFrozen(true);
    }
    review.mutate();
  };
  return <Dialog open onOpenChange={(open) => { if (!open && !pending) onClose(); }}>
    <DialogContent className="sm:max-w-2xl max-h-[90vh] overflow-y-auto">
      <DialogHeader><DialogTitle>{t(`ReviewedBackupJob.${action}`)}</DialogTitle><DialogDescription>{t(action === 'delete' ? 'ReviewedBackupJob.deleteWarning' : 'ReviewedBackupJob.warning')}</DialogDescription></DialogHeader>
      <p className="wrap-anywhere font-mono text-sm">{target.job_id}</p>
      {action !== 'delete' && <p className="text-sm">{t('ReviewedBackupJob.limits')}</p>}
      {action !== 'delete' && <fieldset disabled={frozen || pending || changed} className="space-y-3">
        {(['node', 'storage', 'schedule', 'vmid'] as const).map((key) => <div key={key}>
          <Label htmlFor={`backup-${key}`}>{t(`ReviewedBackupJob.${key}`)}</Label>
          <Input id={`backup-${key}`} value={settings[key]} onChange={(e) => setSettings({ ...settings, [key]: e.target.value })} />
        </div>)}
        <div><Label htmlFor="backup-mode">{t('BackupJobDialog.fields.mode.label')}</Label>
          <NativeSelect id="backup-mode" className="w-full" value={settings.mode} onChange={(e) => setSettings({ ...settings, mode: e.target.value as Draft['mode'] })}>
            {job && !job.mode && <option value="">{t('ReviewedBackupJob.inherited')}</option>}
            {(['snapshot', 'suspend', 'stop'] as const).map((v) => <option key={v} value={v}>{t(`BackupJobDialog.fields.mode.${v}`)}</option>)}
          </NativeSelect></div>
        <div><Label htmlFor="backup-compress">{t('BackupJobDialog.fields.compress.label')}</Label>
          <NativeSelect id="backup-compress" className="w-full" value={settings.compress} onChange={(e) => setSettings({ ...settings, compress: e.target.value as Draft['compress'] })}>
            {job && !job.compress && <option value="">{t('ReviewedBackupJob.inherited')}</option>}
            {['zstd', 'lzo', 'gzip', '0'].map((v) => <option key={v} value={v}>{v === '0' ? t('BackupJobDialog.fields.compress.none') : v}</option>)}
          </NativeSelect></div>
        <label className="flex items-center gap-2"><Checkbox checked={settings.enabled} onCheckedChange={(v) => setSettings({ ...settings, enabled: v === true })} />{t('BackupJobDialog.fields.enabled.label')}</label>
      </fieldset>}
      {reviewed && valid && <>
        <Label>{t('ReviewedBackupJob.snapshot')}</Label>
        <pre className="max-h-64 overflow-auto rounded bg-muted p-3 text-xs">{JSON.stringify(reviewed.snapshot, null, 2)}</pre>
        <Label htmlFor="backup-confirmation">{t('ReviewedBackupJob.confirm', { id: target.job_id })}</Label>
        <Input id="backup-confirmation" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} disabled={pending} autoComplete="off" />
      </>}
      {readOnly && <p role="alert">{t('DeleteGuestDialog.readOnly')}</p>}
      {(review.isError || mutation.isError || changed || (reviewed && !valid)) && <p role="alert" className="text-sm text-destructive">{t('ReviewedBackupJob.error')}</p>}
      {review.isError && <p className="text-sm">{getApiErrorMessage(review.error)}</p>}
      {mutation.isError && <p className="text-sm">{getApiErrorMessage(mutation.error)}</p>}
      {mutation.data && isRefusedReceipt(mutation.data.data) && <RefusedReceipt controllerId={target.controllerId} receipt={mutation.data.data} />}
      <DialogFooter>
        <Button variant="outline" disabled={pending} onClick={onClose}>{t('common:cancel')}</Button>
        <Button variant="outline" disabled={pending || changed || !!reviewed} onClick={startReview}>{t('ReviewedBackupJob.review')}</Button>
        <Button disabled={!valid || pending || changed || readOnly || confirmation !== target.job_id || !!mutation.data} onClick={() => mutation.mutate()}>{t('ReviewedBackupJob.submit')}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
