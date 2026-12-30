// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listChangesForGateway } from '@/lib/api/pendingChanges';

/** A reviewed Proxmox receipt (cluster, firewall, certificate, guest create): the fields this check reads. */
export interface ReviewedReceipt {
  status: string;
  change_id: string;
  /** Set when status is "failed" (since 27.01); an older backend leaves it out. */
  failure_reason?: string | null;
}

/**
 * A reviewed write can be answered 202 and still have failed: FreeSDN's own recheck refused it (the review had gone
 * stale, a rule named a guest outside HA) or Proxmox did. The receipt says why in `failure_reason`; an older backend
 * leaves it out, and then the reason is read from the change itself, as Pending changes shows it.
 */
export function isRefusedReceipt(receipt: ReviewedReceipt | null | undefined): boolean {
  return receipt?.status === 'failed';
}

export function RefusedReceipt({ controllerId, receipt }: { controllerId: string; receipt: ReviewedReceipt }) {
  const { t } = useTranslation('hypervisor');
  const change = useQuery({
    queryKey: ['hypervisor', 'refused-change', controllerId, receipt.change_id],
    queryFn: async () => {
      const rows = await listChangesForGateway('proxmox', controllerId, { status: 'failed' });
      return rows.find((row) => row.id === receipt.change_id) ?? null;
    },
    enabled: !receipt.failure_reason,
    retry: false,
    staleTime: Infinity,
  });
  const reason = receipt.failure_reason || change.data?.failure_reason;
  return (
    <div role="alert" className="space-y-1 rounded border border-destructive/40 p-3 text-sm">
      <p className="font-medium text-destructive">{t('RefusedReceipt.title')}</p>
      {reason ? <p>{reason}</p> : change.isPending ? <p>{t('RefusedReceipt.loading')}</p> : <p>{t('RefusedReceipt.seePending')}</p>}
      <p className="font-mono text-xs wrap-anywhere">{receipt.change_id}</p>
    </div>
  );
}
