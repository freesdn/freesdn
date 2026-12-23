// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The step "manage this VLAN" (owner decision D4 (a)). An older VLAN record, or one whose VLAN the controller
 * already had, is changed only in FreeSDN: FreeSDN has no record of creating that VLAN on the controller. This step
 * reads the controller's VLANs with the record's tag (GET /network/vlans/{id}/manage, a live read) and lets the
 * operator pick the one the record stands for (POST, with the controller and its revision as shown). Nothing is
 * sent to the controller here; the record's next edit is.
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle } from 'lucide-react';
import { networkApi, getApiErrorMessage } from '@/lib/api';
import type { VlanManagePreview } from '@/lib/api/types';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';

const REASON_CODES = new Set([
  'no_controller', 'controller_unreachable', 'type_not_managed', 'type_not_listing',
  'list_unreadable', 'controller_listed_none', 'no_matching_vlan',
]);

const statusOf = (err: unknown): number | undefined =>
  (err as { response?: { status?: number } } | null)?.response?.status;

export interface VlanManageDialogProps {
  vlan: { id: string; vlan_id: number; name: string } | null;
  onOpenChange: (open: boolean) => void;
  /** Shown first when the step was offered because an edit was saved only in FreeSDN. */
  notCreated?: boolean;
}

export function VlanManageDialog({ vlan, onOpenChange, notCreated = false }: VlanManageDialogProps) {
  const { t } = useTranslation('network');
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [chosen, setChosen] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const preview = useQuery({
    queryKey: ['vlan-manage', vlan?.id],
    queryFn: async () => (await networkApi.vlans.managePreview(vlan!.id)).data,
    enabled: !!vlan,
    retry: false,
    // A live controller read: read it again each time the step opens.
    gcTime: 0,
    staleTime: 0,
  });
  const data: VlanManagePreview | undefined = preview.data;
  // A controller without a name has its own sentence: "a el controlador" is not Spanish.
  const say = (key: 'success' | 'managed' | 'chooseLegend') =>
    t(`VlansPage.manage.${key}${data?.controller_name ? '' : 'Unnamed'}`, {
      controller: data?.controller_name,
      vlanId: vlan?.vlan_id,
    });
  const rows = data?.controller_vlans ?? [];

  const manage = useMutation({
    mutationFn: () =>
      networkApi.vlans.manage(vlan!.id, {
        controller_id: data!.controller_id!,
        controller_revision: data!.controller_revision!,
        controller_vlan_id: chosen!,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['vlans'] });
      toast({
        title: t('VlansPage.manage.successTitle'),
        description: say('success'),
      });
      onOpenChange(false);
    },
    onError: (err) => {
      const status = statusOf(err);
      if (status === 503) {
        setSubmitError(t('VlansPage.manage.busy'));
        return;
      }
      // 409: the VLAN, the record or the controller changed since the step was read. Say so and read it again.
      setSubmitError(getApiErrorMessage(err, t('VlansPage.toast.operationFailed')));
      if (status === 409) {
        setChosen(null);
        void preview.refetch();
      }
    },
  });

  const reasonText = (p: VlanManagePreview): string | null => {
    const code = p.reason_code ?? null;
    if (code && REASON_CODES.has(code)) return t(`VlansPage.manage.reasons.${code}`, { vlanId: p.vlan_id });
    return p.reason ?? null;
  };

  const canSubmit =
    !!data && !data.managed && !!chosen && !!data.controller_id && data.controller_revision != null && !manage.isPending;

  const close = (open: boolean) => {
    if (!open) {
      setChosen(null);
      setSubmitError(null);
    }
    onOpenChange(open);
  };

  return (
    <Dialog open={!!vlan} onOpenChange={close}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="pr-8">{t('VlansPage.manage.title', { vlanId: vlan?.vlan_id })}</DialogTitle>
          <DialogDescription>{t('VlansPage.manage.description')}</DialogDescription>
        </DialogHeader>

        {notCreated && (
          <div role="status" className="rounded-lg border border-warning/30 bg-warning/5 px-4 py-3 text-sm flex items-start gap-2">
            <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-warning" aria-hidden />
            <span>{t('VlansPage.manage.notCreated')}</span>
          </div>
        )}

        <div className="space-y-3 text-sm">
          {preview.isPending && <p className="text-muted-foreground">{t('VlansPage.manage.loading')}</p>}

          {preview.isError && (
            <p role="alert" className="text-destructive">
              {statusOf(preview.error) === 503
                ? t('VlansPage.manage.busy')
                : getApiErrorMessage(preview.error, t('VlansPage.toast.operationFailed'))}
            </p>
          )}

          {data && data.managed && <p>{say('managed')}</p>}

          {data && !data.managed && rows.length === 0 && (
            <p className="text-muted-foreground">{reasonText(data) ?? t('VlansPage.toast.noReason')}</p>
          )}

          {data && !data.managed && rows.length > 0 && (
            <fieldset className="space-y-2">
              <legend className="font-medium mb-1">
                {say('chooseLegend')}
              </legend>
              {rows.map((row) => (
                <label key={row.id} className="flex items-center gap-2 rounded-md border border-border px-3 py-2 cursor-pointer">
                  <input
                    type="radio"
                    name="controller-vlan"
                    value={row.id}
                    checked={chosen === row.id}
                    onChange={() => { setChosen(row.id); setSubmitError(null); }}
                  />
                  <span>
                    {t('VlansPage.manage.option', { name: row.name || t('VlansPage.manage.unnamed'), id: row.id })}
                  </span>
                </label>
              ))}
            </fieldset>
          )}

          {submitError && <p role="alert" className="text-destructive">{submitError}</p>}
        </div>

        <DialogFooter>
          {(preview.isError || (data && !data.managed && rows.length === 0)) && (
            <Button variant="outline" onClick={() => { setSubmitError(null); void preview.refetch(); }} disabled={preview.isFetching}>
              {t('VlansPage.manage.retry')}
            </Button>
          )}
          <Button variant="outline" onClick={() => close(false)}>{t('VlansPage.manage.close')}</Button>
          {data && !data.managed && rows.length > 0 && (
            <Button onClick={() => manage.mutate()} disabled={!canSubmit}>
              {manage.isPending ? t('VlansPage.manage.confirming') : t('VlansPage.manage.confirm')}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
