// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN, UniFi Radios tab
 *
 * Stages per-radio RF changes (channel, TX power, channel width) on
 * UniFi APs via gateway-unifi-radios. The read lists APs with their
 * ``radio_table`` so the operator can see the current band layout. Like
 * the other UniFi domain tabs, writes never touch the controller
 * directly, they land as pending rows that the operator applies via the
 * Pending Changes drawer (POST /gateway-unifi-radios/{cid}/changes/...).
 */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, RadioTower, RefreshCw } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api/client';
import { getApiErrorMessage } from '@/lib/api/client';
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

import { pollUntilFinal } from '@/lib/api/liveRead';
import { useRowButtonName } from '../rowButtonName';
const enc = encodeURIComponent;

interface UniFiRadioEntry {
  radio?: string; // ng | na | 6e
  name?: string;
  channel?: number | string;
  ht?: number; // channel width (20/40/80/160)
  tx_power_mode?: string;
  tx_power?: number;
}

interface UniFiRadioDevice {
  mac: string;
  name?: string;
  model?: string;
  state?: number;
  ip?: string;
  radio_table?: UniFiRadioEntry[];
}

interface UniFiRadiosResponse {
  controller_id: string;
  site: string;
  items: UniFiRadioDevice[];
  fetched_at: string;
}

async function fetchRadios(controllerId: string, site: string) {
  return api.get<UniFiRadiosResponse>(
    `/gateway-unifi-radios/${enc(controllerId)}/sites/${enc(site)}/radios`,
  );
}

async function stageRadioChange(
  controllerId: string,
  mac: string,
  payload: Record<string, unknown>,
) {
  return api.post(
    `/gateway-unifi-radios/${enc(controllerId)}/changes/unifi.radios.update`,
    { payload, target_id: mac },
    { params: { operation: 'update' } },
  );
}

// ``radio`` selects the band (UniFi band keys: ng=2.4GHz, na=5GHz,
// 6e=6GHz). Channel / power / width fields are optional, only the ones
// the operator sets land in the payload (refine-in-drawer philosophy).
interface RadioForm {
  mac: string;
  radio: string;
  channel: string;
  tx_power_mode: string;
  tx_power: string;
  ht: string;
}

const BLANK: RadioForm = {
  mac: '',
  radio: 'ng',
  channel: '',
  tx_power_mode: '',
  tx_power: '',
  ht: '',
};

interface RadioOp {
  mac: string;
  radio: string;
  channel: string;
  tx_power_mode: string;
  tx_power: string;
  ht: string;
}

interface UniFiRadiosTabProps {
  controllerId: string;
  site: string;
  isActive: boolean;
}

export function UniFiRadiosTab({
  controllerId,
  site,
  isActive,
}: UniFiRadiosTabProps) {
  const { t } = useTranslation('firewall');
  const named = useRowButtonName();
  // The server's own rule for a change here (adapter_unifi_radios.py).
  const mayWrite = useMayWrite('network:write');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [form, setForm] = useState<RadioForm>(BLANK);
  const [confirm, setConfirm] = useState<RadioOp | null>(null);

  const LIST_KEY = ['unifi', 'radios', controllerId, site] as const;

  const query = useQuery({
    queryKey: LIST_KEY,
    queryFn: () => fetchRadios(controllerId, site),
    enabled: isActive && !!controllerId,
    refetchInterval: pollUntilFinal(60_000),
  });

  const stageMut = useMutation({
    mutationFn: async (op: RadioOp) => {
      const payload: Record<string, unknown> = { site, radio: op.radio };
      if (op.channel.trim()) {
        const channel = op.channel.trim().toLowerCase();
        payload.channel = channel === 'auto' ? channel : Number(channel);
      }
      if (op.tx_power_mode) payload.tx_power_mode = op.tx_power_mode;
      if (op.tx_power) payload.tx_power = Number(op.tx_power);
      if (op.ht) payload.ht = Number(op.ht);
      return stageRadioChange(controllerId, op.mac, payload);
    },
    onSuccess: (_data, vars) => {
      toast({
        title: t('UniFiRadiosTab.toast.staged.title'),
        description: `${vars.mac} · ${bandName(vars.radio)}`,
      });
      setConfirm(null);
      queryClient.invalidateQueries({ queryKey: LIST_KEY });
    },
    onError: (err: unknown) => {
      toast({
        title: t('UniFiRadiosTab.toast.stageFailed.title'),
        description: getApiErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const devices = query.data?.data?.items ?? [];
  // The rest of "36abc" was dropped, and channel 36 staged.
  const badChannel = !/^(auto|\d{1,3})?$/i.test(form.channel.trim());
  const changesSomething = !!(form.channel.trim() || form.ht || form.tx_power_mode || form.tx_power);
  const canStage = form.mac.trim().length > 0 && !netProblem('mac', form.mac) && !badChannel && changesSomething;
  const bandName = (radio?: string) => (radio && ['ng', 'na', '6e'].includes(radio) ? t(`UniFiRadiosTab.bands.${radio}`) : radio || '?');
  const powerName = (mode: string) => t(`UniFiRadiosTab.power.${mode}`, { defaultValue: mode });

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between">
        <div>
          <CardTitle className="flex items-center gap-2">
            <RadioTower className="h-4 w-4" /> {t('UniFiRadiosTab.title')}
            {query.data && <Badge variant="default">{devices.length}</Badge>}
          </CardTitle>
          <p className="text-sm text-muted-foreground mt-1">
            {t('UniFiRadiosTab.siteLabel')}{' '}
            <code className="font-mono">{site}</code> ·{' '}
            {t('UniFiRadiosTab.description')}
          </p>
        </div>
        <Button aria-label={t('common:refresh')}
          variant="outline"
          size="sm"
          onClick={() => query.refetch()}
          busy={query.isFetching}
        >
          {query.isFetching ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <RefreshCw className="h-4 w-4" />
          )}
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Stage radio-update form. Set the AP MAC + band, then any of
            channel / TX power / width; blank fields are omitted from the
            payload. */}
        <div className="border border-border rounded-lg p-3 space-y-3">
          <Label className="text-sm font-medium">
            {t('UniFiRadiosTab.form.stageUpdate')}
          </Label>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor="radio-mac" className="text-xs">
                {t('UniFiRadiosTab.fields.mac')}
              </Label>
              <CheckedInput check="mac"
                id="radio-mac"
                placeholder="aa:bb:cc:dd:ee:ff"
                value={form.mac}
                onChange={(e) =>
                  setForm((f) => ({ ...f, mac: e.target.value }))
                }
                className="font-mono text-sm"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">{t('UniFiRadiosTab.fields.band')}</Label>
              <Select
                value={form.radio}
                onValueChange={(v) => setForm((f) => ({ ...f, radio: v }))}
              >
                <SelectTrigger aria-label={t('UniFiRadiosTab.fields.band')} className="text-sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ng">
                    {t('UniFiRadiosTab.bands.ng')}
                  </SelectItem>
                  <SelectItem value="na">
                    {t('UniFiRadiosTab.bands.na')}
                  </SelectItem>
                  <SelectItem value="6e">
                    {t('UniFiRadiosTab.bands.6e')}
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor="radio-channel" className="text-xs">
                {t('UniFiRadiosTab.fields.channel')}
              </Label>
              <Input verbatim
                id="radio-channel"
                placeholder={t('UniFiRadiosTab.fields.channelPlaceholder')}
                value={form.channel}
                onChange={(e) =>
                  setForm((f) => ({ ...f, channel: e.target.value }))
                }
                className="text-sm"
                aria-invalid={badChannel}
                aria-describedby={badChannel ? 'radio-channel-problem' : undefined}
              />
              {badChannel && <p id="radio-channel-problem" className="text-xs text-destructive">{t('UniFiRadiosTab.fields.channelProblem')}</p>}
            </div>
            <div className="space-y-1">
              <Label className="text-xs">
                {t('UniFiRadiosTab.fields.width')}
              </Label>
              <Select
                value={form.ht || 'unset'}
                onValueChange={(v) =>
                  setForm((f) => ({ ...f, ht: v === 'unset' ? '' : v }))
                }
              >
                <SelectTrigger aria-label={t('UniFiRadiosTab.fields.width')} className="text-sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="unset">
                    {t('UniFiRadiosTab.fields.unset')}
                  </SelectItem>
                  <SelectItem value="20">20</SelectItem>
                  <SelectItem value="40">40</SelectItem>
                  <SelectItem value="80">80</SelectItem>
                  <SelectItem value="160">160</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label className="text-xs">
                {t('UniFiRadiosTab.fields.txPowerMode')}
              </Label>
              <Select
                value={form.tx_power_mode || 'unset'}
                onValueChange={(v) =>
                  setForm((f) => ({
                    ...f,
                    tx_power_mode: v === 'unset' ? '' : v,
                  }))
                }
              >
                <SelectTrigger aria-label={t('UniFiRadiosTab.fields.txPowerMode')} className="text-sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="unset">
                    {t('UniFiRadiosTab.fields.unset')}
                  </SelectItem>
                  <SelectItem value="auto">{powerName('auto')}</SelectItem>
                  <SelectItem value="high">{powerName('high')}</SelectItem>
                  <SelectItem value="medium">{powerName('medium')}</SelectItem>
                  <SelectItem value="low">{powerName('low')}</SelectItem>
                  <SelectItem value="custom">{powerName('custom')}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="radio-txpower" className="text-xs">
                {t('UniFiRadiosTab.fields.txPower')}
              </Label>
              <IntegerInput
                id="radio-txpower"
                placeholder={t('UniFiRadiosTab.fields.txPowerPlaceholder')}
                value={form.tx_power ? Number(form.tx_power) : null}
                onValueChange={(n) => setForm((f) => ({ ...f, tx_power: String(n) }))}
                onClear={() => setForm((f) => ({ ...f, tx_power: '' }))}
                className="text-sm"
              />
            </div>
          </div>
          <div className="flex justify-end pt-2 border-t border-border">
            <Button
              size="sm"
              onClick={() => setConfirm({ ...form, mac: form.mac.trim() })}
              disabled={!mayWrite || !canStage}
            >
              <RadioTower className="h-4 w-4 mr-1" />{' '}
              {t('UniFiRadiosTab.actions.stageUpdate')}
            </Button>
          </div>
        </div>

        {query.isError && (
          <div role="alert" className="rounded-md bg-destructive/10 border border-destructive p-3 text-sm text-destructive">
            {t('UniFiRadiosTab.loadError')}{' '}
            {getApiErrorMessage(query.error, t('UniFiRadiosTab.unknownError'))}
          </div>
        )}

        {query.isLoading ? (
          <div className="flex items-center justify-center py-8 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin mr-2" />{' '}
            {t('UniFiRadiosTab.loading')}
          </div>
        ) : !query.data ? null : devices.length === 0 ? (
          <div className="text-center py-8 text-sm text-muted-foreground">
            {t('UniFiRadiosTab.empty')}
          </div>
        ) : (
          <ul className="space-y-2">
            {devices.map((d) => {
              const label = d.name || d.mac;
              return (
                <li
                  key={d.mac}
                  className="border border-border rounded-lg p-3 space-y-2"
                >
                  <div className="flex items-center justify-between">
                    <div className="space-y-1 min-w-0">
                      <div className="text-sm font-medium">{label}</div>
                      <div className="text-xs text-muted-foreground font-mono">
                        {d.mac}
                        {d.model ? ` · ${d.model}` : ''}
                        {d.ip ? ` · ${d.ip}` : ''}
                      </div>
                    </div>
                    <Button
                      {...named(t('UniFiRadiosTab.actions.select'), label)}
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setForm((f) => ({ ...f, mac: d.mac }));
                        // The form stands above the list, out of sight of a row further down.
                        document.getElementById('radio-channel')?.focus();
                      }}
                      disabled={stageMut.isPending}
                    >
                      {t('UniFiRadiosTab.actions.select')}
                    </Button>
                  </div>
                  {(d.radio_table ?? []).length > 0 ? (
                    <div className="flex flex-wrap gap-1">
                      {(d.radio_table ?? []).map((r, i) => (
                        <Badge key={r.radio || i} variant="secondary">
                          {bandName(r.radio)}
                          {r.channel != null ? ` · ch ${r.channel}` : ''}
                          {r.ht != null ? ` · ${r.ht} MHz` : ''}
                          {r.tx_power_mode ? ` · ${powerName(r.tx_power_mode)}` : ''}
                        </Badge>
                      ))}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>

      <AlertDialog
        open={!!confirm}
        onOpenChange={(open) => !open && setConfirm(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('UniFiRadiosTab.dialog.title')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('UniFiStage.update', { name: `${confirm?.mac} · ${bandName(confirm?.radio)}` })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>
              {t('UniFiRadiosTab.actions.cancel')}
            </AlertDialogCancel>
            <AlertDialogAction
              onClick={() => confirm && stageMut.mutate(confirm)}
              disabled={stageMut.isPending}
            >
              {t('UniFiRadiosTab.actions.stage')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
