// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN · Gateway Resource CRUD Dialogs
 *
 * Reusable create / edit / delete dialogs for every writable OPNsense resource
 * surfaced from the GatewayDetailPage. Follows existing codebase patterns:
 *   • useState-based form objects (not react-hook-form)
 *   • Radix Dialog components from @/components/ui/dialog
 *   • useMutation inside each dialog with toast + queryClient.invalidate
 */
/* eslint-disable @typescript-eslint/no-explicit-any */

import { useState, useEffect, useId, useMemo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IntegerInput } from '@/components/ui/integer-input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { isBlank, trimFormText } from '@/lib/utils';
import { Label, RequiredMark } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form';
import { FormDialog } from '@/components/ui/form-dialog';
import { FormFieldArray } from '@/components/ui/form-field-array';
import { AlertTriangle, Info, Loader2, Trash2, ListChecks } from 'lucide-react';
import { useToast } from '@/hooks/use-toast';
import { useAskedRequest } from '@/hooks/useAskedRequest';
import {
  gatewayApi,
  type DNSOverrideRequest,
  type DNSDomainOverrideRequest,
  type DHCPStaticMappingRequest,
  type PortForwardRequest,
  type AliasRequest,
  type OpenVPNInstanceRequest,
  type ShaperPipeRequest,
  type ShaperRuleRequest,
} from '@/lib/api';
import type { Answer } from '@/lib/api/asked';
import { getApiErrorMessage } from '@/lib/api/errors';
import { Switch } from '@/components/ui/switch';
import { emptyRuleForm, RULE_ACTIONS, RULE_PROTOCOLS, ruleEdits, ruleToForm, type RuleForm } from './gateway-tabs/gatewayRuleForm';
import { firstOf, IDS_MATCHERS, idsMatcher, openVpnCertificateOptions, shaperOptions, splitEndpoint, splitPort, withPort, wireGuardServerOptions } from './gatewayWriteFields';
import { flagOn } from '@/lib/vendorFlag';
import {
  openVpnChanges, openVpnFormFromRow, type OpenVpnForm,
  shaperPipeChanges, shaperPipeFormFromRow, shaperQueueChanges, shaperQueueFormFromRow, shaperRuleChanges, shaperRuleFormFromRow,
  type ShaperPipeForm, type ShaperQueueForm, type ShaperRuleForm, type ShaperDirection,
  rowWriteId, sourceNatChanges, sourceNatFormFromRow, staticRouteChanges, staticRouteFormFromRow,
  type SourceNatForm, type StaticRouteForm,
  wireGuardPeerChanges, wireGuardPeerFormFromRow, wireGuardServerChanges, wireGuardServerFormFromRow,
  type WireGuardPeerForm, type WireGuardServerForm,
} from './gateway-tabs/gatewayRowForms';
import { aliasEntries, OPENWRT_ALIAS_TYPES, PFSENSE_ALIAS_TYPES } from './gateway-tabs/aliasEntries';
import { alreadyExisted } from './alreadyExisted';
import { saveToast } from './serverNote';
import { sentences } from '@/lib/sentences';
import {
  hostOverrideAddresses, hostOverrideType, isAddressRecord, otherForwardDestination, staticMappingInterface,
} from './gatewayRowValues';
import { aliasTypeKey } from './gateway-tabs/aliasTypes';

// ═══════════════════════════════════════════════════════════════════════
// Shared helpers
// ═══════════════════════════════════════════════════════════════════════

interface BaseDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  gatewayId: string;
}

interface EditableDialogProps<T> extends BaseDialogProps {
  item?: T | null;
}

// Every form below writes through the gateway API, which stages and applies in the same request
// (GatewayService._gateway_write); nothing waits in Pending changes. On the OpenWrt tab these dialogs sit beside
// rule, port-forward and DHCP forms that do stage, so each says it writes at once (2026-12-08).
function useWriteMutation(
  gatewayId: string,
  // `confirmed` for the calls the server may ask about first; the others ignore it.
  mutationFn: (confirmed: boolean, answer: Answer) => Promise<any>,
  queryKeys: string[],
  successMsg: string,
  onClose: () => void,
) {
  const { t } = useTranslation('firewall');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const ask = useAskedRequest();
  const reread = () =>
    queryKeys.forEach((k) => queryClient.invalidateQueries({ queryKey: ['gateways', gatewayId, k] }));
  return useMutation({
    mutationFn: () => ask(mutationFn),
    onSuccess: (res) => {
      // Asked, and the answer was no: nothing was changed, and the dialog keeps what was filled in.
      if (res === undefined) return;
      reread();
      const done = alreadyExisted(res) ? t('GatewayResourceDialogs.toast.alreadyExisted') : successMsg;
      toast(saveToast(res, done, t('GatewayResourceDialogs.toast.successTitle')));
      onClose();
    },
    onError: (err: any) => {
      // A failed write may still have changed the gateway (OpenWrt: saved, but fw4 refused to load it,
      // 4ca6cc6ca), so the lists are read again and show what the gateway now holds.
      reread();
      toast({
        title: t('GatewayResourceDialogs.toast.errorTitle'),
        description: getApiErrorMessage(err, t('GatewayResourceDialogs.toast.operationFailed')),
        variant: 'destructive',
      });
    },
  });
}

/** What an entry holds that the form has no box for. A save leaves it as it is. */
function StaysOnDevice({ children }: { children: ReactNode }) {
  return (
    <p className="flex items-start gap-2 rounded-md border border-info/40 bg-info/10 px-3 py-2 text-sm">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-info" aria-hidden="true" />
      <span className="min-w-0 break-words">{children}</span>
    </p>
  );
}

/** Why an entry can only be read here: it holds a value the form cannot carry, and a save would lose it. */
function KeptOnDevice({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
      <span className="min-w-0 break-words">{children}</span>
    </p>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 1. Delete Confirmation Dialog (generic)
// ═══════════════════════════════════════════════════════════════════════

export function DeleteResourceDialog({
  open,
  onOpenChange,
  gatewayId,
  resourceLabel,
  resourceName,
  deleteFn,
  queryKeys,
}: BaseDialogProps & {
  resourceLabel: string;
  resourceName: string;
  deleteFn: (confirmed: boolean, answer: Answer) => Promise<any>;
  queryKeys: string[];
}) {
  const { t } = useTranslation('firewall');
  const mutation = useWriteMutation(
    gatewayId,
    deleteFn,
    queryKeys,
    t('GatewayResourceDialogs.delete.successMsg', { resource: resourceLabel }),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('GatewayResourceDialogs.delete.title', { resource: resourceLabel })}</DialogTitle>
          <DialogDescription>
            {t('GatewayResourceDialogs.delete.confirmBefore')}<strong>{resourceName}</strong>{t('GatewayResourceDialogs.delete.confirmAfter')}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button variant="destructive" onClick={() => mutation.mutate()} disabled={mutation.isPending}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {t('GatewayResourceDialogs.actions.deleting')}</> : t('GatewayResourceDialogs.actions.delete')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 2. Firewall Rule · Push / Edit
// ═══════════════════════════════════════════════════════════════════════

export function FirewallRuleFormDialog({ open, onOpenChange, gatewayId, vendor, rule, vendorRuleId }: BaseDialogProps & {
  vendor?: string;
  /** The rule row to edit (in its vendor's words) and the id it is written by; both absent for a new rule. */
  rule?: any | null;
  vendorRuleId?: string | null;
}) {
  const { t } = useTranslation('firewall');
  const isEdit = !!rule && !!vendorRuleId;
  const [form, setForm] = useState<RuleForm>({ ...emptyRuleForm });
  const [before, setBefore] = useState(() => ({ form: { ...emptyRuleForm }, sequence: '' }));
  const set = <K extends keyof RuleForm>(k: K, v: RuleForm[K]) => setForm((p) => ({ ...p, [k]: v }));
  // OPNsense only: where the rule goes. Left empty, OPNsense adds it after every
  // existing rule, where a block rule does nothing for traffic already passed.
  const positioned = vendor === 'opnsense';
  const [position, setPosition] = useState('');
  const positionValue = position.trim() === '' ? null : Number(position);
  const positionValid = positionValue === null || (Number.isInteger(positionValue) && positionValue >= 1 && positionValue <= 999999);
  const positionHintId = useId();
  const enabledId = useId();
  const logId = useId();

  useEffect(() => {
    if (!open) return;
    const start = isEdit ? ruleToForm(rule) : { form: { ...emptyRuleForm }, sequence: '' };
    setBefore(start);
    setForm({ ...start.form });
    setPosition(start.sequence);
  }, [open, isEdit, rule]);

  const edits = isEdit ? ruleEdits(before, form, position, positioned) : null;

  const mutation = useWriteMutation(
    gatewayId,
    (_confirmed, answer) => isEdit
      // D5: the rule as the list returned it, untouched, so the gateway refuses the edit if it changed since.
      ? gatewayApi.updateFirewallRule(gatewayId, vendorRuleId!, { ...edits!, opened: rule as Record<string, unknown> }, answer)
      : gatewayApi.pushRule(gatewayId, positioned && positionValue !== null ? { ...form, sequence: positionValue } : form, answer),
    ['firewall-rules'],
    isEdit ? t('GatewayResourceDialogs.rule.updated') : t('GatewayResourceDialogs.rule.successMsg'),
    () => onOpenChange(false),
  );

  // A value the device has that the lists do not name (pfSense's ``ipv6-icmp``) stays selectable as it is.
  const actions: string[] = (RULE_ACTIONS as readonly string[]).includes(form.action) ? [...RULE_ACTIONS] : [...RULE_ACTIONS, form.action];
  const protocols: string[] = (RULE_PROTOCOLS as readonly string[]).includes(form.protocol) ? [...RULE_PROTOCOLS] : [...RULE_PROTOCOLS, form.protocol];
  const protocolLabel = (p: string) => (p === 'any' ? t('GatewayResourceDialogs.options.any') : p.toUpperCase());
  const actionLabel = (a: string) => (RULE_ACTIONS as readonly string[]).includes(a) ? t(`GatewayResourceDialogs.options.${a}`) : a;

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-lg max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.rule.titleEdit') : t('GatewayResourceDialogs.rule.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? t('GatewayResourceDialogs.rule.descriptionEdit') : t('GatewayResourceDialogs.rule.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (!isEdit || edits) mutation.mutate(); }}>
        <div className="space-y-4 py-2">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <Label>{t('GatewayResourceDialogs.fields.action')}</Label>
              <Select value={form.action} onValueChange={(v) => set('action', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.action')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {actions.map((a) => <SelectItem key={a} value={a}>{actionLabel(a)}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label>{t('GatewayResourceDialogs.fields.protocol')}</Label>
              <Select value={form.protocol || 'any'} onValueChange={(v) => set('protocol', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.protocol')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {protocols.map((p) => <SelectItem key={p} value={p}>{protocolLabel(p)}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.source')}</Label><CheckedInput check="addressList" aria-label={t('GatewayResourceDialogs.fields.source')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.source_address} onChange={(e) => set('source_address', e.target.value)} /></div>
            <div><Label>{t('GatewayResourceDialogs.fields.sourcePort')}</Label><CheckedInput check="port" aria-label={t('GatewayResourceDialogs.fields.sourcePort')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.source_port} onChange={(e) => set('source_port', e.target.value)} /></div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.destination')}</Label><CheckedInput check="addressList" aria-label={t('GatewayResourceDialogs.fields.destination')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.dest_address} onChange={(e) => set('dest_address', e.target.value)} /></div>
            <div><Label>{t('GatewayResourceDialogs.fields.destinationPort')}</Label><CheckedInput check="port" aria-label={t('GatewayResourceDialogs.fields.destinationPort')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.dest_port} onChange={(e) => set('dest_port', e.target.value)} /></div>
          </div>
          <div><Label>{t('GatewayResourceDialogs.fields.interface')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.interface')} placeholder={t('GatewayResourceDialogs.placeholders.interfaceList')} value={form.interface} onChange={(e) => set('interface', e.target.value)} /></div>
          {positioned && (
            <div>
              <Label>{t('GatewayResourceDialogs.fields.sequence')}</Label>
              <Input aria-label={t('GatewayResourceDialogs.fields.sequence')} aria-describedby={positionHintId} aria-invalid={!positionValid} type="number" inputMode="numeric" min={1} max={999999} step={1} placeholder={isEdit ? undefined : t('GatewayResourceDialogs.placeholders.positionLast')} value={position} onChange={(e) => setPosition(e.target.value)} />
              <p id={positionHintId} className="mt-1 text-xs text-muted-foreground">{isEdit ? t('GatewayResourceDialogs.rule.moveHint') : t('GatewayResourceDialogs.rule.positionHint')}</p>
            </div>
          )}
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description} onChange={(e) => set('description', e.target.value)} /></div>
          <div className="flex flex-wrap gap-x-6 gap-y-3">
            <div className="flex items-center gap-2">
              <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
              <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
            </div>
            <div className="flex items-center gap-2">
              <Switch id={logId} checked={form.log} onCheckedChange={(v) => set('log', v)} />
              <Label htmlFor={logId}>{t('GatewayResourceDialogs.fields.logMatches')}</Label>
            </div>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || netProblem('addressList', form.source_address) || netProblem('port', form.source_port) || netProblem('addressList', form.dest_address) || netProblem('port', form.dest_port) || !positionValid || (isEdit && !edits)}>
            {mutation.isPending
              ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.pushing')}</>
              : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.pushRule')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 3. DNS Host Override · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyDns: DNSOverrideRequest = { hostname: '', domain: '', server: '', description: '', enabled: true };

export function DNSOverrideFormDialog({ open, onOpenChange, gatewayId, item }: EditableDialogProps<any>) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const [form, setForm] = useState<DNSOverrideRequest>({ ...emptyDns });
  const set = (k: keyof DNSOverrideRequest, v: any) => setForm((p) => ({ ...p, [k]: v }));
  // The form holds the first address of a name; the server keeps the others (pfSense). It writes address records only
  // and refuses an MX or TXT record (OPNsense), so such an entry is shown, not saved.
  const otherAddresses = hostOverrideAddresses(item).slice(1);
  const kept = isEdit && !isAddressRecord(item)
    ? t('GatewayResourceDialogs.dnsOverride.otherRecord', { type: hostOverrideType(item) })
    : null;

  useEffect(() => {
    if (item) {
      setForm({ hostname: item.hostname || item.host || '', domain: item.domain || '', server: hostOverrideAddresses(item)[0] ?? '', description: item.description || '', enabled: flagOn(item.enabled, true) });
    } else if (open) { setForm({ ...emptyDns }); }
  }, [item, open]);

  const mutation = useWriteMutation(
    gatewayId,
    () => isEdit
      ? gatewayApi.updateDNSOverride(gatewayId, item.uuid || item.id, trimFormText(form))
      : gatewayApi.createDNSOverride(gatewayId, trimFormText(form)),
    ['dns-overrides'],
    isEdit ? t('GatewayResourceDialogs.dnsOverride.updated') : t('GatewayResourceDialogs.dnsOverride.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.dnsOverride.titleEdit') : t('GatewayResourceDialogs.dnsOverride.titleNew')}</DialogTitle>
          <DialogDescription>{sentences(t('GatewayResourceDialogs.dnsOverride.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (!kept) mutation.mutate(); }}>
        {kept && <KeptOnDevice>{kept}</KeptOnDevice>}
        {!kept && otherAddresses.length > 0 && (
          <StaysOnDevice>{t('GatewayResourceDialogs.dnsOverride.otherAddresses', { addresses: otherAddresses.join(', ') })}</StaysOnDevice>
        )}
        <fieldset disabled={!!kept} className="min-w-0 space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.hostname')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.hostname')} placeholder={t('GatewayResourceDialogs.placeholders.myserver')} value={form.hostname} onChange={(e) => set('hostname', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.domain')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.domain')} placeholder="example.com" value={form.domain} onChange={(e) => set('domain', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.ipAddress')}<RequiredMark /></Label><CheckedInput required check="address" aria-label={t('GatewayResourceDialogs.fields.ipAddress')} placeholder="192.168.1.100" value={form.server} onChange={(e) => set('server', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description || ''} onChange={(e) => set('description', e.target.value)} /></div>
        </fieldset>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={!!kept || mutation.isPending || netProblem('address', form.server) || isBlank(form.hostname) || isBlank(form.domain) || isBlank(form.server)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {t('GatewayResourceDialogs.actions.saving')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 4. DNS Domain Override · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

type DnsDomainForm = DNSDomainOverrideRequest & { port: number };
const emptyDnsDomain: DnsDomainForm = { domain: '', server: '', port: 53, description: '', enabled: true };

export function DNSDomainOverrideFormDialog({ open, onOpenChange, gatewayId, item }: EditableDialogProps<any>) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const [form, setForm] = useState<DnsDomainForm>({ ...emptyDnsDomain });
  const set = (k: keyof DnsDomainForm, v: any) => setForm((p) => ({ ...p, [k]: v }));
  // An entry without a server keeps the domain's names on the firewall; the API takes no save without one.
  const noServer = isEdit && isBlank(String(item.server || firstOf(item.ip) || ''));
  const payload = (): DNSDomainOverrideRequest => ({
    domain: form.domain.trim(), server: withPort(form.server.trim(), form.port), description: form.description?.trim(), enabled: form.enabled,
  });

  useEffect(() => {
    if (item) {
      setForm({ domain: item.domain || '', ...splitPort(String(item.server || firstOf(item.ip) || '')), ...(item.port ? { port: Number(item.port) } : {}), description: item.description || '', enabled: flagOn(item.enabled, true) });
    } else if (open) { setForm({ ...emptyDnsDomain }); }
  }, [item, open]);

  const mutation = useWriteMutation(
    gatewayId,
    () => isEdit
      ? gatewayApi.updateDNSDomainOverride(gatewayId, item.uuid || item.id, payload())
      : gatewayApi.createDNSDomainOverride(gatewayId, payload()),
    ['dns-domain-overrides'],
    isEdit ? t('GatewayResourceDialogs.dnsDomainOverride.updated') : t('GatewayResourceDialogs.dnsDomainOverride.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.dnsDomainOverride.titleEdit') : t('GatewayResourceDialogs.dnsDomainOverride.titleNew')}</DialogTitle>
          <DialogDescription>{sentences(t('GatewayResourceDialogs.dnsDomainOverride.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        {noServer && <KeptOnDevice>{t('GatewayResourceDialogs.dnsDomainOverride.noServer')}</KeptOnDevice>}
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.domain')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.domain')} placeholder="corp.example.com" value={form.domain} onChange={(e) => set('domain', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.dnsServer')}<RequiredMark /></Label><CheckedInput required check="address" aria-label={t('GatewayResourceDialogs.fields.dnsServer')} placeholder="10.0.0.1" value={form.server} onChange={(e) => set('server', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.port')}</Label><IntegerInput aria-label={t('GatewayResourceDialogs.fields.port')} min={1} max={65535} value={form.port || 53} onValueChange={(n) => set('port', n)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description || ''} onChange={(e) => set('description', e.target.value)} /></div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || netProblem('address', form.server) || isBlank(form.domain) || isBlank(form.server)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {t('GatewayResourceDialogs.actions.saving')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 5. DHCP Static Mapping · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyDhcpStatic: DHCPStaticMappingRequest = { mac_address: '', ip_address: '', hostname: '', description: '', interface: 'lan' };

export function DHCPStaticMappingFormDialog({ open, onOpenChange, gatewayId, item }: EditableDialogProps<any>) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const [form, setForm] = useState<DHCPStaticMappingRequest>({ ...emptyDhcpStatic });
  const set = (k: keyof DHCPStaticMappingRequest, v: any) => setForm((p) => ({ ...p, [k]: v }));
  // OPNsense names no interface for a mapping (its address decides which DHCP server holds it), so there is nothing to
  // show or change; the box said "lan" for every one of them.
  const interfaceShown = !isEdit || !!staticMappingInterface(item);

  useEffect(() => {
    if (item) {
      const iface = staticMappingInterface(item);
      setForm({ mac_address: item.mac_address || item.mac || '', ip_address: item.ip_address || item.ipaddr || item.ip || '', hostname: item.hostname || '', description: item.description || '', ...(iface ? { interface: iface } : {}) });
    } else if (open) { setForm({ ...emptyDhcpStatic }); }
  }, [item, open]);

  const mutation = useWriteMutation(
    gatewayId,
    (confirmed) => isEdit
      ? gatewayApi.updateDHCPStaticMapping(gatewayId, item.uuid || item.id, trimFormText(form), confirmed)
      : gatewayApi.createDHCPStaticMapping(gatewayId, trimFormText(form), confirmed),
    ['dhcp-static'],
    isEdit ? t('GatewayResourceDialogs.dhcpStatic.updated') : t('GatewayResourceDialogs.dhcpStatic.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.dhcpStatic.titleEdit') : t('GatewayResourceDialogs.dhcpStatic.titleNew')}</DialogTitle>
          <DialogDescription>{sentences(t('GatewayResourceDialogs.dhcpStatic.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.macAddress')}<RequiredMark /></Label><CheckedInput required check="mac" aria-label={t('GatewayResourceDialogs.fields.macAddress')} placeholder="00:11:22:33:44:55" value={form.mac_address} onChange={(e) => set('mac_address', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.ipAddress')}<RequiredMark /></Label><CheckedInput required check="address" aria-label={t('GatewayResourceDialogs.fields.ipAddress')} placeholder="192.168.1.150" value={form.ip_address} onChange={(e) => set('ip_address', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.hostname')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.hostname')} placeholder="my-server" value={form.hostname || ''} onChange={(e) => set('hostname', e.target.value)} /></div>
          {interfaceShown && <div><Label>{t('GatewayResourceDialogs.fields.interface')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.interface')} placeholder="lan" value={form.interface || ''} onChange={(e) => set('interface', e.target.value)} /></div>}
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description || ''} onChange={(e) => set('description', e.target.value)} /></div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || netProblem('mac', form.mac_address) || netProblem('address', form.ip_address) || isBlank(form.mac_address) || isBlank(form.ip_address)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {t('GatewayResourceDialogs.actions.saving')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 6. Port Forward · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyPortFwd: PortForwardRequest = {
  interface: 'wan', protocol: 'tcp', source_net: '', source_port: '', destination_port: '', target_ip: '', target_port: '', description: '', enabled: true,
};

export function PortForwardFormDialog({ open, onOpenChange, gatewayId, item }: EditableDialogProps<any>) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const [form, setForm] = useState<PortForwardRequest>({ ...emptyPortFwd });
  const set = (k: keyof PortForwardRequest, v: any) => setForm((p) => ({ ...p, [k]: v }));
  const enabledId = useId();
  // The form has no box for the address a forward answers on. An edit leaves it as it is.
  const destination = isEdit ? otherForwardDestination(item) : null;
  // A forward that names no target port keeps the outside port; the API takes no save without one (`target_port` has at
  // least one character).
  const noTargetPort = isEdit && isBlank(String(item.target_port ?? item.local_port ?? ''))
    && !isBlank(String(item.destination_port ?? item.dst_port ?? item.port ?? ''));

  // The server takes a forward with ports only. One of another protocol (pfSense: null is every protocol) has none.
  const own = isEdit ? String(item.protocol || '') : '';
  const hasPorts = !isEdit || /^(tcp|udp|tcp[/ ]udp)$/i.test(own) || !isBlank(String(item.destination_port ?? item.dst_port ?? item.port ?? ''));
  const kept = hasPorts ? null : own && own !== 'any'
    ? t('GatewayResourceDialogs.portForward.noPorts', { protocol: own.toUpperCase() })
    : t('GatewayResourceDialogs.portForward.noPortsAny');
  const protocol = !kept || own ? form.protocol : 'any';
  const protocols = ['tcp', 'udp', 'tcp/udp'];
  // The gateway's own spelling or protocol: without its entry the box was empty.
  if (protocol && !protocols.includes(protocol)) protocols.push(protocol);

  useEffect(() => {
    if (item) {
      setForm({
        interface: item.interface || 'wan', protocol: item.protocol || 'tcp',
        source_net: item.source_net || item.src_address || item.source || '', source_port: item.source_port || item.src_port || '',
        destination_port: item.destination_port || item.dst_port || item.port || '',
        // pfSense sends the target port as `local_port` and an off forward as `disabled`. The two belong together:
        // without the flag a save opens a disabled forward.
        target_ip: item.target_ip || item.target || '', target_port: String(item.target_port || item.local_port || ''),
        description: item.description || '', enabled: flagOn(item.enabled, true) && !flagOn(item.disabled),
      });
    } else if (open) { setForm({ ...emptyPortFwd }); }
  }, [item, open]);

  const mutation = useWriteMutation(
    gatewayId,
    () => isEdit
      ? gatewayApi.updatePortForward(gatewayId, item.uuid || item.id, { ...trimFormText(form), opened: item })
      : gatewayApi.createPortForward(gatewayId, trimFormText(form)),
    ['port-forwards'],
    isEdit ? t('GatewayResourceDialogs.portForward.updated') : t('GatewayResourceDialogs.portForward.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-lg max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.portForward.titleEdit') : t('GatewayResourceDialogs.portForward.titleNew')}</DialogTitle>
          <DialogDescription>{sentences(t('GatewayResourceDialogs.portForward.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (!kept) mutation.mutate(); }}>
        {kept && <KeptOnDevice>{kept}</KeptOnDevice>}
        {!kept && destination && <StaysOnDevice>{t('GatewayResourceDialogs.portForward.otherDestination', { address: destination })}</StaysOnDevice>}
        {noTargetPort && <KeptOnDevice>{t('GatewayResourceDialogs.portForward.noTargetPort')}</KeptOnDevice>}
        <fieldset disabled={!!kept} className="min-w-0 space-y-3 py-2">
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.interface')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.interface')} placeholder="wan" value={form.interface} onChange={(e) => set('interface', e.target.value)} /></div>
            <div>
              <Label>{t('GatewayResourceDialogs.fields.protocol')}</Label>
              <Select value={protocol} onValueChange={(v) => set('protocol', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.protocol')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {protocols.map((p) => <SelectItem key={p} value={p}>{p === 'any' ? t('GatewayResourceDialogs.options.any') : p.toUpperCase()}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.extPort')}<RequiredMark /></Label><CheckedInput required check="port" aria-label={t('GatewayResourceDialogs.fields.extPort')} placeholder="8080" value={form.destination_port} onChange={(e) => set('destination_port', e.target.value)} /></div>
            <div><Label>{t('GatewayResourceDialogs.fields.targetIp')}<RequiredMark /></Label><CheckedInput required check="address" aria-label={t('GatewayResourceDialogs.fields.targetIp')} placeholder="192.168.1.150" value={form.target_ip} onChange={(e) => set('target_ip', e.target.value)} /></div>
          </div>
          <div className="grid grid-cols-2 gap-x-3">
            <div className="field-cell"><Label>{t('GatewayResourceDialogs.fields.targetPort')}<RequiredMark /></Label><CheckedInput required check="port" aria-label={t('GatewayResourceDialogs.fields.targetPort')} placeholder="80" value={form.target_port} onChange={(e) => set('target_port', e.target.value)} /></div>
            <div className="field-cell"><Label>{t('GatewayResourceDialogs.fields.srcAddressOpt')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.srcAddressOpt')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.source_net || ''} onChange={(e) => set('source_net', e.target.value)} /></div>
          </div>
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description || ''} onChange={(e) => set('description', e.target.value)} /></div>
          <div className="flex items-center gap-2">
            <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
            <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
          </div>
        </fieldset>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={!!kept || mutation.isPending || netProblem('port', form.destination_port) || netProblem('address', form.target_ip) || netProblem('port', form.target_port) || isBlank(form.destination_port) || isBlank(form.target_ip) || isBlank(form.target_port)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {t('GatewayResourceDialogs.actions.saving')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 7. Source NAT Rule · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptySNAT: SourceNatForm = {
  interface: 'wan', source_net: '', destination_net: '', target: '', description: '', enabled: true,
};

export function SourceNATFormDialog({ open, onOpenChange, gatewayId, item, vendor }: EditableDialogProps<any> & { vendor?: string }) {
  const { t } = useTranslation('firewall');
  // fw4 leaves out a rule without the address to rewrite to, so the server refuses one; elsewhere empty means the
  // address of the interface.
  const targetNeeded = vendor === 'openwrt';
  const isEdit = !!item;
  const enabledId = useId();
  const initial = useMemo(() => (item ? sourceNatFormFromRow(item) : { ...emptySNAT }), [item]);
  const [form, setForm] = useState<SourceNatForm>(initial);
  const set = (k: keyof SourceNatForm, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(initial); }, [open, initial]);

  const changes = isEdit ? sourceNatChanges(initial, form) : null;
  const unchanged = !!changes && Object.keys(changes).length === 0;
  const mutation = useWriteMutation(
    gatewayId,
    (confirmed) => isEdit
      ? gatewayApi.updateSourceNATRule(gatewayId, rowWriteId(item)!, { ...sourceNatChanges(initial, form), opened: item }, confirmed)
      : gatewayApi.createSourceNATRule(gatewayId, form, confirmed),
    ['nat-rules'],
    isEdit ? t('GatewayResourceDialogs.sourceNat.updated') : t('GatewayResourceDialogs.sourceNat.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.sourceNat.titleEdit') : t('GatewayResourceDialogs.sourceNat.title')}</DialogTitle>
          <DialogDescription>{sentences(t('GatewayResourceDialogs.sourceNat.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.interface')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.interface')} placeholder="wan" value={form.interface} onChange={(e) => set('interface', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.sourceNetwork')}</Label><CheckedInput check="address" aria-label={t('GatewayResourceDialogs.fields.sourceNetwork')} placeholder="192.168.1.0/24" value={form.source_net} onChange={(e) => set('source_net', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.destinationNetwork')}</Label><CheckedInput check="address" aria-label={t('GatewayResourceDialogs.fields.destinationNetwork')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.destination_net} onChange={(e) => set('destination_net', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.natTarget')}{targetNeeded && <RequiredMark />}</Label><CheckedInput required={targetNeeded} check="address" aria-label={t('GatewayResourceDialogs.fields.natTarget')} placeholder={targetNeeded ? '198.51.100.10' : t('GatewayResourceDialogs.placeholders.interfaceAddress')} value={form.target} onChange={(e) => set('target', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description} onChange={(e) => set('description', e.target.value)} /></div>
          <div className="flex items-center gap-2">
            <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
            <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || unchanged || netProblem('address', form.source_net) || netProblem('address', form.destination_net) || netProblem('address', form.target) || !form.interface.trim() || (targetNeeded && !form.target.trim())}>
            {mutation.isPending
              ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</>
              : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 8. Alias · Create / Edit (FormDialog + FormFieldArray for `content`)
// ═══════════════════════════════════════════════════════════════════════

const ALIAS_TYPES = ['host', 'network', 'port', 'url', 'geoip', 'mac', 'external'] as const;

const aliasSchema = z.object({
  name: z.string().trim().min(1, 'Name is required'),
  // A string, not ALIAS_TYPES: an edit keeps a type the list does not offer (an OPNsense network group, ASN ...).
  type: z.string().min(1),
  content: z
    .array(z.object({ value: z.string().min(1, 'Required') }))
    .min(1, 'At least one entry is required'),
  description: z.string(),
  enabled: z.boolean(),
});
type AliasFormValues = z.infer<typeof aliasSchema>;

const emptyAliasForm: AliasFormValues = {
  name: '',
  type: 'host',
  content: [{ value: '' }],
  description: '',
  enabled: true,
};

export function AliasFormDialog({ open, onOpenChange, gatewayId, item, vendor }: EditableDialogProps<any> & { vendor?: string }) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  // OpenWrt aliases are fw4 address sets: the router takes hosts and networks only and refuses the other types.
  const isOpenWrt = vendor === 'openwrt';
  const typeOptions: readonly string[] = isOpenWrt ? OPENWRT_ALIAS_TYPES : vendor === 'pfsense' ? PFSENSE_ALIAS_TYPES : ALIAS_TYPES;
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const ask = useAskedRequest();

  // Build defaultValues from `item` (edit mode) or empty (create mode).
  // Content can arrive as either an array or a comma-separated string.
  const defaults: AliasFormValues = item
    ? {
        name: item.name || '',
        // OPNsense rows carry `alias_type` (the API's name), pfSense rows `type`.
        // A type the list does not offer is kept (opened as "host", saving changed it).
        type: (item.alias_type ?? item.type) || 'host',
        content: (() => {
          // OpenWrt sends the set's `entries`, MikroTik `members`; reading only `content` opened them empty.
          const c = aliasEntries(item);
          return c.length > 0
            ? c.map((v: string) => ({ value: v }))
            : [{ value: '' }];
        })(),
        description: item.description || '',
        enabled: flagOn(item.enabled, true),
      }
    : emptyAliasForm;

  return (
    <FormDialog<AliasFormValues>
      open={open}
      onOpenChange={onOpenChange}
      title={isEdit ? t('GatewayResourceDialogs.alias.titleEdit') : t('GatewayResourceDialogs.alias.titleNew')}
      description={sentences(isOpenWrt ? t('GatewayResourceDialogs.alias.descriptionOpenwrt') : t('GatewayResourceDialogs.alias.description'), t('GatewayResourceDialogs.writesNow'))}
      schema={aliasSchema}
      defaultValues={defaults}
      submitLabel={isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
      contentClassName="max-w-md max-h-[85vh] overflow-y-auto"
      onSubmit={async (values) => {
        const payload: AliasRequest = {
          name: values.name,
          alias_type: values.type,
          content: values.content.map((c) => c.value.trim()).filter(Boolean),
          description: values.description,
          enabled: values.enabled,
        };
        let res: unknown;
        try {
          res = await ask((confirmed, answer) => isEdit
            ? gatewayApi.updateAlias(gatewayId, item.uuid || item.id, payload, confirmed)
            : gatewayApi.createAlias(gatewayId, payload, answer));
          if (res === undefined) return;
        } finally {
          // Also after a refusal (404: the alias was deleted on the firewall), so the list shows what it now holds;
          // the dialog still shows the reason.
          queryClient.invalidateQueries({ queryKey: ['gateways', gatewayId, 'aliases'] });
        }
        const done = isEdit
          ? t('GatewayResourceDialogs.alias.updated')
          : alreadyExisted(res) ? t('GatewayResourceDialogs.toast.alreadyExisted') : t('GatewayResourceDialogs.alias.created');
        toast(saveToast(res, done, t('GatewayResourceDialogs.toast.successTitle')));
        onOpenChange(false);
      }}
    >
      {(form) => (
        <>
          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('GatewayResourceDialogs.fields.name')}</FormLabel>
                <FormControl>
                  <Input verbatim placeholder="my_servers" disabled={isEdit} {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="type"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('GatewayResourceDialogs.fields.type')}</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    {typeOptions.map((type) => (
                      <SelectItem key={type} value={type}>{t(aliasTypeKey(type) ?? type)}</SelectItem>
                    ))}
                    {isEdit && defaults.type && !typeOptions.includes(defaults.type) && (
                      <SelectItem value={defaults.type}>{aliasTypeKey(defaults.type) ? t(aliasTypeKey(defaults.type)!) : defaults.type}</SelectItem>
                    )}
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormFieldArray<AliasFormValues, 'content'>
            control={form.control}
            name="content"
            defaultItem={{ value: '' }}
            addLabel={t('GatewayResourceDialogs.alias.addEntry')}
            label={t('GatewayResourceDialogs.alias.contentLabel')}
            description={isOpenWrt ? t('GatewayResourceDialogs.alias.contentDescriptionOpenwrt') : t('GatewayResourceDialogs.alias.contentDescription')}
            minItems={1}
            emptyState={{
              icon: ListChecks,
              title: t('GatewayResourceDialogs.alias.emptyTitle'),
              description: t('GatewayResourceDialogs.alias.emptyDescription'),
            }}
          >
            {(_item, index, { remove, removeDisabled }) => (
              <div className="flex gap-2 items-start">
                <FormField
                  control={form.control}
                  name={`content.${index}.value` as const}
                  render={({ field }) => (
                    <FormItem className="flex-1">
                      <FormLabel className="sr-only">{t('GatewayResourceDialogs.alias.entryLabel', { index: index + 1 })}</FormLabel>
                      <FormControl>
                        <Input placeholder={t('GatewayResourceDialogs.placeholders.aliasEntry')} {...field} />
                      </FormControl>
                      <FormMessage />
                    </FormItem>
                  )}
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  onClick={() => remove()}
                  disabled={removeDisabled}
                  aria-label={t('GatewayResourceDialogs.alias.removeEntry', { index: index + 1 })} title={t('GatewayResourceDialogs.alias.removeEntry', { index: index + 1 })}
                >
                  <Trash2 className="h-4 w-4" />
                </Button>
              </div>
            )}
          </FormFieldArray>
          <FormField
            control={form.control}
            name="description"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('GatewayResourceDialogs.fields.description')}</FormLabel>
                <FormControl>
                  <Input {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
        </>
      )}
    </FormDialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 9. WireGuard Server · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyWGServer: WireGuardServerForm = { name: '', listen_port: 51820, tunnel: '', enabled: true };

export function WireGuardServerFormDialog({ open, onOpenChange, gatewayId, item }: EditableDialogProps<any>) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const enabledId = useId();
  const initial = useMemo(() => (item ? wireGuardServerFormFromRow(item) : { ...emptyWGServer }), [item]);
  const [form, setForm] = useState<WireGuardServerForm>(initial);
  const set = (k: keyof WireGuardServerForm, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(initial); }, [open, initial]);

  const changes = isEdit ? wireGuardServerChanges(initial, form) : null;
  const mutation = useWriteMutation(
    gatewayId,
    (confirmed) => isEdit
      ? gatewayApi.updateWireGuardServer(gatewayId, rowWriteId(item)!, wireGuardServerChanges(initial, form)!, confirmed)
      : gatewayApi.createWireGuardServer(gatewayId, { name: form.name, listen_port: form.listen_port, tunnel_address: form.tunnel.trim(), enabled: form.enabled }, confirmed),
    ['wireguard'],
    isEdit ? t('GatewayResourceDialogs.wireGuardServer.updated') : t('GatewayResourceDialogs.wireGuardServer.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.wireGuardServer.titleEdit') : t('GatewayResourceDialogs.wireGuardServer.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? '' : t('GatewayResourceDialogs.wireGuardServer.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.name')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.name')} placeholder="wg0" value={form.name} onChange={(e) => set('name', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.listenPort')}</Label><IntegerInput aria-label={t('GatewayResourceDialogs.fields.listenPort')} min={1} max={65535} value={form.listen_port} onValueChange={(n) => set('listen_port', n)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.tunnelAddresses')}<RequiredMark /></Label><CheckedInput required check="addressList" aria-label={t('GatewayResourceDialogs.fields.tunnelAddresses')} placeholder="10.10.10.1/24" value={form.tunnel} onChange={(e) => set('tunnel', e.target.value)} /></div>
          <div className="flex items-center gap-2">
            <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
            <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || (isEdit && !changes) || netProblem('addressList', form.tunnel) || !form.name.trim() || !form.tunnel.trim()}>
            {mutation.isPending
              ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</>
              : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 10. WireGuard Peer · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyWGPeer: WireGuardPeerForm = { server: '', name: '', public_key: '', allowed: '', endpoint: '', keepalive: 25, enabled: true };

export function WireGuardPeerFormDialog({ open, onOpenChange, gatewayId, item }: EditableDialogProps<any>) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const enabledId = useId();

  // The server the peer belongs to (same query and row id as the VPN tab). With
  // one server it is chosen for the operator; with several they must pick one.
  const { data: wireguard } = useQuery({
    queryKey: ['gateways', gatewayId, 'wireguard'],
    queryFn: () => gatewayApi.getWireGuard(gatewayId),
    enabled: open && !!gatewayId,
  });
  const serverRows = wireguard?.data?.servers;
  const servers = wireGuardServerOptions(serverRows);
  // The form resets when the dialog opens, not when the server list arrives (that wiped what was typed). An OPNsense
  // peer's server is found in that list (the server's `peers`), so it joins `initial` once the list is there.
  const base = useMemo(() => (item ? wireGuardPeerFormFromRow(item, undefined) : { ...emptyWGPeer }), [item]);
  const owner = useMemo(() => (item ? wireGuardPeerFormFromRow(item, serverRows).server : ''), [item, serverRows]);
  const initial = useMemo(() => ({ ...base, server: base.server || owner }), [base, owner]);
  const [form, setForm] = useState<WireGuardPeerForm>(base);
  const set = (k: keyof WireGuardPeerForm, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(base); }, [open, base]);

  const server = form.server || (isEdit ? initial.server : servers.length === 1 ? servers[0].value : '');
  const after = { ...form, server };
  const changes = isEdit ? wireGuardPeerChanges(initial, after) : null;
  const mutation = useWriteMutation(
    gatewayId,
    (confirmed) => isEdit
      ? gatewayApi.updateWireGuardPeer(gatewayId, rowWriteId(item)!, wireGuardPeerChanges(initial, after)!, confirmed)
      : gatewayApi.createWireGuardPeer(gatewayId, {
        name: form.name, public_key: form.public_key, server: server || null, tunnel_address: form.allowed.trim(),
        keepalive: form.keepalive, enabled: form.enabled, ...splitEndpoint(form.endpoint),
      }, confirmed),
    ['wireguard'],
    isEdit ? t('GatewayResourceDialogs.wireGuardPeer.updated') : t('GatewayResourceDialogs.wireGuardPeer.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.wireGuardPeer.titleEdit') : t('GatewayResourceDialogs.wireGuardPeer.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? '' : t('GatewayResourceDialogs.wireGuardPeer.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div>
            <Label>{t('GatewayResourceDialogs.fields.wireGuardServer')}<RequiredMark /></Label>
            <Select value={server} onValueChange={(v) => set('server', v)}>
              <SelectTrigger aria-required="true" aria-label={t('GatewayResourceDialogs.fields.wireGuardServer')}>
                <SelectValue placeholder={t('GatewayResourceDialogs.placeholders.chooseServer')} />
              </SelectTrigger>
              <SelectContent>
                {servers.map((s) => <SelectItem key={s.value} value={s.value}>{s.label}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
          <div><Label>{t('GatewayResourceDialogs.fields.name')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.name')} placeholder="peer-laptop" value={form.name} onChange={(e) => set('name', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.publicKey')}{!isEdit && <RequiredMark />}</Label><Input required={!isEdit} verbatim aria-label={t('GatewayResourceDialogs.fields.publicKey')} placeholder={t('GatewayResourceDialogs.placeholders.base64PublicKey')} value={form.public_key} onChange={(e) => set('public_key', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.allowedIps')}<RequiredMark /></Label><CheckedInput required check="addressList" aria-label={t('GatewayResourceDialogs.fields.allowedIps')} placeholder="10.10.10.2/32" value={form.allowed} onChange={(e) => set('allowed', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.endpointOptional')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.endpointOptional')} placeholder="vpn.example.com:51820" value={form.endpoint} onChange={(e) => set('endpoint', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.keepalive')}</Label><IntegerInput aria-label={t('GatewayResourceDialogs.fields.keepalive')} min={0} max={65535} value={form.keepalive} onValueChange={(n) => set('keepalive', n)} onClear={() => set('keepalive', null)} /></div>
          <div className="flex items-center gap-2">
            <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
            <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || (isEdit && !changes) || netProblem('addressList', form.allowed) || !server || !form.name.trim() || (!isEdit && !form.public_key.trim()) || !form.allowed.trim()}>
            {mutation.isPending
              ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</>
              : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 11. OpenVPN Instance · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyOVPN: OpenVpnForm = {
  description: '', role: 'server', protocol: 'udp', port: 1194, enabled: true,
  tunnel_network: '', certificate: '', remote: '',
};

export function OpenVPNInstanceFormDialog({ open, onOpenChange, gatewayId, vendor, item }: EditableDialogProps<any> & { vendor?: string }) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const enabledId = useId();
  const initial = useMemo(() => (item ? openVpnFormFromRow(item) : { ...emptyOVPN }), [item]);
  const [form, setForm] = useState<OpenVpnForm>(initial);
  const set = (k: keyof OpenVpnForm, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(initial); }, [open, initial]);

  // OPNsense (lab 26.7) and pfSense (lab 2.8.1): a server needs a tunnel network and a
  // certificate signed by a CA on the firewall; a client needs its server's address and
  // a certificate. Other vendors keep the plain form.
  const pfsense = vendor === 'pfsense';
  const certified = vendor === 'opnsense' || pfsense;
  const { data: certs, isLoading: certsLoading, isError: certsFailed } = useQuery({
    queryKey: ['gateways', gatewayId, 'certificates', 'certs'],
    queryFn: () => gatewayApi.getCertificates(gatewayId),
    enabled: open && certified && !!gatewayId,
  });
  const certificates = openVpnCertificateOptions(certs?.data?.certificates);
  // An edit keeps the instance's own certificate (the list rows do not name it) unless one is picked.
  const certificate = form.certificate || (!isEdit && certificates.length === 1 ? certificates[0].value : '');
  const isServer = form.role !== 'client';
  const changes = isEdit ? openVpnChanges(initial, { ...form, certificate }) : null;
  const ready = !!form.description?.trim() && (isEdit
    ? changes !== null
      && !(isServer && initial.tunnel_network && !form.tunnel_network.trim())
      && !(!isServer && initial.remote && !form.remote.trim())
    : (!certified || (!!certificate && (isServer ? !!form.tunnel_network?.trim() : !!form.remote?.trim()))));
  // What Save waits for: a new instance needs both, an edit only what the instance already has.
  const addressNeeded = isEdit ? !!(isServer ? initial.tunnel_network : initial.remote) : certified;
  const certificateNeeded = certified && !isEdit;
  const protocols = ['udp', 'tcp', ...(['udp', 'tcp'].includes(form.protocol) ? [] : [form.protocol])];

  const mutation = useWriteMutation(
    gatewayId,
    (confirmed) => {
      if (isEdit) return gatewayApi.updateOpenVPNInstance(gatewayId, rowWriteId(item)!, changes!, confirmed);
      const body: OpenVPNInstanceRequest = {
        description: form.description.trim(), role: form.role, protocol: form.protocol, port: form.port, enabled: form.enabled,
      };
      if (certified) {
        body.certificate = certificate;
        if (isServer) body.tunnel_network = form.tunnel_network?.trim();
        else body.remote = form.remote?.trim();
      }
      return gatewayApi.createOpenVPNInstance(gatewayId, body, confirmed);
    },
    ['openvpn'],
    isEdit ? t('GatewayResourceDialogs.openVpn.updated') : t('GatewayResourceDialogs.openVpn.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.openVpn.titleEdit') : t('GatewayResourceDialogs.openVpn.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? t('GatewayResourceDialogs.openVpn.descriptionEdit') : t('GatewayResourceDialogs.openVpn.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.description')}<RequiredMark /></Label><Input required aria-label={t('GatewayResourceDialogs.fields.description')} placeholder={t('GatewayResourceDialogs.placeholders.officeVpn')} value={form.description} onChange={(e) => set('description', e.target.value)} /></div>
          <div>
            <Label>{t('GatewayResourceDialogs.fields.role')}</Label>
            <Select value={form.role} onValueChange={(v) => set('role', v)} disabled={isEdit}>
              <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.role')}><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="server">{t('GatewayResourceDialogs.options.server')}</SelectItem>
                <SelectItem value="client">{t('GatewayResourceDialogs.options.client')}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <Label>{t('GatewayResourceDialogs.fields.protocol')}</Label>
              <Select value={form.protocol || 'udp'} onValueChange={(v) => set('protocol', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.protocol')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {protocols.map((p) => <SelectItem key={p} value={p}>{p.toUpperCase()}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div><Label>{t('GatewayResourceDialogs.fields.port')}</Label><IntegerInput aria-label={t('GatewayResourceDialogs.fields.port')} min={1} max={65535} value={form.port || 1194} onValueChange={(n) => set('port', n)} /></div>
          </div>
          {(certified || isEdit) && (isServer ? (
            <div><Label>{t('GatewayResourceDialogs.fields.tunnelNetwork')}{addressNeeded && <RequiredMark />}</Label><CheckedInput required={addressNeeded} check="address" aria-label={t('GatewayResourceDialogs.fields.tunnelNetwork')} placeholder="10.8.0.0/24" value={form.tunnel_network || ''} onChange={(e) => set('tunnel_network', e.target.value)} /></div>
          ) : (
            <div><Label>{t('GatewayResourceDialogs.fields.remoteServer')}{addressNeeded && <RequiredMark />}</Label><CheckedInput required={addressNeeded} check="address" aria-label={t('GatewayResourceDialogs.fields.remoteServer')} placeholder="vpn.example.com" value={form.remote || ''} onChange={(e) => set('remote', e.target.value)} /></div>
          ))}
          {/* An edit keeps the instance's certificate, so the field is there only to switch to another one. */}
          {certified && (!isEdit || certificates.length > 0) && <div>
            <Label>{t('GatewayResourceDialogs.fields.certificate')}{certificateNeeded && <RequiredMark />}</Label>
            {certsFailed ? (
              <p className="text-sm text-destructive">{t('GatewayResourceDialogs.openVpn.certificatesFailed')}</p>
            ) : !certsLoading && certificates.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t(pfsense ? 'GatewayResourceDialogs.openVpn.noCertificatesPfsense' : 'GatewayResourceDialogs.openVpn.noCertificates')}</p>
            ) : (
              <Select value={certificate} onValueChange={(v) => set('certificate', v)}>
                <SelectTrigger aria-required={certificateNeeded || undefined} aria-label={t('GatewayResourceDialogs.fields.certificate')}><SelectValue placeholder={isEdit ? t('GatewayResourceDialogs.openVpn.keepCertificate') : t('GatewayResourceDialogs.placeholders.chooseCertificate')} /></SelectTrigger>
                <SelectContent>
                  {certificates.map((c) => <SelectItem key={c.value} value={c.value}>{c.label}</SelectItem>)}
                </SelectContent>
              </Select>
            )}
          </div>}
          {isEdit && (
            <div className="flex items-center gap-2">
              <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
              <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || netProblem('address', (form.tunnel_network || '')) || netProblem('address', (form.remote || '')) || !ready}>
            {mutation.isPending
              ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</>
              : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 12. Static Route · Create / Edit
// ═══════════════════════════════════════════════════════════════════════

const emptyRoute: StaticRouteForm = { network: '', gateway: '', description: '', enabled: true };

/** Only the OpenWrt dialog sends an interface; elsewhere a new route's body has none. */
function withoutInterface(form: StaticRouteForm): StaticRouteForm {
  const rest = { ...form };
  delete rest.interface;
  return rest;
}

/**
 * `interfaces`: the router's logical networks (OpenWrt only). When given, the dialog asks which one the route
 * leaves through; a new route starts on lan, as the router would put it.
 * `gatewayNames`: given for a firewall that takes the name of one of its gateways instead of an address (E1052).
 */
export function StaticRouteFormDialog({ open, onOpenChange, gatewayId, item, interfaces, gatewayNames }: EditableDialogProps<any> & { interfaces?: string[]; gatewayNames?: string[] }) {
  const namesId = useId();
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const enabledId = useId();
  const ifaceKey = interfaces?.join(',');
  const initial = useMemo(() => {
    if (item) return staticRouteFormFromRow(item);
    const names = ifaceKey ? ifaceKey.split(',') : [];
    return names.length ? { ...emptyRoute, interface: names.includes('lan') ? 'lan' : names[0] } : { ...emptyRoute };
  }, [item, ifaceKey]);
  const ifaceOptions = interfaces ? [...new Set([initial.interface, ...interfaces].filter(Boolean) as string[])] : null;
  const [form, setForm] = useState<StaticRouteForm>(initial);
  const set = (k: keyof StaticRouteForm, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(initial); }, [open, initial]);

  const changes = isEdit ? staticRouteChanges(initial, form) : null;
  const mutation = useWriteMutation(
    gatewayId,
    (confirmed) => isEdit
      ? gatewayApi.updateStaticRoute(gatewayId, rowWriteId(item)!, staticRouteChanges(initial, form)!, confirmed)
      : gatewayApi.createStaticRoute(gatewayId, interfaces ? form : withoutInterface(form), confirmed),
    ['static-routes', 'routing-table'],
    isEdit ? t('GatewayResourceDialogs.staticRoute.updated') : t('GatewayResourceDialogs.staticRoute.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.staticRoute.titleEdit') : t('GatewayResourceDialogs.staticRoute.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? t('GatewayResourceDialogs.staticRoute.descriptionEdit') : t('GatewayResourceDialogs.staticRoute.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.destinationNetwork')}<RequiredMark /></Label><CheckedInput required check="address" aria-label={t('GatewayResourceDialogs.fields.destinationNetwork')} placeholder="10.0.0.0/8" value={form.network} onChange={(e) => set('network', e.target.value)} /></div>
          <div><Label>{t('GatewayResourceDialogs.fields.gateway')}<RequiredMark /></Label><CheckedInput required check="address" aria-label={t('GatewayResourceDialogs.fields.gateway')} placeholder={gatewayNames ? gatewayNames[0] ?? 'WAN_GW' : '192.168.1.1'} list={gatewayNames && namesId} value={form.gateway} onChange={(e) => set('gateway', e.target.value)} />
            {gatewayNames && (
              <>
                <datalist id={namesId}>{gatewayNames.map((name) => <option key={name} value={name} />)}</datalist>
                <p className="mt-1 text-xs text-muted-foreground">{t('GatewayResourceDialogs.staticRoute.gatewayHint')}</p>
              </>
            )}
          </div>
          {ifaceOptions && ifaceOptions.length > 0 && (
            <div>
              <Label>{t('GatewayResourceDialogs.fields.interface')}</Label>
              <Select value={form.interface ?? ''} onValueChange={(v) => set('interface', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.interface')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {ifaceOptions.map((n) => <SelectItem key={n} value={n}>{n}</SelectItem>)}
                </SelectContent>
              </Select>
              <p className="mt-1 text-xs text-muted-foreground">{t('GatewayResourceDialogs.staticRoute.interfaceHint')}</p>
            </div>
          )}
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description} onChange={(e) => set('description', e.target.value)} /></div>
          <div className="flex items-center gap-2">
            <Switch id={enabledId} checked={form.enabled} onCheckedChange={(v) => set('enabled', v)} />
            <Label htmlFor={enabledId}>{t('GatewayResourceDialogs.fields.ruleEnabled')}</Label>
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || (isEdit && !changes) || netProblem('address', form.network) || netProblem('address', form.gateway) || !form.network.trim() || !form.gateway.trim()}>
            {mutation.isPending
              ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</>
              : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** The Enabled switch an edit dialog shows (a new pipe, queue or rule starts on). */
function EnabledSwitch({ id, checked, onChange, label }: { id: string; checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <div className="flex items-center gap-2">
      <Switch id={id} checked={checked} onCheckedChange={onChange} />
      <Label htmlFor={id}>{label}</Label>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 13. Traffic Shaper Pipe · Create / Edit (edit: OPNsense)
// ═══════════════════════════════════════════════════════════════════════

const emptyPipe: ShaperPipeRequest = { description: '', bandwidth: 100, bandwidth_metric: 'Mbit', enabled: true };

export function ShaperPipeFormDialog({ open, onOpenChange, gatewayId, vendor, item }: EditableDialogProps<any> & { vendor?: string }) {
  const { t } = useTranslation('firewall');
  const enabledId = useId();
  const initial = useMemo<ShaperPipeForm | null>(() => (item ? shaperPipeFormFromRow(item) : null), [item]);
  const isEdit = !!initial;
  const [form, setForm] = useState<ShaperPipeRequest>({ ...emptyPipe });
  const set = (k: keyof ShaperPipeRequest, v: any) => setForm((p) => ({ ...p, [k]: v }));
  // OpenWrt shapes with SQM, one interface per pipe; an OPNsense pipe has none.
  const sqm = vendor === 'openwrt';

  useEffect(() => { if (open) setForm(initial ? { ...initial } : { ...emptyPipe }); }, [open, initial]);

  const asForm = (): ShaperPipeForm => ({
    description: (form.description ?? '').trim(), bandwidth: form.bandwidth, bandwidth_metric: form.bandwidth_metric ?? 'Kbit',
    mask: form.mask ?? '', enabled: form.enabled ?? true,
  });
  const changes = initial ? shaperPipeChanges(initial, asForm()) : null;
  const mutation = useWriteMutation(
    gatewayId,
    () => initial
      ? gatewayApi.updateShaperPipe(gatewayId, rowWriteId(item)!, changes!)
      : gatewayApi.createShaperPipe(gatewayId, { ...trimFormText(form), interface: sqm ? (form.interface || '').trim() : null }),
    ['shaper-pipes'],
    isEdit ? t('GatewayResourceDialogs.shaperPipe.updated') : t('GatewayResourceDialogs.shaperPipe.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.shaperPipe.titleEdit') : t('GatewayResourceDialogs.shaperPipe.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? t('GatewayResourceDialogs.shaperPipe.descriptionEdit') : t('GatewayResourceDialogs.shaperPipe.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.description')}<RequiredMark /></Label><Input required aria-label={t('GatewayResourceDialogs.fields.description')} placeholder={t('GatewayResourceDialogs.placeholders.uploadLimit')} value={form.description ?? ''} onChange={(e) => set('description', e.target.value)} /></div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.bandwidth')}<RequiredMark /></Label><IntegerInput required aria-label={t('GatewayResourceDialogs.fields.bandwidth')} min={1} value={form.bandwidth} onValueChange={(n) => set('bandwidth', n)} /></div>
            <div>
              <Label>{t('GatewayResourceDialogs.fields.unit')}</Label>
              <Select value={form.bandwidth_metric} onValueChange={(v) => set('bandwidth_metric', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.unit')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="Kbit">Kbit/s</SelectItem>
                  <SelectItem value="Mbit">Mbit/s</SelectItem>
                  <SelectItem value="Gbit">Gbit/s</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          {sqm ? (
            <div><Label>{t('GatewayResourceDialogs.fields.sqmInterface')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.sqmInterface')} placeholder="wan" value={form.interface || ''} onChange={(e) => set('interface', e.target.value)} /></div>
          ) : (
            <div><Label>{t('GatewayResourceDialogs.fields.mask')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.mask')} placeholder="none / src-ip / dst-ip" value={form.mask || ''} onChange={(e) => set('mask', e.target.value)} /></div>
          )}
          {isEdit && <EnabledSwitch id={enabledId} checked={form.enabled ?? true} onChange={(v) => set('enabled', v)} label={t('GatewayResourceDialogs.fields.ruleEnabled')} />}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || isBlank(form.description) || !form.bandwidth || (sqm && !(form.interface || '').trim()) || (isEdit && !changes)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 13b. Traffic Shaper Queue · Create / Edit (edit: OPNsense)
// ═══════════════════════════════════════════════════════════════════════

const emptyQueue: ShaperQueueForm = { description: '', pipe: '', weight: 100, enabled: true };

/** OPNsense needs a queue's pipe and description; the page's one-click "Add queue" sent neither. */
export function ShaperQueueFormDialog({ open, onOpenChange, gatewayId, pipes, item }: EditableDialogProps<any> & { pipes: unknown }) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const enabledId = useId();
  const initial = useMemo(() => (item ? shaperQueueFormFromRow(item) : { ...emptyQueue }), [item]);
  const [form, setForm] = useState<ShaperQueueForm>(initial);
  const set = (k: keyof ShaperQueueForm, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(initial); }, [open, initial]);

  const pipeOptions = shaperOptions(pipes);
  const pipe = form.pipe || (pipeOptions.length === 1 ? pipeOptions[0].value : '');
  const changes = isEdit ? shaperQueueChanges(initial, { ...form, pipe }) : null;

  const mutation = useWriteMutation(
    gatewayId,
    () => isEdit
      ? gatewayApi.updateShaperQueue(gatewayId, rowWriteId(item)!, changes!)
      : gatewayApi.createShaperQueue(gatewayId, { ...form, description: (form.description || '').trim(), pipe }),
    ['shaper-queues'],
    isEdit ? t('GatewayResourceDialogs.shaperQueue.updated') : t('GatewayResourceDialogs.shaperQueue.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.shaperQueue.titleEdit') : t('GatewayResourceDialogs.shaperQueue.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? t('GatewayResourceDialogs.shaperQueue.descriptionEdit') : t('GatewayResourceDialogs.shaperQueue.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div><Label>{t('GatewayResourceDialogs.fields.description')}<RequiredMark /></Label><Input required aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description || ''} onChange={(e) => set('description', e.target.value)} /></div>
          <div>
            <Label>{t('GatewayResourceDialogs.fields.pipe')}<RequiredMark /></Label>
            <Select value={pipe} onValueChange={(v) => set('pipe', v)}>
              <SelectTrigger aria-required="true" aria-label={t('GatewayResourceDialogs.fields.pipe')}>
                <SelectValue placeholder={t('GatewayResourceDialogs.placeholders.choosePipe')} />
              </SelectTrigger>
              <SelectContent>
                {pipeOptions.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
          <div><Label>{t('GatewayResourceDialogs.fields.weight')}</Label><IntegerInput aria-label={t('GatewayResourceDialogs.fields.weight')} min={1} max={100} value={form.weight ?? 100} onValueChange={(n) => set('weight', n)} /></div>
          {isEdit && <EnabledSwitch id={enabledId} checked={form.enabled} onChange={(v) => set('enabled', v)} label={t('GatewayResourceDialogs.fields.ruleEnabled')} />}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || !(form.description || '').trim() || !pipe || (isEdit && !changes)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 13c. Traffic Shaper Rule · Create / Edit (edit: OPNsense)
// ═══════════════════════════════════════════════════════════════════════

const emptyShaperRule: ShaperRuleRequest = {
  description: '', sequence: 1, interface: 'wan', protocol: 'any', source: 'any', destination: 'any',
  target_pipe: '', target_queue: '', direction: 'both', enabled: true,
};

/** OPNsense needs a rule's target (a pipe or a queue); the page's one-click "Add rule" sent none. */
export function ShaperRuleFormDialog({ open, onOpenChange, gatewayId, pipes, queues, item }: EditableDialogProps<any> & { pipes: unknown; queues: unknown }) {
  const { t } = useTranslation('firewall');
  const isEdit = !!item;
  const enabledId = useId();
  const initial = useMemo<ShaperRuleForm | null>(() => (item ? shaperRuleFormFromRow(item) : null), [item]);
  const [form, setForm] = useState<ShaperRuleRequest>({ ...emptyShaperRule });
  const set = (k: keyof ShaperRuleRequest, v: any) => setForm((p) => ({ ...p, [k]: v }));

  useEffect(() => { if (open) setForm(initial ? { ...initial, direction: initial.direction ?? 'both' } : { ...emptyShaperRule }); }, [open, initial]);
  const asForm = (): ShaperRuleForm => ({
    description: form.description ?? '', sequence: form.sequence ?? 1, interface: form.interface ?? '', protocol: form.protocol ?? 'any',
    source: form.source ?? '', destination: form.destination ?? '', target_pipe: form.target_pipe ?? '', target_queue: form.target_queue ?? '',
    enabled: form.enabled ?? true, direction: initial?.direction === null ? null : ((form.direction || 'both') as ShaperDirection),
  });
  const changes = initial ? shaperRuleChanges(initial, asForm()) : null;
  // A protocol the form does not offer (igmp, tcp_ack) keeps its own entry, or the box is empty.
  const protocols = ['tcp', 'udp', 'icmp'];
  if (form.protocol && form.protocol !== 'any' && !protocols.includes(form.protocol)) protocols.push(form.protocol);
  // An edit shows Direction when the row carries one (the read gives it since 2ea274694).
  const showDirection = !isEdit || initial?.direction != null;

  // One choice list: "pipe:<uuid>" or "queue:<uuid>".
  const targets = [
    ...shaperOptions(pipes).map((o) => ({ value: `pipe:${o.value}`, label: t('GatewayResourceDialogs.options.targetPipe', { name: o.label }) })),
    ...shaperOptions(queues).map((o) => ({ value: `queue:${o.value}`, label: t('GatewayResourceDialogs.options.targetQueue', { name: o.label }) })),
  ];
  const target = form.target_queue ? `queue:${form.target_queue}` : form.target_pipe ? `pipe:${form.target_pipe}` : '';
  const chooseTarget = (value: string) => {
    const [kind, ...rest] = value.split(':');
    const id = rest.join(':');
    setForm((p) => ({ ...p, target_pipe: kind === 'pipe' ? id : '', target_queue: kind === 'queue' ? id : '' }));
  };

  const mutation = useWriteMutation(
    gatewayId,
    () => initial
      ? gatewayApi.updateShaperRule(gatewayId, rowWriteId(item)!, changes!)
      : gatewayApi.createShaperRule(gatewayId, { ...form, interface: (form.interface || '').trim() }),
    ['shaper-rules'],
    isEdit ? t('GatewayResourceDialogs.shaperRule.updated') : t('GatewayResourceDialogs.shaperRule.created'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{isEdit ? t('GatewayResourceDialogs.shaperRule.titleEdit') : t('GatewayResourceDialogs.shaperRule.title')}</DialogTitle>
          <DialogDescription>{sentences(isEdit ? t('GatewayResourceDialogs.shaperRule.descriptionEdit') : t('GatewayResourceDialogs.shaperRule.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div>
            <Label>{t('GatewayResourceDialogs.fields.shaperTarget')}<RequiredMark /></Label>
            <Select value={target} onValueChange={chooseTarget}>
              <SelectTrigger aria-required="true" aria-label={t('GatewayResourceDialogs.fields.shaperTarget')}>
                <SelectValue placeholder={t('GatewayResourceDialogs.placeholders.chooseTarget')} />
              </SelectTrigger>
              <SelectContent>
                {targets.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
          <div><Label>{t('GatewayResourceDialogs.fields.description')}</Label><Input aria-label={t('GatewayResourceDialogs.fields.description')} value={form.description || ''} onChange={(e) => set('description', e.target.value)} /></div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.interface')}<RequiredMark /></Label><Input required verbatim aria-label={t('GatewayResourceDialogs.fields.interface')} placeholder="wan" value={form.interface || ''} onChange={(e) => set('interface', e.target.value)} /></div>
            <div>
              <Label>{t('GatewayResourceDialogs.fields.protocol')}</Label>
              <Select value={form.protocol || 'any'} onValueChange={(v) => set('protocol', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.protocol')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="any">{t('GatewayResourceDialogs.options.any')}</SelectItem>
                  {protocols.map((p) => <SelectItem key={p} value={p}>{p.toUpperCase()}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><Label>{t('GatewayResourceDialogs.fields.source')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.source')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.source || ''} onChange={(e) => set('source', e.target.value)} /></div>
            <div><Label>{t('GatewayResourceDialogs.fields.destination')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.destination')} placeholder={t('GatewayResourceDialogs.placeholders.any')} value={form.destination || ''} onChange={(e) => set('destination', e.target.value)} /></div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            {showDirection && <div>
              <Label>{t('GatewayResourceDialogs.fields.direction')}</Label>
              <Select value={form.direction || 'both'} onValueChange={(v) => set('direction', v)}>
                <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.direction')}><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="both">{t('GatewayResourceDialogs.options.both')}</SelectItem>
                  <SelectItem value="in">{t('GatewayResourceDialogs.options.in')}</SelectItem>
                  <SelectItem value="out">{t('GatewayResourceDialogs.options.out')}</SelectItem>
                </SelectContent>
              </Select>
            </div>}
            <div><Label>{t('GatewayResourceDialogs.fields.sequence')}</Label><IntegerInput aria-label={t('GatewayResourceDialogs.fields.sequence')} min={1} max={999999} value={form.sequence ?? 1} onValueChange={(n) => set('sequence', n)} /></div>
          </div>
          {isEdit && <EnabledSwitch id={enabledId} checked={form.enabled ?? true} onChange={(v) => set('enabled', v)} label={t('GatewayResourceDialogs.fields.ruleEnabled')} />}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || !target || !(form.interface || '').trim() || (isEdit && !changes)}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {isEdit ? t('GatewayResourceDialogs.actions.saving') : t('GatewayResourceDialogs.actions.creating')}</> : isEdit ? t('GatewayResourceDialogs.actions.update') : t('GatewayResourceDialogs.actions.create')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// ═══════════════════════════════════════════════════════════════════════
// 14. IDS Settings · Edit
// ═══════════════════════════════════════════════════════════════════════

export function IDSSettingsFormDialog({
  open,
  onOpenChange,
  gatewayId,
  currentSettings,
}: BaseDialogProps & { currentSettings: any }) {
  const { t } = useTranslation('firewall');
  const [form, setForm] = useState({
    enabled: false,
    ips_mode: false,
    pattern_matcher: 'default' as string,
    interfaces: '',
  });
  const set = (k: string, v: any) => setForm((p) => ({ ...p, [k]: v }));
  // Update writes every field, so it waits for the gateway's settings rather than writing the form's defaults.
  const settingsKnown = !!currentSettings && typeof currentSettings === 'object' && Object.keys(currentSettings).length > 0;

  useEffect(() => {
    if (currentSettings && open) {
      setForm({
        enabled: flagOn(currentSettings.enabled),
        ips_mode: currentSettings.ips_mode ?? false,
        pattern_matcher: idsMatcher(currentSettings.pattern_matcher),
        interfaces: Array.isArray(currentSettings.interfaces)
          ? currentSettings.interfaces.join(', ')
          : currentSettings.interfaces || '',
      });
    }
  }, [currentSettings, open]);

  const mutation = useWriteMutation(
    gatewayId,
    () => gatewayApi.updateIDSSettings(gatewayId, {
      enabled: form.enabled,
      ips_mode: form.ips_mode,
      settings: { pattern_matcher: form.pattern_matcher },
      interfaces: form.interfaces.split(',').map((s) => s.trim()).filter(Boolean),
    }),
    // Switching it on or off here starts or stops the service: the badge beside the title kept the old state.
    ['ids-settings', 'ids-status'],
    t('GatewayResourceDialogs.ids.updated'),
    () => onOpenChange(false),
  );

  return (
    <Dialog open={open} onOpenChange={(o) => { if (!mutation.isPending) onOpenChange(o); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t('GatewayResourceDialogs.ids.title')}</DialogTitle>
          <DialogDescription>{sentences(t('GatewayResourceDialogs.ids.description'), t('GatewayResourceDialogs.writesNow'))}</DialogDescription>
        </DialogHeader>
        <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (settingsKnown) mutation.mutate(); }}>
        <div className="space-y-3 py-2">
          <div className="flex items-center justify-between">
            <Label>{t('GatewayResourceDialogs.fields.idsEnabled')}</Label>
            <Button type="button" variant={form.enabled ? 'default' : 'outline'} size="sm" aria-label={t('GatewayResourceDialogs.fields.idsEnabled')} aria-pressed={!!form.enabled} onClick={() => set('enabled', !form.enabled)}>
              {form.enabled ? t('GatewayResourceDialogs.options.yes') : t('GatewayResourceDialogs.options.no')}
            </Button>
          </div>
          <div className="flex items-center justify-between">
            <Label>{t('GatewayResourceDialogs.fields.ipsMode')}</Label>
            <Button type="button" variant={form.ips_mode ? 'destructive' : 'outline'} size="sm" aria-label={t('GatewayResourceDialogs.fields.ipsMode')} aria-pressed={!!form.ips_mode} onClick={() => set('ips_mode', !form.ips_mode)}>
              {form.ips_mode ? t('GatewayResourceDialogs.options.active') : t('GatewayResourceDialogs.options.alertOnly')}
            </Button>
          </div>
          <div>
            <Label>{t('GatewayResourceDialogs.fields.patternMatcher')}</Label>
            <Select value={form.pattern_matcher} onValueChange={(v) => set('pattern_matcher', v)}>
              <SelectTrigger aria-label={t('GatewayResourceDialogs.fields.patternMatcher')}><SelectValue /></SelectTrigger>
              <SelectContent>
                {IDS_MATCHERS.map((m) => (
                  <SelectItem key={m} value={m}>{t(`GatewayResourceDialogs.options.matcher.${m}`)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div><Label>{t('GatewayResourceDialogs.fields.interfacesCsv')}</Label><Input verbatim aria-label={t('GatewayResourceDialogs.fields.interfacesCsv')} placeholder="lan, wan" value={form.interfaces} onChange={(e) => set('interfaces', e.target.value)} /></div>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>{t('GatewayResourceDialogs.actions.cancel')}</Button>
          <Button type="submit" disabled={mutation.isPending || !settingsKnown}>
            {mutation.isPending ? <><Loader2 className="h-4 w-4 animate-spin mr-1" /> {t('GatewayResourceDialogs.actions.saving')}</> : t('GatewayResourceDialogs.actions.update')}
          </Button>
        </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
