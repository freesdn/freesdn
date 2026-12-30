// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { ArrowUpToLine, Power, Trash2 } from 'lucide-react';
import { hypervisorApi } from '@/lib/api';
import type { FirewallReviewIntent, FirewallTarget, FirewallRuleSettings } from '@/lib/api/hypervisor';
import { useUIStore } from '@/stores';
import { useMayOperate } from '../useMayOperate';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { PendingChangesDrawer } from '@/components/gateways/PendingChangesDrawer';
import { FirewallOperationDialog } from './dialogs/FirewallOperationDialog';
import { TableScroller } from '@/components/ui/table';
import { NativeSelect } from '@/components/ui/native-select';
import { Checkbox } from '@/components/ui/checkbox';

type Props = { controllerId: string; controllerName?: string; nodes?: { node: string }[]; guest?: { node: string; vm_type: string; vmid: number } };
export function FirewallPanel({ controllerId, controllerName, nodes = [], guest }: Props) {
  const { t } = useTranslation('hypervisor');
  const mayOperate = useMayOperate();
  const readOnly = useUIStore((s) => s.readOnlyMode);
  const client = useQueryClient();
  const [scopeNode, setScopeNode] = useState('');
  const [intent, setIntent] = useState<{ controllerId: string; value: FirewallReviewIntent } | null>(null);
  const [trackedController, setTrackedController] = useState<string | null>(null);
  const [rule, setRule] = useState<FirewallRuleSettings>({ action: 'ACCEPT', type: 'in', enable: false });
  const invalidGuest = !!guest && guest.vm_type !== 'qemu' && guest.vm_type !== 'lxc';
  const target: FirewallTarget = guest
    ? { scope: 'guest', node: guest.node, vm_type: guest.vm_type as 'qemu' | 'lxc', vmid: guest.vmid }
    : scopeNode ? { scope: 'node', node: scopeNode } : { scope: 'cluster' };
  const query = useQuery({ queryKey: ['hypervisor', 'reviewed-firewall', controllerId, target], enabled: !!controllerId && !invalidGuest,
    queryFn: () => target.scope === 'guest'
      ? hypervisorApi.getGuestFirewallRules(controllerId, target.node!, target.vm_type!, target.vmid!)
      : target.scope === 'node' ? hypervisorApi.getNodeFirewallRules(controllerId, target.node!) : hypervisorApi.getClusterFirewallRules(controllerId),
  });
  const rules: { pos: number; type: string; action: string; enable: boolean | number; source?: string; dest?: string; sport?: string; dport?: string; proto?: string; macro?: string; iface?: string; log?: string; comment?: string }[] = query.data?.data ?? [];
  const select = (value: Omit<FirewallReviewIntent, 'target'>) => setIntent({ controllerId, value: { target, ...value } });
  const blocked = readOnly || !mayOperate || invalidGuest || query.isLoading || query.isError;
  // The guest drawer stays narrow on a wide screen, where worded row buttons covered the rule they belong to.
  // Elsewhere the words need a very wide screen too: beside them the pinned column hid the destination port.
  const rowIcon = guest ? 'h-3 w-3' : 'h-3 w-3 min-[144rem]:mr-1';
  const rowName = (name: string, pos: number) => ({ 'aria-label': t('HypervisorPage.rowAction', { action: name, name: t('FirewallOps.ruleNumber', { pos }) }), title: name });
  const rowText = (name: string) => (guest ? null : <span className="hidden min-[144rem]:inline">{name}</span>);
  return <div className="space-y-4">
    <p className="text-sm text-muted-foreground">{t('FirewallOps.warning')}</p>
    {readOnly && <p role="alert">{t('DeleteGuestDialog.readOnly')}</p>}
    {!guest && <label className="flex gap-3 items-center">{t('FirewallOps.scope')}<NativeSelect className="w-auto" value={scopeNode} onChange={(e) => setScopeNode(e.target.value)}>
      <option value="">{t('FirewallOps.cluster')}</option>{nodes.map((n) => <option key={n.node} value={n.node}>{n.node}</option>)}
    </NativeSelect></label>}
    <div className="flex flex-wrap gap-2">
      <Button variant="outline" disabled={invalidGuest} onClick={() => void query.refetch()}>{t('FirewallOps.refresh')}</Button>
      <Button variant="outline" onClick={() => setTrackedController(controllerId)}>{t('FirewallOps.pending')}</Button>
      <Button variant="outline" disabled={blocked} onClick={() => select({ action: 'options', options: { enable: true } })}>{t('FirewallOps.enable')}</Button>
      <Button variant="outline" disabled={blocked} onClick={() => select({ action: 'options', options: { enable: false } })}>{t('FirewallOps.disable')}</Button>
    </div>
    <div className="grid gap-2 sm:grid-cols-3">
      <label>{t('HypervisorPage.firewall.action')}<NativeSelect className="block" value={rule.action} onChange={(e) => setRule({ ...rule, action: e.target.value })}>{['ACCEPT', 'DROP', 'REJECT'].map((v) => <option key={v}>{v}</option>)}</NativeSelect></label>
      <label>{t('HypervisorPage.firewallDialog.direction')}<NativeSelect className="block" value={rule.type ?? 'in'} onChange={(e) => setRule({ ...rule, type: e.target.value as 'in' | 'out' })}><option value="in">{t('HypervisorPage.firewallDialog.inbound')}</option><option value="out">{t('HypervisorPage.firewallDialog.outbound')}</option></NativeSelect></label>
      <label className="flex gap-2 items-center"><Checkbox checked={rule.enable ?? false} onCheckedChange={(v) => setRule({ ...rule, enable: v === true })} />{t('HypervisorPage.backup.enabled')}</label>
      {(['source', 'dest', 'dport', 'proto', 'comment'] as const).map((key) => <label key={key}>{t(`FirewallOps.fields.${key}`)}<Input value={rule[key] ?? ''} onChange={(e) => setRule({ ...rule, [key]: e.target.value || null })} /></label>)}
      <Button disabled={blocked} onClick={() => select({ action: 'create', rule })}>{t('FirewallOps.add')}</Button>
    </div>
    {query.isLoading && <p role="status">{t('FirewallOps.loading')}</p>}
    {(query.isError || invalidGuest) && <p role="alert" className="text-destructive">{t('HypervisorPage.firewall.loadError')}</p>}
    {!invalidGuest && !query.isLoading && !query.isError && rules.length === 0 && <p>{t('HypervisorPage.firewall.emptyTitle')}</p>}
    {!invalidGuest && !query.isError && <TableScroller><table className="ui-table w-full text-sm [&_td]:px-3 [&_td]:py-2 [&_td]:align-middle [&_th]:px-3 [&_th]:py-2 [&_th]:whitespace-nowrap [&_th]:text-left [&_th]:font-medium [&_th]:text-muted-foreground"><thead><tr>
      <th>#</th><th>{t('HypervisorPage.firewallDialog.direction')}</th><th>{t('HypervisorPage.firewall.action')}</th><th>{t('FirewallOps.fields.macro')}</th><th>{t('FirewallOps.fields.proto')}</th><th>{t('FirewallOps.fields.source')}</th><th>{t('FirewallOps.fields.sport')}</th><th>{t('FirewallOps.fields.dest')}</th><th>{t('FirewallOps.fields.dport')}</th><th>{t('FirewallOps.fields.iface')}</th><th>{t('FirewallOps.fields.log')}</th><th>{t('HypervisorPage.backup.enabled')}</th><th>{t('FirewallOps.fields.comment')}</th><th>{t('FirewallOps.actions')}</th>
    </tr></thead><tbody>{rules.map((row) => <tr key={row.pos} className="border-t">
      <td>{row.pos}</td><td className="whitespace-nowrap">{row.type === 'in' ? t('HypervisorPage.firewallDialog.inbound') : row.type === 'out' ? t('HypervisorPage.firewallDialog.outbound') : row.type}</td><td>{row.action}</td><td>{row.macro || '-'}</td><td>{row.proto || '-'}</td><td>{row.source || '-'}</td><td>{row.sport || '-'}</td><td>{row.dest || '-'}</td><td>{row.dport || '-'}</td><td>{row.iface || '-'}</td><td>{row.log || '-'}</td><td>{row.enable === true || row.enable === 1 ? t('HypervisorPage.common.yes') : t('HypervisorPage.common.no')}</td><td className="min-w-48">{row.comment || '-'}</td>
      <td><div className="flex gap-1">
        {(row.type === 'in' || row.type === 'out') && <Button size="sm" variant="outline" {...rowName(t('FirewallOps.toggle'), row.pos)} disabled={blocked} onClick={() => select({ action: 'update', pos: row.pos, rule: { action: row.action, type: row.type as 'in' | 'out', enable: !(row.enable === true || row.enable === 1) } })}><Power className={rowIcon} />{rowText(t('FirewallOps.toggle'))}</Button>}
        {row.pos > 0 && <Button size="sm" variant="outline" {...rowName(t('FirewallOps.first'), row.pos)} disabled={blocked} onClick={() => select({ action: 'move', pos: row.pos, moveto: 0 })}><ArrowUpToLine className={rowIcon} />{rowText(t('FirewallOps.first'))}</Button>}
        <Button size="sm" variant="destructive" {...rowName(t('FirewallOps.delete'), row.pos)} disabled={blocked} onClick={() => select({ action: 'delete', pos: row.pos })}><Trash2 className={rowIcon} />{rowText(t('FirewallOps.delete'))}</Button></div></td>
    </tr>)}</tbody></table></TableScroller>}
    {intent && <FirewallOperationDialog controllerId={controllerId} originControllerId={intent.controllerId} currentTarget={target} intent={intent.value} onClose={() => setIntent(null)} onTracked={() => {
      setTrackedController(intent.controllerId); setIntent(null); void client.invalidateQueries({ queryKey: ['hypervisor', 'reviewed-firewall'] });
    }} />}
    {trackedController && <PendingChangesDrawer open onOpenChange={(open) => { if (!open) setTrackedController(null); }} vendor="proxmox" gatewayId={trackedController} gatewayName={controllerName || t('HypervisorPage.header.title')} onApplied={() => void query.refetch()} />}
  </div>;
}
