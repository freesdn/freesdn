// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OpenWrt Gateway Tab
 * ====================
 *
 * Single consolidated tab rendered when ``gw.vendor === 'openwrt'``.
 * Wraps the 6 read endpoints (device-info / interfaces / firewall-rules /
 * port-forwards / dhcp-leases / arp-table) into an internal sub-tab
 * navigation so the operator gets the full surface without leaving
 * the gateway detail page.
 *
 * Writes will land in a follow-up commit, the backend adapter has
 * full CRUD but each write endpoint needs its own staged-change
 * registration in the apply pipeline (same pattern as MikroTik /
 * OPNsense / pfSense).
 */
import { isOpenWrtAuthError } from './openWrtAuthError';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Cpu, Network, ShieldCheck, ArrowLeftRight, Wifi, MemoryStick,
  RefreshCw, Server, AlertTriangle,
  Plus, Trash2, BookmarkPlus, ListChecks, Route, Shuffle,
  Loader2,
} from 'lucide-react';
import { openwrtApi } from '@/lib/api/openwrt';
import { gatewayApi } from '@/lib/api/gateway';
import { GatewayAliasesTab } from '../gateway-tabs/GatewayAliasesTab';
import { AliasFormDialog, DeleteResourceDialog, SourceNATFormDialog, StaticRouteFormDialog } from '../GatewayResourceDialogs';
import { OpenWrtSourceNat, OpenWrtStaticRoutes } from './OpenWrtNatRoutes';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { CheckedInput } from '@/components/ui/checked-input';
import { netProblem } from '@/lib/netInput';
import { Label } from '@/components/ui/label';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle, DialogDescription } from '@/components/ui/dialog';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/hooks';
import { cn, isBlank, trimFormText } from '@/lib/utils';
import { getApiErrorMessage } from '@/lib/api/errors';
import { ErrorState } from '@/components/ui/empty-state';
import { formatDateTime } from '@/lib/formatLocale';
import { leaseEndsAt, leaseRowExpiry } from './leaseExpiry';
import { openWrtRouteName, openWrtSnatName } from '../gateway-tabs/gatewayRowNames';
import { YesNoIcon } from '../gateway-tabs/YesNoIcon';
import { useRowButtonName } from '../rowButtonName';
import { familyText, otherConditions, protocolText, ruleSide, uciText } from './ruleMatch';
import { FORWARD_PROTOCOLS, RULE_PROTOCOLS, RULE_TARGETS, knownZones, protocolTakesPort, withoutEmpty } from './ruleOptions';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ClosedTabPanels, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { formatSpan } from '@/lib/duration';
import { formatBytes as formatByteSize } from '@/lib/bytes';
import { formatDecimal, formatPercent } from '@/lib/number';

import { pollUntilFinal } from '@/lib/api/liveRead';
type SubTab =
  | 'overview'
  | 'interfaces'
  | 'firewall'
  | 'port-forwards'
  | 'source-nat'
  | 'routes'
  | 'dhcp'
  | 'dhcp-static'
  | 'aliases'
  | 'arp';

const SUB_TABS: { key: SubTab; labelKey: string; icon: typeof Cpu }[] = [
  { key: 'overview', labelKey: 'tabs.overview', icon: Cpu },
  { key: 'interfaces', labelKey: 'tabs.interfaces', icon: Network },
  { key: 'firewall', labelKey: 'tabs.firewall', icon: ShieldCheck },
  { key: 'port-forwards', labelKey: 'tabs.portForwards', icon: ArrowLeftRight },
  { key: 'source-nat', labelKey: 'tabs.sourceNat', icon: Shuffle },
  { key: 'routes', labelKey: 'tabs.routes', icon: Route },
  { key: 'dhcp', labelKey: 'tabs.dhcpLeases', icon: Wifi },
  { key: 'dhcp-static', labelKey: 'tabs.dhcpStatic', icon: BookmarkPlus },
  { key: 'aliases', labelKey: 'tabs.aliases', icon: ListChecks },
  { key: 'arp', labelKey: 'tabs.arp', icon: MemoryStick },
];

function formatUptime(seconds?: number): string {
  if (!seconds) return '-';
  return formatSpan(seconds, { parts: 3 });
}

function formatBytes(b?: number): string {
  if (!b) return '-';
  return formatByteSize(b, { base: 1000, fixed: true });
}

type RuleDraft = { name: string; src: string; dest: string; target: string; proto: string; dest_port: string };
type PfDraft = { name: string; src: string; proto: string; src_dport: string; dest_ip: string; dest_port: string };
type HostDraft = { hostname: string; mac_address: string; ip_address: string };

const EMPTY_RULE: RuleDraft = { name: '', src: 'wan', dest: '', target: 'ACCEPT', proto: 'tcp', dest_port: '' };
const EMPTY_PF: PfDraft = { name: '', src: 'wan', proto: 'tcp', src_dport: '', dest_ip: '', dest_port: '' };
const EMPTY_HOST: HostDraft = { hostname: '', mac_address: '', ip_address: '' };

export function OpenWrtTab({ controllerId }: { controllerId: string }) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a rule, port forward or static host (adapter_openwrt_firewall.py, adapter_openwrt_dhcp.py).
  const mayWrite = useMayWrite('firewall:write');
  // The sub-tab lives in the address (?sub=), like the MikroTik and pfSense tabs: a reload, Back or a shared link
  // keeps the list being read. Until 2026-12-08 it was component state and every reload returned to Overview.
  const [searchParams, setSearchParams] = useSearchParams();
  const subParam = searchParams.get('sub');
  const sub: SubTab = SUB_TABS.some((s) => s.key === subParam) ? (subParam as SubTab) : 'overview';
  const setSub = (next: SubTab) =>
    setSearchParams((prev) => {
      const params = new URLSearchParams(prev);
      if (next === 'overview') params.delete('sub');
      else params.set('sub', next);
      return params;
    }, { replace: true });
  const { toast } = useToast();
  const confirm = useConfirm();
  const named = useRowButtonName();
  const qc = useQueryClient();

  // Write dialogs, keep the "draft" close to the dialog open state so a
  // canceled create doesn't leak typed values into the next open.
  const [ruleDialog, setRuleDialog] = useState<RuleDraft | null>(null);
  const [pfDialog, setPfDialog] = useState<PfDraft | null>(null);
  const [hostDialog, setHostDialog] = useState<HostDraft | null>(null);
  // Aliases (fw4 address sets) go through the shared gateway alias endpoints and dialogs.
  const [aliasDialog, setAliasDialog] = useState<{ open: boolean; item: Record<string, unknown> | null }>({ open: false, item: null });
  const [aliasDelete, setAliasDelete] = useState<{ name: string; vid: string } | null>(null);
  // Source NAT and static routes, also through the shared gateway endpoints and dialogs.
  const [snatDialog, setSnatDialog] = useState<{ open: boolean; item: Record<string, unknown> | null }>({ open: false, item: null });
  const [snatDelete, setSnatDelete] = useState<{ name: string; vid: string } | null>(null);
  const [routeDialog, setRouteDialog] = useState<{ open: boolean; item: Record<string, unknown> | null }>({ open: false, item: null });
  const [routeDelete, setRouteDelete] = useState<{ name: string; vid: string } | null>(null);

  // A delete here is only staged: nothing reaches the router until it is
  // applied from Pending Changes. The dialog says so, so a staged delete is
  // not mistaken for one that already took effect.
  const confirmStagedDelete = (title: string, name: string) =>
    confirm({
      title,
      description: t('OpenWrtTab.confirmStaged.body'),
      items: name ? [name] : undefined,
      confirmLabel: t('OpenWrtTab.confirmStaged.action'),
      destructive: true,
    });

  const stagedToast = (msg: string) =>
    toast({
      title: t('OpenWrtTab.toasts.staged.title'),
      description: t('OpenWrtTab.toasts.staged.description', { msg }),
    });

  const stageRule = useMutation({
    mutationFn: (input: {
      op: 'create' | 'delete';
      payload: Record<string, unknown>;
      targetId?: string;
    }) =>
      openwrtApi.stageFirewallRule(
        controllerId, input.op, input.payload, input.targetId,
      ),
    onSuccess: (_, vars) => {
      stagedToast(vars.op === 'delete' ? t('OpenWrtTab.staged.deleteRule') : t('OpenWrtTab.staged.newRule'));
      qc.invalidateQueries({ queryKey: ['openwrt-firewall', controllerId] });
      // Bump the pending-changes badge that lives in GatewayDetailPage.
      qc.invalidateQueries({ queryKey: ['pending-changes', 'openwrt', controllerId] });
    },
    onError: (err: any) =>
      toast({
        title: t('OpenWrtTab.toasts.stageFailed.title'),
        description: getApiErrorMessage(err, t('OpenWrtTab.toasts.stageFailed.unknown')),
        variant: 'destructive',
      }),
  });

  const stagePf = useMutation({
    mutationFn: (input: {
      op: 'create' | 'delete';
      payload: Record<string, unknown>;
      targetId?: string;
    }) =>
      openwrtApi.stagePortForward(
        controllerId, input.op, input.payload, input.targetId,
      ),
    onSuccess: (_, vars) => {
      stagedToast(vars.op === 'delete' ? t('OpenWrtTab.staged.deletePortForward') : t('OpenWrtTab.staged.newPortForward'));
      qc.invalidateQueries({ queryKey: ['openwrt-port-forwards', controllerId] });
      qc.invalidateQueries({ queryKey: ['pending-changes', 'openwrt', controllerId] });
    },
    onError: (err: any) =>
      toast({
        title: t('OpenWrtTab.toasts.stageFailed.title'),
        description: getApiErrorMessage(err, t('OpenWrtTab.toasts.stageFailed.unknown')),
        variant: 'destructive',
      }),
  });

  const stageHost = useMutation({
    mutationFn: (input: {
      op: 'create' | 'delete';
      payload: Record<string, unknown>;
      targetId?: string;
    }) =>
      openwrtApi.stageDhcpStaticHost(
        controllerId, input.op, input.payload, input.targetId,
      ),
    onSuccess: (_, vars) => {
      stagedToast(vars.op === 'delete' ? t('OpenWrtTab.staged.deleteStaticHost') : t('OpenWrtTab.staged.newStaticHost'));
      qc.invalidateQueries({ queryKey: ['openwrt-dhcp-static', controllerId] });
      qc.invalidateQueries({ queryKey: ['pending-changes', 'openwrt', controllerId] });
    },
    onError: (err: any) =>
      toast({
        title: t('OpenWrtTab.toasts.stageFailed.title'),
        description: getApiErrorMessage(err, t('OpenWrtTab.toasts.stageFailed.unknown')),
        variant: 'destructive',
      }),
  });

  const deviceInfoQ = useQuery({
    queryKey: ['openwrt-device-info', controllerId],
    queryFn: () => openwrtApi.getDeviceInfo(controllerId),
    refetchInterval: pollUntilFinal(30_000),
    staleTime: 10_000,
  });
  const interfacesQ = useQuery({
    queryKey: ['openwrt-interfaces', controllerId],
    queryFn: () => openwrtApi.listInterfaces(controllerId),
    refetchInterval: pollUntilFinal(30_000),
    // The routes sub-tab offers the logical interfaces in its route dialog.
    enabled: sub === 'overview' || sub === 'interfaces' || sub === 'routes',
  });
  // Logical network names (lan, wan), not devices (br-lan, eth1): a netifd route names its network.
  const routeInterfaces = useMemo(
    () => ((interfacesQ.data?.data?.items ?? []) as Array<{ name?: unknown }>)
      .map((i) => (typeof i.name === 'string' ? i.name : ''))
      .filter(Boolean),
    [interfacesQ.data],
  );
  const firewallQ = useQuery({
    queryKey: ['openwrt-firewall', controllerId],
    queryFn: () => openwrtApi.listFirewallRules(controllerId),
    enabled: sub === 'firewall',
  });
  const pfQ = useQuery({
    queryKey: ['openwrt-port-forwards', controllerId],
    queryFn: () => openwrtApi.listPortForwards(controllerId),
    enabled: sub === 'port-forwards',
  });
  const dhcpQ = useQuery({
    queryKey: ['openwrt-dhcp', controllerId],
    queryFn: () => openwrtApi.listDhcpLeases(controllerId),
    refetchInterval: pollUntilFinal(30_000),
    enabled: sub === 'dhcp',
  });
  const arpQ = useQuery({
    queryKey: ['openwrt-arp', controllerId],
    queryFn: () => openwrtApi.listArpTable(controllerId),
    refetchInterval: pollUntilFinal(30_000),
    enabled: sub === 'arp',
  });
  const dhcpStaticQ = useQuery({
    queryKey: ['openwrt-dhcp-static', controllerId],
    queryFn: () => openwrtApi.listDhcpStaticMappings(controllerId),
    enabled: sub === 'dhcp-static',
  });
  const aliasesQ = useQuery({
    queryKey: ['gateways', controllerId, 'aliases'],
    queryFn: () => gatewayApi.getAliases(controllerId),
    enabled: sub === 'aliases',
  });
  const natQ = useQuery({
    queryKey: ['gateways', controllerId, 'nat-rules'],
    queryFn: () => gatewayApi.getNATRules(controllerId),
    enabled: sub === 'source-nat',
  });
  const routesQ = useQuery({
    queryKey: ['gateways', controllerId, 'static-routes'],
    queryFn: () => gatewayApi.getStaticRoutes(controllerId),
    enabled: sub === 'routes',
  });

  // A read that failed says so, with "Try again", instead of an empty list and a count of 0 (until 2026-12-08 a
  // refused or unreachable router read as "no rules", "no leases").
  const readFailed = (q: { error: unknown; refetch: () => unknown }) => (
    <ErrorState variant="compact" error={q.error} onRetry={() => void q.refetch()} className="p-4" />
  );

  const info = deviceInfoQ.data?.data?.info;
  const memTotal = info?.memory?.total;
  const memAvail = info?.memory?.available;
  const memUsedPct = memTotal && memAvail
    ? Math.round(((memTotal - memAvail) / memTotal) * 100)
    : null;

  // ── Sub-tab content renderers ────────────────────────────────────

  const expiryText = (lease: Record<string, unknown>): string => {
    const e = leaseRowExpiry(lease);
    if (e.kind === 'unlimited') return t('OpenWrtTab.dhcp.expiry.unlimited');
    if (e.kind === 'expired') return t('OpenWrtTab.dhcp.expiry.expired');
    if (e.kind === 'in') return t('OpenWrtTab.dhcp.expiry.in', { span: formatSpan(e.seconds) });
    if (e.kind === 'at') return formatDateTime(e.date);
    return '-';
  };

  const overview = (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Server className="h-4 w-4 text-primary" /> {t('OpenWrtTab.overview.system')}
          </CardTitle>
        </CardHeader>
        <CardContent noOffset className="px-4 pb-3 space-y-1.5 text-sm">
          <Row label={t('OpenWrtTab.overview.hostname')} value={info?.hostname} mono />
          <Row label={t('OpenWrtTab.overview.model')} value={info?.model} />
          <Row label={t('OpenWrtTab.overview.openwrtVersion')} value={info?.version} mono />
          <Row label={t('OpenWrtTab.overview.kernel')} value={info?.kernel} mono />
          <Row label={t('OpenWrtTab.overview.uptime')} value={formatUptime(info?.uptime)} />
          <Row label={t('OpenWrtTab.overview.load')} value={info?.load?.map(l => formatDecimal(l, 2)).join(' / ')} mono />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <MemoryStick className="h-4 w-4 text-primary" /> {t('OpenWrtTab.overview.memory')}
          </CardTitle>
        </CardHeader>
        <CardContent noOffset className="px-4 pb-3 space-y-1.5 text-sm">
          <Row label={t('OpenWrtTab.overview.total')} value={formatBytes(memTotal)} />
          <Row label={t('OpenWrtTab.overview.available')} value={formatBytes(memAvail)} />
          <Row label={t('OpenWrtTab.overview.cached')} value={formatBytes(info?.memory?.cached)} />
          <Row label={t('OpenWrtTab.overview.buffered')} value={formatBytes(info?.memory?.buffered)} />
          {memUsedPct !== null && (
            <div className="pt-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-muted-foreground">{t('OpenWrtTab.overview.used')}</span>
                <span className="font-mono">{formatPercent(memUsedPct)}</span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-muted mt-1 overflow-hidden">
                <div className={cn(
                  'h-full rounded-full transition-all',
                  memUsedPct > 90 ? 'bg-destructive'
                    : memUsedPct > 70 ? 'bg-warning'
                    : 'bg-primary',
                )}
                style={{ width: `${memUsedPct}%` }} />
              </div>
            </div>
          )}
        </CardContent>
      </Card>
      <Card className="md:col-span-2">
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Network className="h-4 w-4 text-primary" /> {t('OpenWrtTab.interfaces.title')}
            <span className="text-xs text-muted-foreground ml-1">
              {interfacesQ.data && t('OpenWrtTab.interfaces.count', { count: interfacesQ.data?.data?.items?.length ?? 0, n: interfacesQ.data?.data?.items?.length ?? 0 })}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent noOffset className="px-4 pb-3">
          {interfacesQ.isError ? readFailed(interfacesQ) : <InterfaceTable items={interfacesQ.data?.data?.items} isLoading={interfacesQ.isLoading} />}
        </CardContent>
      </Card>
    </div>
  );

  const stateWords = [t('common:statusValues.enabled'), t('common:statusValues.disabled')] as const;
  const matchWords = {
    thisRouter: t('OpenWrtTab.firewall.thisRouter'),
    port: (port: string) => t('OpenWrtTab.firewall.port', { port }),
  };

  const firewall = (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-3">
        <CardTitle className="text-sm flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-primary" /> {t('OpenWrtTab.firewall.title')}
          <span className="text-xs text-muted-foreground ml-1">
            {firewallQ.data && t('OpenWrtTab.firewall.count', { count: firewallQ.data?.data?.items?.length ?? 0, n: firewallQ.data?.data?.items?.length ?? 0 })}
          </span>
        </CardTitle>
        <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => setRuleDialog({ ...EMPTY_RULE })}>
          <Plus className="h-3.5 w-3.5 mr-1" /> {t('OpenWrtTab.firewall.newRule')}
        </Button>
      </CardHeader>
      <CardContent noOffset className="px-0 pb-0">
        {firewallQ.isError ? readFailed(firewallQ) : firewallQ.isLoading ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.common.loading')}</div>
        ) : (firewallQ.data?.data?.items?.length ?? 0) === 0 ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.firewall.empty')}</div>
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead className="bg-muted/30 border-b">
              <tr className="text-left">
                <Th>{t('OpenWrtTab.firewall.col.name')}</Th><Th>{t('OpenWrtTab.firewall.col.srcDest')}</Th><Th>{t('OpenWrtTab.firewall.col.target')}</Th><Th>{t('OpenWrtTab.firewall.col.proto')}</Th><Th>{t('OpenWrtTab.firewall.col.status')}</Th><Th></Th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {(firewallQ.data?.data?.items || []).map((r, i) => (
                <tr key={i} className="hover:bg-muted/30">
                  <Td><span className="font-mono text-xs">{r.name || r.uci_name || '-'}</span></Td>
                  <Td>
                    <span className="text-xs">{ruleSide(r.src, r.src_ip, r.src_port, matchWords)} → {ruleSide(r.dest, r.dest_ip, r.dest_port, matchWords)}</span>
                    {otherConditions(r) && <span className="block text-xs font-mono text-muted-foreground break-words">{otherConditions(r)}</span>}
                  </Td>
                  <Td><Badge variant={r.target === 'ACCEPT' ? 'success' : r.target === 'REJECT' || r.target === 'DROP' ? 'destructive' : 'outline'} className="text-[10px]">{String(r.target || '-')}</Badge></Td>
                  <Td><span className="text-xs font-mono">{[protocolText(r.proto), familyText(r.family)].filter(Boolean).join(', ')}</span></Td>
                  <Td>{r.enabled === false ? <Badge variant="outline" className="text-[10px]">{t('OpenWrtTab.common.disabled')}</Badge> : <YesNoIcon yes className="h-3.5 w-3.5" words={stateWords} />}</Td>
                  <Td>
                    <Button {...named(t('common:delete'), String(r.name || r.uci_name || ''))}
                      size="sm"
                      variant="ghost"
                      className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                      onClick={async () => {
                        const name = String(r.name || r.uci_name || '');
                        if (!(await confirmStagedDelete(t('OpenWrtTab.firewall.confirmDelete', { name }), name))) return;
                        const targetId = (r.id as string) || (r.uci_name as string);
                        stageRule.mutate({ op: 'delete', payload: {}, targetId });
                      }}
                      disabled={!mayWrite || stageRule.isPending}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </Td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </CardContent>
    </Card>
  );

  const portForwards = (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-3">
        <CardTitle className="text-sm flex items-center gap-2">
          <ArrowLeftRight className="h-4 w-4 text-primary" /> {t('OpenWrtTab.portForwards.title')}
          <span className="text-xs text-muted-foreground ml-1">
            {pfQ.data && t('OpenWrtTab.portForwards.count', { count: pfQ.data?.data?.items?.length ?? 0, n: pfQ.data?.data?.items?.length ?? 0 })}
          </span>
        </CardTitle>
        <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => setPfDialog({ ...EMPTY_PF })}>
          <Plus className="h-3.5 w-3.5 mr-1" /> {t('OpenWrtTab.portForwards.newForward')}
        </Button>
      </CardHeader>
      <CardContent noOffset className="px-0 pb-0">
        {pfQ.isError ? readFailed(pfQ) : pfQ.isLoading ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.common.loading')}</div>
        ) : (pfQ.data?.data?.items?.length ?? 0) === 0 ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.portForwards.empty')}</div>
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead className="bg-muted/30 border-b">
              <tr className="text-left">
                <Th>{t('OpenWrtTab.portForwards.col.name')}</Th><Th>{t('OpenWrtTab.portForwards.col.external')}</Th><Th>{t('OpenWrtTab.portForwards.col.internal')}</Th><Th>{t('OpenWrtTab.portForwards.col.proto')}</Th><Th>{t('OpenWrtTab.portForwards.col.status')}</Th><Th></Th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {(pfQ.data?.data?.items || []).map((r, i) => (
                <tr key={i} className="hover:bg-muted/30">
                  <Td><span className="font-mono text-xs">{r.name || r.uci_name || '-'}</span></Td>
                  <Td>
                    <span className="text-xs font-mono">{String(r.interface || r.src || '*')}:{String(r.src_dport || r.destination_port || '*')}</span>
                    {uciText(r.src_ip) && <span className="block text-xs text-muted-foreground">{t('OpenWrtTab.portForwards.onlyFrom', { address: uciText(r.src_ip) })}</span>}
                  </Td>
                  <Td><span className="text-xs font-mono">{String(r.target_ip || r.dest_ip || r.dest || '*')}:{String(r.target_port || r.dest_port || '*')}</span></Td>
                  <Td><span className="text-xs font-mono">{protocolText(r.protocol || r.proto)}</span></Td>
                  <Td>{r.enabled === false ? <Badge variant="outline" className="text-[10px]">{t('OpenWrtTab.common.disabled')}</Badge> : <YesNoIcon yes className="h-3.5 w-3.5" words={stateWords} />}</Td>
                  <Td>
                    <Button {...named(t('common:delete'), String(r.name || r.uci_name || ''))}
                      size="sm"
                      variant="ghost"
                      className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                      onClick={async () => {
                        const name = String(r.name || r.uci_name || '');
                        if (!(await confirmStagedDelete(t('OpenWrtTab.portForwards.confirmDelete', { name }), name))) return;
                        const targetId = (r.id as string) || (r.uci_name as string);
                        stagePf.mutate({ op: 'delete', payload: {}, targetId });
                      }}
                      disabled={!mayWrite || stagePf.isPending}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </Td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </CardContent>
    </Card>
  );

  const dhcp = (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm flex items-center gap-2">
          <Wifi className="h-4 w-4 text-primary" /> {t('OpenWrtTab.dhcp.title')}
          <span className="text-xs text-muted-foreground ml-1">
            {dhcpQ.data && t('OpenWrtTab.dhcp.count', { count: dhcpQ.data?.data?.items?.length ?? 0, n: dhcpQ.data?.data?.items?.length ?? 0 })}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent noOffset className="px-0 pb-0">
        {dhcpQ.isError ? readFailed(dhcpQ) : dhcpQ.isLoading ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.common.loading')}</div>
        ) : (dhcpQ.data?.data?.items?.length ?? 0) === 0 ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.dhcp.empty')}</div>
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead className="bg-muted/30 border-b">
              <tr className="text-left"><Th>{t('OpenWrtTab.dhcp.col.hostname')}</Th><Th>{t('OpenWrtTab.dhcp.col.ipAddress')}</Th><Th>{t('OpenWrtTab.dhcp.col.mac')}</Th><Th>{t('OpenWrtTab.dhcp.col.expires')}</Th></tr>
            </thead>
            <tbody className="divide-y">
              {(dhcpQ.data?.data?.items || []).map((l, i) => (
                <tr key={i} className="hover:bg-muted/30">
                  <Td><span className="font-mono text-xs">{l.hostname || '-'}</span></Td>
                  <Td><span className="text-xs font-mono">{l.ip_address || '-'}</span></Td>
                  <Td><span className="text-xs font-mono">{l.mac_address || '-'}</span></Td>
                  <Td><span className="text-xs text-muted-foreground" title={(() => { const at = leaseEndsAt(l); return at ? formatDateTime(at) : undefined; })()}>{expiryText(l)}</span></Td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </CardContent>
    </Card>
  );

  const arp = (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm flex items-center gap-2">
          <MemoryStick className="h-4 w-4 text-primary" /> {t('OpenWrtTab.arp.title')}
          <span className="text-xs text-muted-foreground ml-1">
            {arpQ.data && t('OpenWrtTab.arp.count', { count: arpQ.data?.data?.items?.length ?? 0, n: arpQ.data?.data?.items?.length ?? 0 })}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent noOffset className="px-0 pb-0">
        {arpQ.isError ? readFailed(arpQ) : arpQ.isLoading ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.common.loading')}</div>
        ) : (arpQ.data?.data?.items?.length ?? 0) === 0 ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.arp.empty')}</div>
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead className="bg-muted/30 border-b">
              <tr className="text-left"><Th>{t('OpenWrtTab.arp.col.ipAddress')}</Th><Th>{t('OpenWrtTab.arp.col.macAddress')}</Th><Th>{t('OpenWrtTab.arp.col.interface')}</Th></tr>
            </thead>
            <tbody className="divide-y">
              {(arpQ.data?.data?.items || []).map((e, i) => (
                <tr key={i} className="hover:bg-muted/30">
                  <Td><span className="text-xs font-mono">{(e.ip_address as string) || (e.ip as string) || '-'}</span></Td>
                  <Td><span className="text-xs font-mono">{(e.mac_address as string) || (e.mac as string) || '-'}</span></Td>
                  <Td><span className="text-xs font-mono">{(e.interface as string) || '-'}</span></Td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </CardContent>
    </Card>
  );

  const dhcpStatic = (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-3">
        <CardTitle className="text-sm flex items-center gap-2">
          <BookmarkPlus className="h-4 w-4 text-primary" /> {t('OpenWrtTab.dhcpStatic.title')}
          <span className="text-xs text-muted-foreground ml-1">
            {dhcpStaticQ.data && t('OpenWrtTab.dhcpStatic.count', { count: dhcpStaticQ.data?.data?.items?.length ?? 0, n: dhcpStaticQ.data?.data?.items?.length ?? 0 })}
          </span>
        </CardTitle>
        <Button disabled={!mayWrite} size="sm" variant="outline" onClick={() => setHostDialog({ ...EMPTY_HOST })}>
          <Plus className="h-3.5 w-3.5 mr-1" /> {t('OpenWrtTab.dhcpStatic.newReservation')}
        </Button>
      </CardHeader>
      <CardContent noOffset className="px-0 pb-0">
        {dhcpStaticQ.isError ? readFailed(dhcpStaticQ) : dhcpStaticQ.isLoading ? (
          <div className="p-4 text-sm text-muted-foreground">{t('OpenWrtTab.common.loading')}</div>
        ) : (dhcpStaticQ.data?.data?.items?.length ?? 0) === 0 ? (
          <div className="p-4 text-sm text-muted-foreground">
            {t('OpenWrtTab.dhcpStatic.emptyPrefix')} <strong>{t('OpenWrtTab.dhcpStatic.newReservation')}</strong> {t('OpenWrtTab.dhcpStatic.emptySuffix')}
          </div>
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead className="bg-muted/30 border-b">
              <tr className="text-left">
                <Th>{t('OpenWrtTab.dhcpStatic.col.hostname')}</Th><Th>{t('OpenWrtTab.dhcpStatic.col.macAddress')}</Th><Th>{t('OpenWrtTab.dhcpStatic.col.ipAddress')}</Th><Th></Th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {(dhcpStaticQ.data?.data?.items || []).map((h: any, i: number) => (
                <tr key={i} className="hover:bg-muted/30">
                  <Td><span className="font-mono text-xs">{h.hostname || '-'}</span></Td>
                  <Td><span className="text-xs font-mono">{uciText(h.mac_address) || '-'}</span></Td>
                  <Td><span className="text-xs font-mono">{h.ip_address || '-'}</span></Td>
                  <Td>
                    <Button {...named(t('common:delete'), String(h.hostname || uciText(h.mac_address) || ''))}
                      size="sm"
                      variant="ghost"
                      className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                      onClick={async () => {
                        const name = String(h.hostname || uciText(h.mac_address) || '');
                        if (!(await confirmStagedDelete(t('OpenWrtTab.dhcpStatic.confirmDelete', { name }), name))) return;
                        const targetId = (h.id as string) || (h.uci_name as string);
                        stageHost.mutate({ op: 'delete', payload: {}, targetId });
                      }}
                      disabled={!mayWrite || stageHost.isPending}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </Td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </CardContent>
    </Card>
  );

  const content = {
    'overview': overview,
    'interfaces': (
      <Card>
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Network className="h-4 w-4 text-primary" /> {t('OpenWrtTab.interfaces.title')}
          </CardTitle>
        </CardHeader>
        <CardContent noOffset className="px-4 pb-3">
          {interfacesQ.isError ? readFailed(interfacesQ) : <InterfaceTable items={interfacesQ.data?.data?.items} isLoading={interfacesQ.isLoading} />}
        </CardContent>
      </Card>
    ),
    'firewall': firewall,
    'port-forwards': portForwards,
    'dhcp': dhcp,
    'dhcp-static': dhcpStatic,
    'aliases': aliasesQ.isError ? readFailed(aliasesQ) : (
      <GatewayAliasesTab
        vendor="openwrt"
        aliases={aliasesQ.data?.data?.aliases ?? []}
        aliasesLoading={aliasesQ.isLoading}
        onAddAlias={() => setAliasDialog({ open: true, item: null })}
        onEditAlias={(r) => setAliasDialog({ open: true, item: r })}
        onDeleteAlias={(r, vid) => setAliasDelete({ name: String(r.name || vid), vid })}
      />
    ),
    'source-nat': natQ.isError ? readFailed(natQ) : (
      <OpenWrtSourceNat
        rules={natQ.data?.data?.rules ?? []}
        loading={natQ.isLoading}
        onAdd={() => setSnatDialog({ open: true, item: null })}
        onEdit={(r) => setSnatDialog({ open: true, item: r })}
        onDelete={(r, vid) => setSnatDelete({ name: openWrtSnatName(t, r), vid })}
      />
    ),
    'routes': routesQ.isError ? readFailed(routesQ) : (
      <OpenWrtStaticRoutes
        routes={routesQ.data?.data?.routes ?? []}
        loading={routesQ.isLoading}
        onAdd={() => setRouteDialog({ open: true, item: null })}
        onEdit={(r) => setRouteDialog({ open: true, item: r })}
        onDelete={(r, vid) => setRouteDelete({ name: openWrtRouteName(r), vid })}
      />
    ),
    'arp': arp,
  }[sub];

  // Show "no creds saved" hint if the first read 502s with auth-related error
  const isAuthError = deviceInfoQ.isError && isOpenWrtAuthError(deviceInfoQ.error);

  return (
    <Tabs value={sub} onValueChange={(next) => setSub(next as SubTab)} className="space-y-4">
      {/* Sub-tab navigation: one strip that scrolls, as on the other gateways. On a phone the tabs took five rows. */}
      <div className="flex items-end gap-2">
        <div className="min-w-0 flex-1">
          <TabsList>
            {SUB_TABS.map(({ key, labelKey, icon: Icon }) => (
              <TabsTrigger key={key} value={key}>
                <Icon className="mr-1.5 h-3.5 w-3.5" /> {t(`OpenWrtTab.${labelKey}`)}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
        <div className="shrink-0">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => { deviceInfoQ.refetch(); interfacesQ.refetch(); firewallQ.refetch(); pfQ.refetch(); dhcpQ.refetch(); dhcpStaticQ.refetch(); arpQ.refetch(); if (sub === 'aliases') aliasesQ.refetch(); if (sub === 'source-nat') natQ.refetch(); if (sub === 'routes') routesQ.refetch(); }}
          >
            <RefreshCw className="h-3.5 w-3.5 sm:mr-1" /> <span className="max-sm:sr-only">{t('OpenWrtTab.actions.refresh')}</span>
          </Button>
        </div>
      </div>

      {isAuthError && (
        <Card role="alert" className="border-destructive">
          <CardContent noOffset className="p-3 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-destructive" />
            <span className="text-sm">{t('OpenWrtTab.authError')}</span>
          </CardContent>
        </Card>
      )}

      <ClosedTabPanels tabs={SUB_TABS} open={sub} />
      <TabsContent value={sub}>{content}</TabsContent>

      <AliasFormDialog
        open={aliasDialog.open}
        onOpenChange={(o) => setAliasDialog((p) => ({ ...p, open: o }))}
        gatewayId={controllerId}
        vendor="openwrt"
        item={aliasDialog.item}
      />
      <DeleteResourceDialog
        open={aliasDelete !== null}
        onOpenChange={(o) => { if (!o) setAliasDelete(null); }}
        gatewayId={controllerId}
        resourceLabel={t('GatewayDetailPage.resources.alias')}
        resourceName={aliasDelete?.name ?? ''}
        deleteFn={() => (aliasDelete ? gatewayApi.deleteAlias(controllerId, aliasDelete.vid) : Promise.resolve())}
        queryKeys={['aliases']}
      />
      <SourceNATFormDialog
        open={snatDialog.open}
        onOpenChange={(o) => setSnatDialog((p) => ({ ...p, open: o }))}
        gatewayId={controllerId}
        vendor="openwrt"
        item={snatDialog.item}
      />
      <DeleteResourceDialog
        open={snatDelete !== null}
        onOpenChange={(o) => { if (!o) setSnatDelete(null); }}
        gatewayId={controllerId}
        resourceLabel={t('GatewayDetailPage.resources.natRule')}
        resourceName={snatDelete?.name ?? ''}
        deleteFn={() => (snatDelete ? gatewayApi.deleteSourceNATRule(controllerId, snatDelete.vid) : Promise.resolve())}
        queryKeys={['nat-rules']}
      />
      <StaticRouteFormDialog
        open={routeDialog.open}
        onOpenChange={(o) => setRouteDialog((p) => ({ ...p, open: o }))}
        gatewayId={controllerId}
        item={routeDialog.item}
        interfaces={routeInterfaces}
      />
      <DeleteResourceDialog
        open={routeDelete !== null}
        onOpenChange={(o) => { if (!o) setRouteDelete(null); }}
        gatewayId={controllerId}
        resourceLabel={t('GatewayDetailPage.resources.staticRoute')}
        resourceName={routeDelete?.name ?? ''}
        deleteFn={() => (routeDelete ? gatewayApi.deleteStaticRoute(controllerId, routeDelete.vid) : Promise.resolve())}
        queryKeys={['static-routes', 'routing-table']}
      />

      {/* ── Firewall rule create dialog ─────────────────────────────── */}
      <Dialog open={ruleDialog !== null} onOpenChange={(o) => !o && setRuleDialog(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('OpenWrtTab.ruleDialog.title')}</DialogTitle>
            <DialogDescription>{t('OpenWrtTab.stagedHint')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (!ruleDialog) return;
                // Close only once it is staged: a failed stage keeps the form as typed.
                stageRule.mutate(
                  { op: 'create', payload: { ...withoutEmpty(trimFormText({ ...ruleDialog, dest_port: protocolTakesPort(ruleDialog.proto) ? ruleDialog.dest_port : '' })), enabled: true } },
                  { onSuccess: () => setRuleDialog(null) },
                ); }}>
          {ruleDialog && (
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2">
                <Label>{t('OpenWrtTab.ruleDialog.name')}</Label>
                <Input verbatim aria-label={t('OpenWrtTab.ruleDialog.name')} value={ruleDialog.name} onChange={(e) => setRuleDialog({ ...ruleDialog, name: e.target.value })} placeholder="Allow-SSH" />
              </div>
              <div>
                <Label>{t('OpenWrtTab.ruleDialog.zoneSrc')}</Label>
                <Input verbatim list="openwrt-zones" aria-label={t('OpenWrtTab.ruleDialog.zoneSrc')} value={ruleDialog.src} onChange={(e) => setRuleDialog({ ...ruleDialog, src: e.target.value })} placeholder="wan" />
              </div>
              <div>
                <Label>{t('OpenWrtTab.ruleDialog.zoneDest')}</Label>
                <Input verbatim list="openwrt-zones" aria-label={t('OpenWrtTab.ruleDialog.zoneDest')} value={ruleDialog.dest} onChange={(e) => setRuleDialog({ ...ruleDialog, dest: e.target.value })} placeholder={t('OpenWrtTab.ruleDialog.zoneDestEmpty')} />
              </div>
              <div>
                <Label>{t('OpenWrtTab.ruleDialog.target')}</Label>
                <Select value={ruleDialog.target} onValueChange={(v) => setRuleDialog({ ...ruleDialog, target: v })}>
                  <SelectTrigger aria-label={t('OpenWrtTab.ruleDialog.target')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {RULE_TARGETS.map((v) => <SelectItem key={v} value={v}>{t(`OpenWrtTab.ruleDialog.targets.${v.toLowerCase()}`)}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label>{t('OpenWrtTab.ruleDialog.protocol')}</Label>
                <Select value={ruleDialog.proto} onValueChange={(v) => setRuleDialog({ ...ruleDialog, proto: v })}>
                  <SelectTrigger aria-label={t('OpenWrtTab.ruleDialog.protocol')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {RULE_PROTOCOLS.map((p) => <SelectItem key={p.value} value={p.value}>{t(`OpenWrtTab.protocols.${p.labelKey}`)}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div className="col-span-2">
                <Label>{t('OpenWrtTab.ruleDialog.destPort')}</Label>
                <Input verbatim aria-label={t('OpenWrtTab.ruleDialog.destPort')} disabled={!protocolTakesPort(ruleDialog.proto)} value={protocolTakesPort(ruleDialog.proto) ? ruleDialog.dest_port : ''} onChange={(e) => setRuleDialog({ ...ruleDialog, dest_port: e.target.value })} placeholder="22" />
              </div>
              <datalist id="openwrt-zones">
                {knownZones(firewallQ.data?.data?.items, pfQ.data?.data?.items).map((z) => <option key={z} value={z} />)}
              </datalist>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setRuleDialog(null)}>{t('OpenWrtTab.common.cancel')}</Button>
            <Button
              disabled={!ruleDialog || isBlank(ruleDialog.name) || stageRule.isPending}
              type="submit"
            >
              {stageRule.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('OpenWrtTab.ruleDialog.submit')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── Port forward create dialog ──────────────────────────────── */}
      <Dialog open={pfDialog !== null} onOpenChange={(o) => !o && setPfDialog(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('OpenWrtTab.pfDialog.title')}</DialogTitle>
            <DialogDescription>{t('OpenWrtTab.stagedHint')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (!pfDialog) return;
                // Close only once it is staged: a failed stage keeps the form as typed.
                stagePf.mutate(
                  { op: 'create', payload: { ...withoutEmpty(trimFormText(pfDialog)), enabled: true } },
                  { onSuccess: () => setPfDialog(null) },
                ); }}>
          {pfDialog && (
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2">
                <Label>{t('OpenWrtTab.pfDialog.name')}</Label>
                <Input verbatim aria-label={t('OpenWrtTab.pfDialog.name')} value={pfDialog.name} onChange={(e) => setPfDialog({ ...pfDialog, name: e.target.value })} placeholder="Forward-SSH" />
              </div>
              <div>
                <Label>{t('OpenWrtTab.pfDialog.sourceZone')}</Label>
                <Input verbatim list="openwrt-pf-zones" aria-label={t('OpenWrtTab.pfDialog.sourceZone')} value={pfDialog.src} onChange={(e) => setPfDialog({ ...pfDialog, src: e.target.value })} placeholder="wan" />
                <datalist id="openwrt-pf-zones">
                  {knownZones(firewallQ.data?.data?.items, pfQ.data?.data?.items).map((z) => <option key={z} value={z} />)}
                </datalist>
              </div>
              <div>
                <Label>{t('OpenWrtTab.pfDialog.protocol')}</Label>
                <Select value={pfDialog.proto} onValueChange={(v) => setPfDialog({ ...pfDialog, proto: v })}>
                  <SelectTrigger aria-label={t('OpenWrtTab.pfDialog.protocol')}><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {FORWARD_PROTOCOLS.map((p) => <SelectItem key={p.value} value={p.value}>{t(`OpenWrtTab.protocols.${p.labelKey}`)}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <Label>{t('OpenWrtTab.pfDialog.externalPort')}</Label>
                <Input verbatim aria-label={t('OpenWrtTab.pfDialog.externalPort')} value={pfDialog.src_dport} onChange={(e) => setPfDialog({ ...pfDialog, src_dport: e.target.value })} placeholder="2222" />
              </div>
              <div>
                <Label>{t('OpenWrtTab.pfDialog.internalIp')}</Label>
                <CheckedInput check="address" aria-label={t('OpenWrtTab.pfDialog.internalIp')} value={pfDialog.dest_ip} onChange={(e) => setPfDialog({ ...pfDialog, dest_ip: e.target.value })} placeholder="192.168.1.150" />
              </div>
              <div className="col-span-2">
                <Label>{t('OpenWrtTab.pfDialog.internalPort')}</Label>
                <Input verbatim aria-label={t('OpenWrtTab.pfDialog.internalPort')} value={pfDialog.dest_port} onChange={(e) => setPfDialog({ ...pfDialog, dest_port: e.target.value })} placeholder="22" />
              </div>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setPfDialog(null)}>{t('OpenWrtTab.common.cancel')}</Button>
            <Button
              disabled={!pfDialog || isBlank(pfDialog.name) || netProblem('address', pfDialog.dest_ip) || stagePf.isPending}
              type="submit"
            >
              {stagePf.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('OpenWrtTab.pfDialog.submit')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* ── DHCP static host create dialog ──────────────────────────── */}
      <Dialog open={hostDialog !== null} onOpenChange={(o) => !o && setHostDialog(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('OpenWrtTab.hostDialog.title')}</DialogTitle>
            <DialogDescription>{t('OpenWrtTab.stagedHint')}</DialogDescription>
          </DialogHeader>
          <form className="contents" noValidate onSubmit={(e) => { e.preventDefault(); if (!hostDialog) return;
                // Close only once it is staged: a failed stage keeps the form as typed.
                stageHost.mutate(
                  { op: 'create', payload: trimFormText(hostDialog) },
                  { onSuccess: () => setHostDialog(null) },
                ); }}>
          {hostDialog && (
            <div className="grid grid-cols-2 gap-3">
              <div className="col-span-2">
                <Label>{t('OpenWrtTab.hostDialog.hostname')}</Label>
                <Input verbatim aria-label={t('OpenWrtTab.hostDialog.hostname')} value={hostDialog.hostname} onChange={(e) => setHostDialog({ ...hostDialog, hostname: e.target.value })} placeholder="my-server" />
              </div>
              <div>
                <Label>{t('OpenWrtTab.hostDialog.macAddress')}</Label>
                <CheckedInput check="mac" aria-label={t('OpenWrtTab.hostDialog.macAddress')} value={hostDialog.mac_address} onChange={(e) => setHostDialog({ ...hostDialog, mac_address: e.target.value })} placeholder="aa:bb:cc:dd:ee:ff" />
              </div>
              <div>
                <Label>{t('OpenWrtTab.hostDialog.ipAddress')}</Label>
                <CheckedInput check="address" aria-label={t('OpenWrtTab.hostDialog.ipAddress')} value={hostDialog.ip_address} onChange={(e) => setHostDialog({ ...hostDialog, ip_address: e.target.value })} placeholder="192.168.1.150" />
              </div>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setHostDialog(null)}>{t('OpenWrtTab.common.cancel')}</Button>
            <Button
              disabled={!hostDialog || isBlank(hostDialog.mac_address) || isBlank(hostDialog.ip_address) || netProblem('mac', hostDialog.mac_address) || netProblem('address', hostDialog.ip_address) || stageHost.isPending}
              type="submit"
            >
              {stageHost.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}{t('OpenWrtTab.hostDialog.submit')}
            </Button>
          </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Tabs>
  );
}

// ── helpers ────────────────────────────────────────────────────────────

function Row({ label, value, mono }: { label: string; value?: string | null; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className={cn(mono && 'font-mono text-xs')}>{value ?? '-'}</span>
    </div>
  );
}

function Th({ children }: { children?: React.ReactNode }) {
  return <th className="px-3 py-2 text-xs font-medium text-muted-foreground">{children}</th>;
}
function Td({ children }: { children?: React.ReactNode }) {
  return <td className="px-3 py-2">{children}</td>;
}

function InterfaceTable({ items, isLoading }: { items?: any[]; isLoading?: boolean }) {
  const { t } = useTranslation('firewall');
  if (isLoading) return <div className="text-sm text-muted-foreground">{t('OpenWrtTab.common.loading')}</div>;
  if (!items || items.length === 0) {
    return <div className="text-sm text-muted-foreground">{t('OpenWrtTab.interfaces.empty')}</div>;
  }
  return (
    <div className="overflow-x-auto"><table className="w-full text-sm">
      <thead className="border-b">
        <tr className="text-left">
          <Th>{t('OpenWrtTab.interfaces.col.interface')}</Th><Th>{t('OpenWrtTab.interfaces.col.device')}</Th><Th>{t('OpenWrtTab.interfaces.col.ipv4')}</Th><Th>{t('OpenWrtTab.interfaces.col.gateway')}</Th><Th>{t('OpenWrtTab.interfaces.col.state')}</Th>
        </tr>
      </thead>
      <tbody className="divide-y">
        {items.map((i, idx) => (
          <tr key={idx} className="hover:bg-muted/30">
            <Td><span className="font-mono text-xs">{i.name || '-'}</span></Td>
            <Td><span className="text-xs">{i.device || '-'}</span></Td>
            <Td><span className="text-xs font-mono">{(i.ipv4_address || i.ipv4) || '-'}{(i.ipv4_subnet ?? i.ipv4_mask) ? `/${i.ipv4_subnet ?? i.ipv4_mask}` : ''}</span></Td>
            <Td><span className="text-xs font-mono">{i.ipv4_gateway || i.gateway || '-'}</span></Td>
            <Td><YesNoIcon yes={i.status === 'up' || i.up === true} className="h-3.5 w-3.5" words={[t('common:statusValues.up'), t('common:statusValues.down')]} /></Td>
          </tr>
        ))}
      </tbody>
    </table></div>
  );
}
