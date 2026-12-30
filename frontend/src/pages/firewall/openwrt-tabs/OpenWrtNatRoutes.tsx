// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OpenWrt source NAT and static routes, through the shared gateway endpoints and dialogs (as the aliases are).
 *
 * Source NAT: the fw4 redirects whose target is SNAT, from the gateway NAT list (port forwards have their own
 * sub-tab). Each matches traffic leaving through its `dest` zone from `src_ip`:`src_port` to
 * `dest_ip`:`dest_port`, and rewrites the source to `src_dip`.
 *
 * Static routes: netifd routes, each on a logical interface (lan, wan) the route dialog offers (135ff2334).
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { flagOn } from '@/lib/vendorFlag';
import { DESCRIPTION_COLUMN } from '../gateway-tabs/gatewayColumns';
import { openWrtRouteNetwork, rowWriteId } from '../gateway-tabs/gatewayRowForms';
import { openWrtRouteName, openWrtSnatName } from '../gateway-tabs/gatewayRowNames';
import { YesNoIcon } from '../gateway-tabs/YesNoIcon';

const str = (v: unknown) => (typeof v === 'string' ? v.trim() : v == null ? '' : String(v));

/** `host:port`, the host alone, or "any"; an IPv6 host is bracketed. */
function endpoint(host: unknown, port: unknown, any: string): string {
  const h = str(host) || any;
  const p = str(port);
  if (!p) return h;
  return `${h.includes(':') ? `[${h}]` : h}:${p}`;
}

export function OpenWrtSourceNat({
  rules,
  loading,
  onAdd,
  onEdit,
  onDelete,
}: {
  rules: any[];
  loading: boolean;
  onAdd: () => void;
  onEdit: (row: any) => void;
  onDelete: (row: any, vid: string) => void;
}) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const any = t('OpenWrtTab.sourceNat.any');
  const snat = rules.filter((r) => str(r.target).toUpperCase() === 'SNAT');
  const columns: DataTableColumn<any>[] = [
    { id: 'name', header: t('OpenWrtTab.sourceNat.col.name'), accessorFn: (r: any) => str(r.name) || str(r.description) || '-', sortable: true },
    { id: 'zone', header: t('OpenWrtTab.sourceNat.col.zone'), accessorFn: (r: any) => str(r.dest) || '-' },
    { id: 'source', header: t('OpenWrtTab.sourceNat.col.source'), cell: (r: any) => <span className="font-mono text-xs">{endpoint(r.src_ip, r.src_port, any)}</span> },
    { id: 'destination', header: t('OpenWrtTab.sourceNat.col.destination'), cell: (r: any) => <span className="font-mono text-xs">{endpoint(r.dest_ip, r.dest_port, any)}</span> },
    // fw4's redirect default when no proto is set.
    { id: 'proto', header: t('OpenWrtTab.sourceNat.col.proto'), accessorFn: (r: any) => str(r.proto) || 'tcp udp' },
    { id: 'rewrite', header: t('OpenWrtTab.sourceNat.col.rewrite'), cell: (r: any) => <span className="font-mono text-xs">{str(r.src_dip) || '-'}</span> },
    { id: 'enabled', header: t('OpenWrtTab.sourceNat.col.enabled'), cell: (r: any) => <YesNoIcon yes={flagOn(r.enabled, true)} /> },
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = rowWriteId(r);
      const named = (action: string) => t('GatewayWords.row.named', { action: t(`common:${action}`), name: openWrtSnatName(t, r) });
      return vid ? (
        <div className="flex items-center justify-end gap-1">
          <Button disabled={!mayWrite} aria-label={named('edit')} title={named('edit')} variant="ghost" size="sm" onClick={() => onEdit(r)}><Pencil className="h-3.5 w-3.5" /></Button>
          <Button disabled={!mayWrite} aria-label={named('delete')} title={named('delete')} variant="ghost" size="sm" onClick={() => onDelete(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>
        </div>
      ) : null;
    }},
  ];
  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-40">
            <CardTitle>{t('OpenWrtTab.sourceNat.title')}</CardTitle>
            <CardDescription>{t('OpenWrtTab.sourceNat.description')}</CardDescription>
          </div>
          <Button disabled={!mayWrite} size="sm" onClick={onAdd}><Plus className="h-4 w-4 mr-1" /> {t('OpenWrtTab.sourceNat.add')}</Button>
        </div>
      </CardHeader>
      <DataTable
        data={snat}
        columns={columns}
        isLoading={loading}
        embedded
        emptyState={<p className="py-8 text-center text-sm text-muted-foreground">{t('OpenWrtTab.sourceNat.empty')}</p>}
      />
    </Card>
  );
}

export function OpenWrtStaticRoutes({
  routes,
  loading,
  onAdd,
  onEdit,
  onDelete,
}: {
  routes: any[];
  loading: boolean;
  onAdd: () => void;
  onEdit: (row: any) => void;
  onDelete: (row: any, vid: string) => void;
}) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const columns: DataTableColumn<any>[] = [
    { id: 'network', header: t('OpenWrtTab.routes.col.network'), cell: (r: any) => <span className="font-mono text-xs">{openWrtRouteNetwork(r) || '-'}</span> },
    { id: 'gateway', header: t('OpenWrtTab.routes.col.gateway'), cell: (r: any) => <span className="font-mono text-xs">{str(r.gateway) || '-'}</span> },
    { id: 'interface', header: t('OpenWrtTab.routes.col.interface'), accessorFn: (r: any) => str(r.interface) || '-' },
    { id: 'metric', header: t('OpenWrtTab.routes.col.metric'), className: 'tabular-nums', accessorFn: (r: any) => (r.metric ? String(r.metric) : '-') },
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('OpenWrtTab.routes.col.description'), accessorFn: (r: any) => str(r.description) || '-' },
    { id: 'enabled', header: t('OpenWrtTab.routes.col.enabled'), cell: (r: any) => <YesNoIcon yes={flagOn(r.enabled, true)} /> },
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = rowWriteId(r);
      const named = (action: string) => t('GatewayWords.row.named', { action: t(`common:${action}`), name: openWrtRouteName(r) });
      return vid ? (
        <div className="flex items-center justify-end gap-1">
          <Button disabled={!mayWrite} aria-label={named('edit')} title={named('edit')} variant="ghost" size="sm" onClick={() => onEdit(r)}><Pencil className="h-3.5 w-3.5" /></Button>
          <Button disabled={!mayWrite} aria-label={named('delete')} title={named('delete')} variant="ghost" size="sm" onClick={() => onDelete(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>
        </div>
      ) : null;
    }},
  ];
  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-40">
            <CardTitle>{t('OpenWrtTab.routes.title')}</CardTitle>
            <CardDescription>{t('OpenWrtTab.routes.description')}</CardDescription>
          </div>
          <Button disabled={!mayWrite} size="sm" onClick={onAdd}><Plus className="h-4 w-4 mr-1" /> {t('OpenWrtTab.routes.add')}</Button>
        </div>
      </CardHeader>
      <DataTable
        data={routes}
        columns={columns}
        isLoading={loading}
        embedded
        emptyState={<p className="py-8 text-center text-sm text-muted-foreground">{t('OpenWrtTab.routes.empty')}</p>}
      />
    </Card>
  );
}
