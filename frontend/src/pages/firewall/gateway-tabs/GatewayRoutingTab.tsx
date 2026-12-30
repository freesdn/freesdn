// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayRoutingTab · static routes, kernel routing table, and ARP entries.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * three column definitions (only used in this tab) and receives all data,
 * loading flags, and add/delete callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useTranslation } from 'react-i18next';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { useGatewayTableEmpty } from './useGatewayNotSupported';
import { routeEnabled, rowWriteId } from './gatewayRowForms';
import { filledColumns } from '@/lib/filledColumns';
import { keyLabel } from '@/lib/statusText';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { YesNoIcon } from './YesNoIcon';

export interface GatewayRoutingTabProps {
  staticRoutes: any[];
  routesLoading: boolean;
  routingTable: any[];
  rtLoading: boolean;
  arpEntries: any[];
  arpLoading: boolean;
  onAddRoute: () => void;
  /** Set only for a vendor whose static routes FreeSDN can change (OPNsense, pfSense). */
  onEditRoute?: (item: any) => void;
  onDeleteRoute: (item: any, vid: string) => void;
}

const arpName = (name: unknown) => (typeof name === 'string' && name.trim() !== '?' ? name.trim() : '');

export function GatewayRoutingTab({
  staticRoutes,
  routesLoading,
  routingTable,
  rtLoading,
  arpEntries,
  arpLoading,
  onAddRoute,
  onEditRoute,
  onDeleteRoute,
}: GatewayRoutingTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const tableEmpty = useGatewayTableEmpty();

  const staticRouteColumns: DataTableColumn<any>[] = [
    { id: 'network', header: t('GatewayRoutingTab.staticRoutes.columns.network'), accessorFn: (r: any) => r.network || '-', sortable: true },
    { id: 'gateway', header: t('GatewayRoutingTab.staticRoutes.columns.gateway'), accessorFn: (r: any) => r.gateway || '-' },
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayRoutingTab.staticRoutes.columns.description'), accessorFn: (r: any) => r.description || r.descr || '-' },
    { id: 'disabled', header: t('GatewayRoutingTab.staticRoutes.columns.active'), cell: (r: any) => {
      const active = routeEnabled(r);
      return <YesNoIcon yes={active} />;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = rowWriteId(r);
      return vid ? (
        <div className="flex justify-end">
          {onEditRoute && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.network || vid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditRoute(r)}><Pencil className="h-3.5 w-3.5" /></Button>}
          <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.network || vid })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeleteRoute(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>
        </div>
      ) : null;
    }},
  ];

  // OpenWrt routes carry a metric, OPNsense routes an MTU and protocol: each column shows when some row fills it.
  const routeType = (r: any) => r.type || r.protocol;
  const routingTableColumns = filledColumns<DataTableColumn<any>, any>(routingTable, [
    { id: 'destination', header: t('GatewayRoutingTab.routingTable.columns.destination'), accessorFn: (r: any) => r.destination || r.network || '-', sortable: true },
    { id: 'gateway', header: t('GatewayRoutingTab.routingTable.columns.gateway'), accessorFn: (r: any) => r.gateway || r.nexthop || '-' },
    { id: 'interface', header: t('GatewayRoutingTab.routingTable.columns.interface'), accessorFn: (r: any) => r.interface || r.netif || '-' },
    { id: 'flags', header: t('GatewayRoutingTab.routingTable.columns.flags'), accessorFn: (r: any) => r.flags || '-' },
    { id: 'metric', header: t('GatewayRoutingTab.routingTable.columns.metric'), accessorFn: (r: any) => r.metric ?? '-', sortable: true },
    { id: 'mtu', header: t('GatewayRoutingTab.routingTable.columns.mtu'), accessorFn: (r: any) => r.mtu ?? '-' },
    { id: 'type', header: t('GatewayRoutingTab.routingTable.columns.type'), accessorFn: (r: any) => (routeType(r) ? keyLabel(String(routeType(r))) : '-') },
  ], {
    flags: (r: any) => r.flags,
    metric: (r: any) => r.metric,
    mtu: (r: any) => r.mtu,
    type: routeType,
  });

  return (
    <>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayRoutingTab.staticRoutes.title')}</CardTitle>
              <CardDescription>{t('GatewayRoutingTab.staticRoutes.description')}</CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" onClick={onAddRoute}>
              <Plus className="h-4 w-4 mr-1" /> {t('GatewayRoutingTab.staticRoutes.addRoute')}
            </Button>
          </div>
        </CardHeader>
        <DataTable data={staticRoutes} emptyState={tableEmpty('static-routes')} columns={staticRouteColumns} isLoading={routesLoading} searchable embedded />
      </Card>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayRoutingTab.routingTable.title')}</CardTitle>
          <CardDescription>{t('GatewayRoutingTab.routingTable.description')}</CardDescription>
        </CardHeader>
        <DataTable data={routingTable} emptyState={tableEmpty('routing-table')} columns={routingTableColumns} isLoading={rtLoading} searchable searchPlaceholder={t('GatewayRoutingTab.routingTable.searchPlaceholder')} embedded />
      </Card>
      <GatewayArpCard arpEntries={arpEntries} arpLoading={arpLoading} />
    </>
  );
}

/** The gateway's ARP table; the MikroTik IP tab shows it too. */
export function GatewayArpCard({ arpEntries, arpLoading }: { arpEntries: any[]; arpLoading: boolean }) {
  const { t } = useTranslation('firewall');
  const tableEmpty = useGatewayTableEmpty();

  const arpColumns: DataTableColumn<any>[] = [
    { id: 'ip', header: t('GatewayRoutingTab.arpTable.columns.ip'), accessorFn: (r: any) => r.ip_address || r.ip || '-', sortable: true },
    { id: 'mac', header: t('GatewayRoutingTab.arpTable.columns.mac'), accessorFn: (r: any) => r.mac_address || r.mac || '-' },
    // RouterOS keeps no hostname in its ARP table: the column shows only when some row has one.
    // pfSense writes "?" for a host it has no name for.
    ...(arpEntries.some((r: any) => arpName(r.hostname))
      ? [{ id: 'hostname', header: t('GatewayRoutingTab.arpTable.columns.hostname'), accessorFn: (r: any) => arpName(r.hostname) || '-' }]
      : []),
    { id: 'interface', header: t('GatewayRoutingTab.arpTable.columns.interface'), accessorFn: (r: any) => r.interface_name || r.interface || '-' },
    // OPNsense names a MAC's manufacturer, pfSense does not: a column no row fills is left out, not shown as "-".
    ...(arpEntries.some((r: any) => typeof r.manufacturer === 'string' && r.manufacturer.trim())
      ? [{ id: 'manufacturer', header: t('GatewayRoutingTab.arpTable.columns.manufacturer'), accessorFn: (r: any) => r.manufacturer || '-' }]
      : []),
    { id: 'type', header: t('GatewayRoutingTab.arpTable.columns.type'), cell: (r: any) => {
      const perm = r.permanent === true || r.permanent === 'True';
      return <Badge variant={perm ? 'default' : 'secondary'}>{perm ? t('GatewayRoutingTab.arpTable.permanent') : t('GatewayRoutingTab.arpTable.dynamic')}</Badge>;
    }},
  ];

  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <CardTitle>{t('GatewayRoutingTab.arpTable.title')}</CardTitle>
        <CardDescription>{t('GatewayRoutingTab.arpTable.description')}</CardDescription>
      </CardHeader>
      <DataTable data={arpEntries} emptyState={tableEmpty('arp')} columns={arpColumns} isLoading={arpLoading} searchable searchPlaceholder={t('GatewayRoutingTab.arpTable.searchPlaceholder')} embedded />
    </Card>
  );
}
