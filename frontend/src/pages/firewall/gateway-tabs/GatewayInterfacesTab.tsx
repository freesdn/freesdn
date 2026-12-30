// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayInterfacesTab · physical/virtual interfaces, VLANs, LAGG, virtual IPs,
 * NDP table, and network bridges.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * interfaceColumns definition (only used here) and receives all data plus the
 * Flush ARP callback via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { RefreshCw, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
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
import { useGatewayReadNotice, useGatewayReadPending, useGatewayTableEmpty } from './useGatewayNotSupported';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { filledColumns } from '@/lib/filledColumns';
import { formatBytes } from '@/lib/bytes';

export interface GatewayInterfacesTabProps {
  interfaces: any[];
  interfacesLoading: boolean;
  vlanDevicesData: any;
  vlanDevicesLoading: boolean;
  laggDevicesData: any;
  laggDevicesLoading: boolean;
  virtualIpsData: any;
  virtualIpsLoading: boolean;
  vipData: any;
  vipLoading: boolean;
  ndpData: any;
  ndpLoading: boolean;
  bridgesData: any;
  bridgesLoading: boolean;
  /** Left out where the gateway has no ARP flush (pfSense): no button. */
  onFlushArp?: () => void;
}

export function GatewayInterfacesTab({
  interfaces,
  interfacesLoading,
  vlanDevicesData,
  vlanDevicesLoading,
  laggDevicesData,
  laggDevicesLoading,
  virtualIpsData,
  virtualIpsLoading,
  vipData,
  vipLoading,
  ndpData,
  ndpLoading,
  bridgesData,
  bridgesLoading,
  onFlushArp,
}: GatewayInterfacesTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const readNotice = useGatewayReadNotice();
  const tableEmpty = useGatewayTableEmpty();
  const readPending = useGatewayReadPending();
  // Flush ARP confirmation, disrupts every L2 conversation on the LAN.
  const [showFlushArp, setShowFlushArp] = useState(false);

  const virtualIps = virtualIpsData?.data?.virtual_ips || vipData?.data?.virtual_ips || [];

  const counter = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  // OPNsense names its counters bytes_received / bytes_sent.
  const received = (r: any) => counter(r.rx_bytes) ?? counter(r.bytes_received);
  const sent = (r: any) => counter(r.tx_bytes) ?? counter(r.bytes_sent);
  // Each gateway fills a different set of these fields: a column no interface fills is left out, not shown as "-".
  const interfaceColumns = filledColumns<DataTableColumn<any>, any>(interfaces, [
    { id: 'name', header: t('GatewayInterfacesTab.columns.name'), accessorFn: (r: any) => r.name || r.description || r.descr || '-', sortable: true },
    { id: 'status', header: t('GatewayInterfacesTab.columns.status'), cell: (r: any) => {
      const up = r.status === 'up' || r.running === 'true' || r.running === true;
      if (up) return <Badge variant="default">{t('GatewayInterfacesTab.status.up')}</Badge>;
      // pfSense's rows are its configuration: they say whether an interface is on, not whether it has a link.
      if (r.status == null && r.running == null) {
        return <Badge variant="outline">{r.enable === false ? t('GatewayInterfacesTab.status.disabled') : t('GatewayInterfacesTab.status.unknown')}</Badge>;
      }
      return <Badge variant="secondary">{t('GatewayInterfacesTab.status.down')}</Badge>;
    }},
    { id: 'address', header: t('GatewayInterfacesTab.columns.address'), cell: (r: any) => {
      const addr = r.ipv4_address || r.ipaddr || r.address;
      // pfSense keeps the prefix length in `subnet`, and "dhcp" in place of an address it gets by DHCP.
      const subnet = r.ipv4_subnet || (r.ipaddr ? r.subnet : null);
      if (!addr) return <span className="text-muted-foreground">-</span>;
      if (String(addr).toLowerCase() === 'dhcp') return <span className="text-xs">DHCP</span>;
      return <span className="font-mono text-xs">{addr}{subnet ? `/${subnet}` : ''}</span>;
    }},
    { id: 'vlan', header: t('GatewayInterfacesTab.columns.vlan'), cell: (r: any) => {
      const tag = r.vlan_id || r.vlan_tag;
      if (!tag) return <span className="text-muted-foreground">-</span>;
      return <Badge variant="outline" className="font-mono text-xs">{tag}</Badge>;
    }, sortable: true },
    { id: 'parent', header: t('GatewayInterfacesTab.columns.parent'), accessorFn: (r: any) => r.parent_interface || '-' },
    { id: 'device', header: t('GatewayInterfacesTab.columns.device'), accessorFn: (r: any) => r.device || r.identifier || r.if || '-' },
    { id: 'type', header: t('GatewayInterfacesTab.columns.type'), accessorFn: (r: any) => r.link_type || r.media || '-' },
    { id: 'mac', header: t('GatewayInterfacesTab.columns.mac'), accessorFn: (r: any) => r.mac_address || r.mac || '-' },
    { id: 'mtu', header: t('GatewayInterfacesTab.columns.mtu'), accessorFn: (r: any) => r.mtu || '-' },
    { id: 'traffic', header: t('GatewayInterfacesTab.columns.traffic'), cell: (r: any) => {
      const rx = received(r);
      const tx = sent(r);
      if (rx === null && tx === null) return <span className="text-muted-foreground">-</span>;
      return <span className="tabular-nums text-xs whitespace-nowrap">{rx === null ? '-' : formatBytes(rx)} / {tx === null ? '-' : formatBytes(tx)}</span>;
    }},
  ], {
    vlan: (r: any) => r.vlan_id || r.vlan_tag,
    parent: (r: any) => r.parent_interface,
    device: (r: any) => r.device || r.identifier || r.if,
    type: (r: any) => r.link_type || r.media,
    mac: (r: any) => r.mac_address || r.mac,
    mtu: (r: any) => r.mtu,
    traffic: (r: any) => received(r) ?? sent(r),
  });

  return (
    <>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayInterfacesTab.interfaces.title')}</CardTitle>
              <CardDescription>{t('GatewayInterfacesTab.interfaces.description')}</CardDescription>
            </div>
            {onFlushArp && (
              <Button disabled={!mayWrite} variant="outline" size="sm" onClick={() => setShowFlushArp(true)}>
                <Trash2 className="h-4 w-4 mr-1" /> {t('GatewayInterfacesTab.actions.flushArp')}
              </Button>
            )}
          </div>
        </CardHeader>
        <DataTable data={interfaces} emptyState={tableEmpty('interfaces')} columns={interfaceColumns} isLoading={interfacesLoading} searchable embedded />
      </Card>

      {/* VLAN Devices */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayInterfacesTab.vlan.title')}</CardTitle>
          <CardDescription>{t('GatewayInterfacesTab.vlan.description')}</CardDescription>
        </CardHeader>
        <DataTable
          data={vlanDevicesData?.data?.vlans || []} emptyState={tableEmpty('vlan-devices')}
          isLoading={vlanDevicesLoading}
          columns={[
            { id: 'device', header: t('GatewayInterfacesTab.columns.device'), accessorKey: 'device' },
            { id: 'tag', header: t('GatewayInterfacesTab.columns.vlanTag'), cell: (r: any) => <Badge variant="outline" className="font-mono">{r.tag}</Badge> },
            { id: 'parent', header: t('GatewayInterfacesTab.columns.parent'), cell: (r: any) => <span className="font-mono text-xs">{r.parent_label || r.parent}</span> },
            { id: 'priority', header: t('GatewayInterfacesTab.columns.priority'), accessorKey: 'priority' },
            { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayInterfacesTab.columns.description'), accessorKey: 'description' },
          ] as DataTableColumn<any>[]}
          searchable
          embedded
        />
      </Card>

      {/* LAGG Devices */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayInterfacesTab.lagg.title')}</CardTitle>
          <CardDescription>{t('GatewayInterfacesTab.lagg.description')}</CardDescription>
        </CardHeader>
        <DataTable
          data={laggDevicesData?.data?.laggs || []} emptyState={tableEmpty('lagg-devices')}
          isLoading={laggDevicesLoading}
          columns={[
            { id: 'device', header: t('GatewayInterfacesTab.columns.device'), accessorFn: (r: any) => r.device, cell: (r: any) => <span className="font-mono font-medium">{r.device}</span> },
            { id: 'protocol', header: t('GatewayInterfacesTab.columns.protocol'), cell: (r: any) => <Badge variant="outline" className="uppercase">{r.protocol || '-'}</Badge> },
            { id: 'members', header: t('GatewayInterfacesTab.columns.members'), cell: (r: any) => (
              <div className="flex flex-wrap gap-1">{(r.members || '').split(',').filter(Boolean).map((m: string) => <Badge key={m} variant="secondary" className="font-mono text-xs">{m.trim()}</Badge>)}</div>
            )},
            { id: 'members_detail', header: t('GatewayInterfacesTab.columns.memberDetails'), accessorFn: (r: any) => r.members_label || '-' },
          ] as DataTableColumn<any>[]}
          embedded
        />
      </Card>

      {/* Virtual IPs (Settings-based · full CRUD data) */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayInterfacesTab.virtualIps.title')}</CardTitle>
          {/* One of the two reads can fail: "0 configured" then stood above "Could not read this from the gateway". */}
          {!readPending('virtual-ips', 'vips') && (virtualIps.length > 0 || (virtualIpsData && vipData)) && <CardDescription>{t('GatewayInterfacesTab.virtualIps.description', { count: virtualIps.length })}</CardDescription>}
        </CardHeader>
        <DataTable
          data={virtualIps} emptyState={tableEmpty('virtual-ips', 'vips')}
          isLoading={virtualIpsLoading || vipLoading}
          columns={[
            { id: 'address', header: t('GatewayInterfacesTab.columns.address'), cell: (r: any) => <span className="font-mono text-xs">{r.address}{r.subnet_bits ? `/${r.subnet_bits}` : ''}</span> },
            { id: 'interface', header: t('GatewayInterfacesTab.columns.interface'), accessorKey: 'interface' },
            { id: 'mode', header: t('GatewayInterfacesTab.columns.mode'), cell: (r: any) => <Badge variant="outline">{r.mode || '-'}</Badge> },
            { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayInterfacesTab.columns.description'), accessorKey: 'description' },
            { id: 'vhid', header: t('GatewayInterfacesTab.columns.vhid'), accessorFn: (r: any) => r.vhid || '-' },
          ] as DataTableColumn<any>[]}
          searchable
          embedded
        />
      </Card>

      {/* NDP Table */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayInterfacesTab.ndp.title')}</CardTitle>
          <CardDescription>{t('GatewayInterfacesTab.ndp.description')}</CardDescription>
        </CardHeader>
        <DataTable
          data={ndpData?.data?.ndp_entries || []} emptyState={tableEmpty('ndp')}
          isLoading={ndpLoading}
          columns={[
            { header: t('GatewayInterfacesTab.columns.ipv6Address'), accessorKey: 'ipv6' },
            { header: t('GatewayInterfacesTab.columns.mac'), accessorKey: 'mac' },
            { header: t('GatewayInterfacesTab.columns.interface'), accessorKey: 'interface' },
            { header: t('GatewayInterfacesTab.columns.expire'), accessorKey: 'expire' },
          ] as DataTableColumn<any>[]}
          searchable
          embedded
        />
      </Card>

      {/* ─── Network Bridges ────────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayInterfacesTab.bridges.title')}</CardTitle>
          <CardDescription>{t('GatewayInterfacesTab.bridges.description')}</CardDescription>
        </CardHeader>
        {bridgesLoading ? (
          <CardContent><div className="flex items-center gap-2 text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewayInterfacesTab.bridges.loading')}</div></CardContent>
        ) : (() => {
          const bridges = bridgesData?.data?.bridges || [];
          return bridges.length === 0 ? (
            <CardContent>{readNotice('bridges') ?? <p className="text-muted-foreground text-sm">{t('GatewayInterfacesTab.bridges.empty')}</p>}</CardContent>
          ) : (
            <DataTable
              data={bridges} emptyState={tableEmpty('bridges')}
              isLoading={bridgesLoading}
              columns={[
                // OPNsense sends `description`, pfSense `descr`. No adapter sends a link-local address, and pfSense's
                // bridge id is the device name again, so neither has a column.
                { header: t('GatewayInterfacesTab.columns.device'), accessorKey: 'device' },
                { id: 'description', header: t('GatewayInterfacesTab.columns.description'), accessorFn: (r: any) => r.description || r.descr || '-' },
                { id: 'members', header: t('GatewayInterfacesTab.columns.members'), accessorFn: (r: any) => (Array.isArray(r.members) ? r.members.join(', ') : r.members) || '-' },
              ] as DataTableColumn<any>[]}
              searchable
              embedded
            />
          );
        })()}
      </Card>

      {/* Flush ARP Confirmation */}
      <AlertDialog open={showFlushArp} onOpenChange={setShowFlushArp}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('GatewayInterfacesTab.flushArpDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('GatewayInterfacesTab.flushArpDialog.description')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('GatewayInterfacesTab.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                onFlushArp?.();
                setShowFlushArp(false);
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('GatewayInterfacesTab.actions.flushArp')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
