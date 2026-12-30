// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayDhcpTab · DHCP leases, static mappings, Kea subnets/leases, DHCP relay.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * dhcpColumns and dhcpStaticColumns definitions (only used here) and receives
 * all data, loading flags, and add/edit/delete callbacks via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { useTranslation } from 'react-i18next';
import { Activity, Globe, Pencil, Pin, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Skeleton } from '@/components/ui/skeleton';
import { useGatewayReadNotice, useGatewayTableEmpty } from './useGatewayNotSupported';
import { flagOn } from '@/lib/vendorFlag';
import { vendorWord } from './vendorWords';
import { deviceTime, deviceTimeOrder } from '@/lib/zonedTime';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { reservationName } from './gatewayRowNames';

/** Kea's lease states: 0 default (active), 1 declined, 2 expired-reclaimed. */
const KEA_LEASE_STATES: Record<string, string> = { '0': 'active', '1': 'declined', '2': 'expired' };

function keaLeaseState(state: unknown): string | null {
  if (state === null || state === undefined || state === '') return null;
  return KEA_LEASE_STATES[String(state)] ?? null;
}

const filled = (rows: any[], ...keys: string[]) => rows.some((r) => keys.some((k) => r?.[k] !== undefined && r?.[k] !== null && r?.[k] !== ''));

export interface GatewayDhcpTabProps {
  dhcpLeases: any[];
  dhcpLoading: boolean;
  dhcpStatic: any[];
  dhcpStaticLoading: boolean;
  keaSubnetsData: any;
  keaSubnetsLoading: boolean;
  keaLeasesData: any;
  keaLeasesLoading: boolean;
  /** Kea DHCPv6 subnets (OPNsense `dhcpv6/searchSubnet`). */
  keaV6SubnetsData?: any;
  keaV6SubnetsLoading?: boolean;
  /** Kea DHCPv4 static reservations (OPNsense `searchReservation`). */
  keaReservationsData?: any;
  keaReservationsLoading?: boolean;
  dhcpRelayData: any;
  dhcpRelayLoading: boolean;
  onAddStatic: () => void;
  onEditStatic: (item: any) => void;
  onDeleteStatic: (item: any, vid: string) => void;
}

export function GatewayDhcpTab({
  dhcpLeases,
  dhcpLoading,
  dhcpStatic,
  dhcpStaticLoading,
  keaSubnetsData,
  keaSubnetsLoading,
  keaLeasesData,
  keaLeasesLoading,
  keaReservationsData,
  keaReservationsLoading,
  keaV6SubnetsData,
  keaV6SubnetsLoading,
  dhcpRelayData,
  dhcpRelayLoading,
  onAddStatic,
  onEditStatic,
  onDeleteStatic,
}: GatewayDhcpTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const readNotice = useGatewayReadNotice();
  const tableEmpty = useGatewayTableEmpty();

  const dhcpColumns: DataTableColumn<any>[] = [
    { id: 'ip', header: t('GatewayDhcpTab.leases.columns.ipAddress'), accessorFn: (r: any) => r.ip_address || r.address || '-', sortable: true },
    { id: 'mac', header: t('GatewayDhcpTab.leases.columns.mac'), accessorFn: (r: any) => r.mac_address || r.mac || '-' },
    { id: 'hostname', header: t('GatewayDhcpTab.leases.columns.hostname'), accessorFn: (r: any) => r.hostname || r.host_name || '-' },
    { id: 'interface', header: t('GatewayDhcpTab.leases.columns.interface'), accessorFn: (r: any) => r.interface_name || r.interface || '-' },
    { id: 'status', header: t('GatewayDhcpTab.leases.columns.status'), cell: (r: any) => {
      const active = r.status === 'active' || r.binding_state === 'active';
      return <Badge variant={active ? 'default' : 'secondary'}>{vendorWord(t, 'lease', r.status || r.binding_state) || t('GatewayDhcpTab.leases.unknownStatus')}</Badge>;
    }},
    // OPNsense 26.x sends a lease end as a UTC ISO time (_lease_end), OpenWrt as epoch seconds: shown as a date.
    { id: 'ends', header: t('GatewayDhcpTab.leases.columns.expires'), accessorFn: (r: any) => deviceTimeOrder(r.ends || r.expires), className: 'min-w-36', cell: (r: any) => deviceTime(r.ends || r.expires) },
  ];

  const dhcpStaticColumns: DataTableColumn<any>[] = [
    { id: 'mac', header: t('GatewayDhcpTab.static.columns.mac'), accessorFn: (r: any) => r.mac_address || r.mac || '-', sortable: true },
    { id: 'ip', header: t('GatewayDhcpTab.static.columns.ip'), accessorFn: (r: any) => r.ip_address || r.ipaddr || r.ip || '-' },
    { id: 'hostname', header: t('GatewayDhcpTab.static.columns.hostname'), accessorFn: (r: any) => r.hostname || '-' },
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayDhcpTab.static.columns.description'), accessorFn: (r: any) => r.description || '-' },
    // pfSense names it by the DHCP server that holds the mapping (`parent_id`).
    { id: 'interface', header: t('GatewayDhcpTab.static.columns.interface'), accessorFn: (r: any) => r.interface_name || r.interface || r.parent_id || '-' },
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = r.uuid || r.id;
      return (
        <div className="flex items-center gap-1">
          <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: reservationName(r) || vid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditStatic(r)}><Pencil className="h-3.5 w-3.5" /></Button>
          {vid && <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: reservationName(r) || vid })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeleteStatic(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>}
        </div>
      );
    }},
  ];

  return (
    <>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayDhcpTab.leases.title')}</CardTitle>
          <CardDescription>{t('GatewayDhcpTab.leases.description')}</CardDescription>
        </CardHeader>
        <DataTable data={dhcpLeases} emptyState={tableEmpty('dhcp')} columns={dhcpColumns} isLoading={dhcpLoading} searchable searchPlaceholder={t('GatewayDhcpTab.leases.searchPlaceholder')} embedded />
      </Card>
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle>{t('GatewayDhcpTab.static.title')}</CardTitle>
              <CardDescription>{t('GatewayDhcpTab.static.description')}</CardDescription>
            </div>
            <Button disabled={!mayWrite} size="sm" onClick={onAddStatic}>
              <Plus className="h-4 w-4 mr-1" /> {t('GatewayDhcpTab.static.addMapping')}
            </Button>
          </div>
        </CardHeader>
        <DataTable data={dhcpStatic} emptyState={tableEmpty('dhcp-static')} columns={dhcpStaticColumns} isLoading={dhcpStaticLoading} searchable searchPlaceholder={t('GatewayDhcpTab.static.searchPlaceholder')} embedded />
      </Card>

      {/* Kea DHCPv4 Subnets */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Globe className="h-4 w-4" /> {t('GatewayDhcpTab.keaSubnets.title')}</CardTitle>
          <CardDescription>{t('GatewayDhcpTab.keaSubnets.description')}</CardDescription>
        </CardHeader>
        {keaSubnetsLoading ? (
          <CardContent><Skeleton className="h-20" /></CardContent>
        ) : (() => {
          const subnets = keaSubnetsData?.data?.kea_dhcpv4_subnets || [];
          // The OPNsense adapter sends subnet, description and pools; the other columns show when a row has them.
          const hasIface = filled(subnets, 'interface');
          const hasGateway = filled(subnets, 'gateway', 'option_routers');
          const hasDns = filled(subnets, 'dns_servers', 'option_domain_name_servers');
          return (
            <CardContent>
              {subnets.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.subnet')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.description')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.pools')}</th>
                      {hasIface && <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.interface')}</th>}
                      {hasGateway && <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.gateway')}</th>}
                      {hasDns && <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.dnsServers')}</th>}
                    </tr></thead>
                    <tbody>
                      {subnets.map((s: any, i: number) => (
                        <tr key={i} className="border-b last:border-0">
                          <td className="px-3 py-2 font-mono text-xs">{s.subnet || '-'}</td>
                          <td className="px-3 py-2">{s.description || '-'}</td>
                          <td className="px-3 py-2 font-mono text-xs">{s.pools || '-'}</td>
                          {hasIface && <td className="px-3 py-2">{s.interface || '-'}</td>}
                          {hasGateway && <td className="px-3 py-2 font-mono text-xs">{s.gateway || s.option_routers || '-'}</td>}
                          {hasDns && <td className="px-3 py-2 font-mono text-xs">{s.dns_servers || s.option_domain_name_servers || '-'}</td>}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                readNotice('kea-dhcpv4-subnets') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewayDhcpTab.keaSubnets.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* Kea DHCPv6 subnets: the adapter sends subnet, description, interface, pools and prefix delegation pools */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Globe className="h-4 w-4" /> {t('GatewayDhcpTab.keaV6Subnets.title')}</CardTitle>
          <CardDescription>{t('GatewayDhcpTab.keaV6Subnets.description')}</CardDescription>
        </CardHeader>
        {keaV6SubnetsLoading ? (
          <CardContent><Skeleton className="h-20" /></CardContent>
        ) : (() => {
          const subnets: any[] = keaV6SubnetsData?.data?.kea_dhcpv6_subnets || [];
          const hasIface = filled(subnets, 'interface');
          const hasPd = filled(subnets, 'pd_pools');
          return (
            <CardContent>
              {subnets.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.subnet')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.description')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.pools')}</th>
                      {hasPd && <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaV6Subnets.columns.pdPools')}</th>}
                      {hasIface && <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaSubnets.columns.interface')}</th>}
                    </tr></thead>
                    <tbody>
                      {subnets.map((s: any, i: number) => (
                        <tr key={s.uuid || i} className="border-b last:border-0">
                          <td className="px-3 py-2 font-mono text-xs">{s.subnet || '-'}</td>
                          <td className="px-3 py-2">{s.description || '-'}</td>
                          <td className="px-3 py-2 font-mono text-xs">{s.pools || '-'}</td>
                          {hasPd && <td className="px-3 py-2 font-mono text-xs">{s.pd_pools || '-'}</td>}
                          {hasIface && <td className="px-3 py-2">{s.interface || '-'}</td>}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                readNotice('kea-dhcpv6-subnets') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewayDhcpTab.keaV6Subnets.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* Kea DHCP Leases */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Activity className="h-4 w-4" /> {t('GatewayDhcpTab.keaLeases.title')}</CardTitle>
          <CardDescription>{t('GatewayDhcpTab.keaLeases.description')}</CardDescription>
        </CardHeader>
        {keaLeasesLoading ? (
          <CardContent><Skeleton className="h-20" /></CardContent>
        ) : (() => {
          const leases = keaLeasesData?.data?.kea_leases || [];
          return (
            <CardContent>
              {leases.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaLeases.columns.ipAddress')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaLeases.columns.macAddress')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaLeases.columns.hostname')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaLeases.columns.state')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaLeases.columns.expires')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaLeases.columns.subnetId')}</th>
                    </tr></thead>
                    <tbody>
                      {leases.map((l: any, i: number) => (
                        <tr key={i} className="border-b last:border-0">
                          <td className="px-3 py-2 font-mono text-xs">{l.address || l.ip_address || '-'}</td>
                          <td className="px-3 py-2 font-mono text-xs">{l.hwaddr || l.hw_address || l.mac || '-'}</td>
                          <td className="px-3 py-2">{l.hostname || '-'}</td>
                          <td className="px-3 py-2">{(() => {
                            const state = keaLeaseState(l.state);
                            if (!state) return l.state === '' || l.state == null ? '-' : String(l.state);
                            return <Badge variant={state === 'active' ? 'default' : 'secondary'}>{t(`GatewayDhcpTab.keaLeases.states.${state}`)}</Badge>;
                          })()}</td>
                          {/* Kea's expire is epoch seconds; valid_lifetime is a length, not a time, so it is not shown as one. */}
                          <td className="min-w-28 px-3 py-2 text-xs">{deviceTime(l.expire)}</td>
                          <td className="px-3 py-2">{l.subnet_id || '-'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                readNotice('kea-dhcpv4-leases') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewayDhcpTab.keaLeases.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* Kea static reservations */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Pin className="h-4 w-4" /> {t('GatewayDhcpTab.keaReservations.title')}</CardTitle>
          <CardDescription>{t('GatewayDhcpTab.keaReservations.description')}</CardDescription>
        </CardHeader>
        {keaReservationsLoading ? (
          <CardContent><Skeleton className="h-20" /></CardContent>
        ) : (() => {
          const reservations: any[] = keaReservationsData?.data?.kea_reservations || [];
          // A reservation names its subnet by uuid; show the subnet's address when the subnets read has it.
          const subnetByUuid = new Map<string, string>(
            (keaSubnetsData?.data?.kea_dhcpv4_subnets || []).filter((s: any) => s?.uuid && s?.subnet).map((s: any) => [String(s.uuid), String(s.subnet)]),
          );
          const hasDescription = filled(reservations, 'description');
          return (
            <CardContent>
              {reservations.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaReservations.columns.ipAddress')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaReservations.columns.macAddress')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaReservations.columns.hostname')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaReservations.columns.subnet')}</th>
                      {hasDescription && <th className="px-3 py-2 font-medium">{t('GatewayDhcpTab.keaReservations.columns.description')}</th>}
                    </tr></thead>
                    <tbody>
                      {reservations.map((r: any, i: number) => (
                        <tr key={r.uuid || i} className="border-b last:border-0">
                          <td className="px-3 py-2 font-mono text-xs">{r.ip_address || '-'}</td>
                          <td className="px-3 py-2 font-mono text-xs">{r.hw_address || '-'}</td>
                          <td className="px-3 py-2">{r.hostname || '-'}</td>
                          <td className="px-3 py-2 font-mono text-xs">{subnetByUuid.get(String(r.subnet)) || r.subnet || '-'}</td>
                          {hasDescription && <td className="px-3 py-2">{r.description || '-'}</td>}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                readNotice('kea-dhcpv4-reservations') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewayDhcpTab.keaReservations.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* ─── DHCP Relay ─────────────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayDhcpTab.relay.title')}</CardTitle>
          <CardDescription>{t('GatewayDhcpTab.relay.description')}</CardDescription>
        </CardHeader>
        {dhcpRelayLoading ? (
          <CardContent><div className="flex items-center gap-2 text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewayDhcpTab.relay.loading')}</div></CardContent>
        ) : (() => {
          // An unread relay is not a disabled one.
          const notice = dhcpRelayData?.data?.dhcp_relay ? undefined : readNotice('dhcp-relay');
          if (notice) return <CardContent>{notice}</CardContent>;
          const relay = dhcpRelayData?.data?.dhcp_relay || {};
          const relayEnabled = flagOn(relay.enabled);
          const destinations = Array.isArray(relay.destinations) ? relay.destinations : [];
          return (
            <CardContent>
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t('GatewayDhcpTab.relay.status')}</dt>
                  <dd><Badge variant={relayEnabled ? 'default' : 'secondary'}>{relayEnabled ? t('GatewayDhcpTab.relay.enabled') : t('GatewayDhcpTab.relay.disabled')}</Badge></dd>
                </div>
                {destinations.length > 0 && (
                  <>
                    <div>
                      <dt className="text-muted-foreground">{t('GatewayDhcpTab.relay.relayServers')}</dt>
                      <dd className="font-mono text-xs">{destinations.map((d: any) => d.server || d.address || d.destination || d).filter(Boolean).join(', ') || '-'}</dd>
                    </div>
                    <div>
                      <dt className="text-muted-foreground">{t('GatewayDhcpTab.relay.interface')}</dt>
                      <dd className="font-mono text-xs">{destinations.map((d: any) => d.interface).filter(Boolean).join(', ') || '-'}</dd>
                    </div>
                  </>
                )}
              </dl>
            </CardContent>
          );
        })()}
      </Card>
    </>
  );
}
