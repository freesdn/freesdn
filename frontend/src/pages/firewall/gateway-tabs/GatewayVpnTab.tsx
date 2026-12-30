// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayVpnTab · WireGuard servers/peers + handshakes, OpenVPN instances +
 * sessions, IPsec tunnels + live status, Tailscale, and a raw VPN fallback panel.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns the
 * wgServerColumns, wgPeerColumns, and ipsecColumns definitions (only used here)
 * and receives all data plus the various add/delete/connect/apply callbacks
 * via props.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { hostPort } from '@/lib/hostUrl';
import { GatewayLiveReadNotice } from './GatewayLiveReadNotice';
import { NetbirdCard, TailnetDetails, type NetbirdStatus } from './GatewayMeshPanels';
import { useTranslation } from 'react-i18next';
import {
  Activity,
  Globe,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Shield,
  Square,
  Trash2,
  XCircle,
  Pencil,
} from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { filledColumns } from '@/lib/filledColumns';
import { Skeleton } from '@/components/ui/skeleton';
import { useGatewayReadNotice, useGatewayTableEmpty } from './useGatewayNotSupported';
import { transferBytes } from './transferBytes';
import { rowWriteId } from './gatewayRowForms';
import { formatDateTime } from '@/lib/formatLocale';
import { zonedTime } from '@/lib/zonedTime';
import { formatUnit } from '@/lib/duration';
import { formatBytes } from '@/lib/bytes';
import { ObjectView } from '@/components/object-view/ObjectView';
import { flagOn } from '@/lib/vendorFlag';
import { DESCRIPTION_COLUMN } from './gatewayColumns';
import { YesNoIcon } from './YesNoIcon';

export interface GatewayVpnTabProps {
  // WireGuard
  wgServers: any[];
  wgPeers: any[];
  wgLoading: boolean;
  wgHandshakesData: any;
  onAddWgServer: () => void;
  onAddWgPeer: () => void;
  onDeleteWgServer: (server: any, vid: string) => void;
  /** Set only for a vendor whose WireGuard servers and peers FreeSDN can change (OPNsense, pfSense). */
  onEditWgServer?: (item: any) => void;
  onEditWgPeer?: (item: any) => void;
  onDeleteWgPeer: (peer: any, vid: string) => void;
  // OpenVPN
  ovpnInstances: any[];
  ovpnSessions: any[];
  ovpnLoading: boolean;
  onAddOvpn: () => void;
  onDeleteOvpnInstance: (inst: any) => void;
  /** OPNsense and pfSense change an instance in place; other vendors leave the button out. */
  onEditOvpnInstance?: (inst: any) => void;
  onKillOvpnSession: (session: any) => void;
  // IPsec
  ipsecPhase1: any[];
  ipsecPhase2: any[];
  ipsecLoading: boolean;
  ipsecStatusData: any;
  onApplyIpsec?: () => void;
  /** Left out where the gateway cannot connect or disconnect a tunnel (MikroTik reads IPsec only). */
  onConnectIpsec?: (vid: string) => void;
  onDisconnectIpsec?: (vid: string) => void;
  // Tailscale
  tailscaleData: any;
  tailscaleLoading: boolean;
  tailscaleError?: boolean;
  onRetryTailscale?: () => void;
  // NetBird (absent: the card is not shown)
  netbirdData?: any;
  netbirdLoading?: boolean;
  netbirdError?: boolean;
  onRetryNetbird?: () => void;
  // Raw VPN fallback
  vpn: any;
  vpnLoading: boolean;
  vpnError?: boolean;
  onRetryVpn?: () => void;
  /** The cards to show (all by default). MikroTik reads WireGuard, OpenVPN and IPsec (since 1502b01c2); not Tailscale. */
  sections?: ReadonlyArray<GatewayVpnSection>;
  /**
   * Whether the gateway takes WireGuard and OpenVPN configuration writes from this page (default true). MikroTik
   * does not (it ends an OpenVPN session, nothing else), so its cards offer no add or delete that would fail.
   */
  configWrites?: boolean;
}

export type GatewayVpnSection = 'wireguard' | 'openvpn' | 'ipsec' | 'tailscale' | 'netbird' | 'raw';


/** An IPsec phase 1's address family as OPNsense and pfSense store it (inet, inet6, inet46), in plain words. */
function ipFamilyLabel(value: unknown): string {
  const v = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!v) return '-';
  return ({ inet: 'IPv4', inet6: 'IPv6', inet46: 'IPv4 + IPv6' } as Record<string, string>)[v] ?? String(value);
}

/** ikev1 / ikev2 as written in the IKE standards; "ike" (either, the initiator's choice) and others as they are. */
function ikeVersionLabel(value: unknown): string {
  const v = typeof value === 'string' ? value.trim() : '';
  if (!v) return '-';
  return /^ikev[12]$/i.test(v) ? `IKEv${v.slice(-1)}` : v;
}

const IPSEC_STATUS_FIELDS = [
  'src',
  'dst',
  'dir',
  'proto',
  'spi',
  'reqid',
  'connection',
  'state',
  'version',
  'local_host',
  'local_id',
  'remote_host',
  'remote_id',
  'encryption',
  'integrity',
  'dh_group',
  'established',
  'child_sas',
] as const;

/** The kinds of tunnels a gateway can leave out of its answer (`unread`), by their own names. */
const VPN_KINDS: Record<string, string> = { ipsec: 'IPsec', wireguard: 'WireGuard', openvpn: 'OpenVPN', l2tp: 'L2TP', pptp: 'PPTP' };

export function GatewayVpnTab({
  wgServers,
  wgPeers,
  wgLoading,
  wgHandshakesData,
  onAddWgServer,
  onAddWgPeer,
  onDeleteWgServer,
  onEditWgServer,
  onEditWgPeer,
  onDeleteWgPeer,
  ovpnInstances,
  ovpnSessions,
  ovpnLoading,
  onAddOvpn,
  onDeleteOvpnInstance,
  onEditOvpnInstance,
  onKillOvpnSession,
  ipsecPhase1,
  ipsecPhase2,
  ipsecLoading,
  ipsecStatusData,
  onApplyIpsec,
  onConnectIpsec,
  onDisconnectIpsec,
  tailscaleData,
  tailscaleLoading,
  tailscaleError,
  onRetryTailscale,
  netbirdData,
  netbirdLoading = false,
  netbirdError,
  onRetryNetbird,
  vpn,
  vpnLoading,
  vpnError,
  onRetryVpn,
  sections,
  configWrites = true,
}: GatewayVpnTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const show = (section: GatewayVpnSection) => !sections || sections.includes(section);
  // The IPsec live status rows keep the device's keys (OPNsense's setkey columns, pfSense's SA fields); the ones
  // known here read as names, the device's key stays as the tooltip.
  const ipsecFieldLabels = Object.fromEntries(
    IPSEC_STATUS_FIELDS.map((k) => [k, t(`GatewayVpnTab.ipsecStatus.fields.${k}`)]),
  );
  const readNotice = useGatewayReadNotice();
  const tableEmpty = useGatewayTableEmpty();

  // A peer needs the other side's whole public key: shown cut by CSS (the title holds it all) with a copy button,
  // where the peer column used to print its first 16 characters and the server column was missing.
  const publicKeyCell = (r: any) => {
    const key = typeof r.public_key === 'string' ? r.public_key : '';
    return key ? (
      <div className="flex min-w-0 items-center gap-1">
        <span className="max-w-[10rem] truncate font-mono text-xs" title={key}>{key}</span>
        <CopyButton value={key} className="h-6 w-6 shrink-0" aria-label={r.name ? t('GatewayVpnTab.copyPublicKeyOf', { name: r.name }) : t('GatewayVpnTab.copyPublicKey')} />
      </div>
    ) : '-';
  };

  const wgServerColumns: DataTableColumn<any>[] = [
    { id: 'name', header: t('GatewayVpnTab.columns.name'), accessorFn: (r: any) => r.name || '-', sortable: true },
    { id: 'port', header: t('GatewayVpnTab.columns.port'), accessorFn: (r: any) => r.listen_port || r.port || '-' },
    { id: 'pubkey', header: t('GatewayVpnTab.columns.publicKey'), accessorFn: (r: any) => r.public_key || '', cell: publicKeyCell },
    { id: 'address', header: t('GatewayVpnTab.columns.tunnelAddress'), accessorFn: (r: any) => {
      const a = r.tunnel_address || r.tunneladdress;
      return Array.isArray(a) ? a.join(', ') : a || '-';
    }},
    { id: 'enabled', header: t('GatewayVpnTab.columns.enabled'), cell: (r: any) => {
      const enabled = flagOn(r.enabled, true);
      return <YesNoIcon yes={enabled} />;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = rowWriteId(r);
      return vid && configWrites ? (
        <div className="flex justify-end">
          {onEditWgServer && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.name || vid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditWgServer(r)}><Pencil className="h-3.5 w-3.5" /></Button>}
          <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.name || vid })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeleteWgServer(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>
        </div>
      ) : null;
    }},
  ];

  const wgPeerColumns: DataTableColumn<any>[] = [
    { id: 'name', header: t('GatewayVpnTab.columns.name'), accessorFn: (r: any) => r.name || '-', sortable: true },
    { id: 'pubkey', header: t('GatewayVpnTab.columns.publicKey'), accessorFn: (r: any) => r.public_key || '', cell: publicKeyCell },
    { id: 'allowed', header: t('GatewayVpnTab.columns.allowedIps'), accessorFn: (r: any) => {
      // The OPNsense and pfSense adapters name a peer's allowed IPs tunnel_address.
      const a = r.allowed_ips || r.allowedips || r.tunnel_address;
      return Array.isArray(a) ? a.join(', ') : a || '-';
    }},
    { id: 'endpoint', header: t('GatewayVpnTab.columns.endpoint'), accessorFn: (r: any) => {
      if (r.endpoint) return r.endpoint;
      const host = r.endpoint_address || r.server_address;
      const port = r.endpoint_port || r.server_port;
      return host ? hostPort(host, port || null) : '-';
    }},
    { id: 'keepalive', header: t('GatewayVpnTab.columns.keepalive'), accessorFn: (r: any) => Number(r.keepalive) || 0, cell: (r: any) => r.keepalive ? formatUnit(r.keepalive, 'second') : '-' },
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = rowWriteId(r);
      return vid && configWrites ? (
        <div className="flex justify-end">
          {onEditWgPeer && <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: r.name || vid })} title={t('common:edit')} variant="ghost" size="sm" onClick={() => onEditWgPeer(r)}><Pencil className="h-3.5 w-3.5" /></Button>}
          <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: r.name || vid })} title={t('common:delete')} variant="ghost" size="sm" onClick={() => onDeleteWgPeer(r, vid)}><Trash2 className="h-3.5 w-3.5 text-destructive" /></Button>
        </div>
      ) : null;
    }},
  ];

  const ipsecColumns: DataTableColumn<any>[] = [
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayVpnTab.columns.description'), accessorFn: (r: any) => r.description || r.descr || '-', sortable: true },
    { id: 'remote', header: t('GatewayVpnTab.columns.remote'), accessorFn: (r: any) => r.remote_gateway || r.remote || '-' },
    { id: 'ike', header: t('GatewayVpnTab.columns.ike'), accessorFn: (r: any) => ikeVersionLabel(r.ike_version || r.iketype) },
    { id: 'protocol', header: t('GatewayVpnTab.columns.protocol'), accessorFn: (r: any) => ipFamilyLabel(r.protocol) },
    { id: 'status', header: t('GatewayVpnTab.columns.status'), cell: (r: any) => {
      const connected = r.connected || r.status === 'connected' || r.status === 'established';
      // OPNsense's own tunnel table does not say whether a tunnel is up.
      if (r.connected == null && !r.status) return <Badge variant="outline">{t('GatewayVpnTab.status.unknown')}</Badge>;
      return <Badge variant={connected ? 'default' : 'secondary'}>{connected ? t('GatewayVpnTab.status.connected') : t('GatewayVpnTab.status.disconnected')}</Badge>;
    }},
    { id: 'actions', header: '', cell: (r: any) => {
      const vid = r.uuid || r.id || r.ikeid;
      if (!vid || !onConnectIpsec || !onDisconnectIpsec) return null;
      const name = r.description || r.descr || r.remote_gateway || r.remote || vid;
      const connected = r.connected || r.status === 'connected' || r.status === 'established';
      return connected ? (
        <Button disabled={!mayWrite} variant="ghost" size="sm" aria-label={t('GatewayWords.row.named', { action: t('GatewayVpnTab.actions.disconnect'), name: name })} onClick={() => onDisconnectIpsec(vid)}>
          <Square className="h-3.5 w-3.5 mr-1" /> {t('GatewayVpnTab.actions.disconnect')}
        </Button>
      ) : (
        <Button disabled={!mayWrite} variant="ghost" size="sm" aria-label={t('GatewayWords.row.named', { action: t('GatewayVpnTab.actions.connect'), name: name })} onClick={() => onConnectIpsec(vid)}>
          <Play className="h-3.5 w-3.5 mr-1" /> {t('GatewayVpnTab.actions.connect')}
        </Button>
      );
    }},
  ];

  // A phase 2 (an OPNsense Connection's child) comes up with its tunnel; OPNsense connects and disconnects a
  // tunnel, not a child on its own, so a phase 2 row has no actions and no status of its own. It names the networks
  // it carries (it used the phase 1 columns, so Remote, IKE and Protocol read "-" and every row said Disconnected).
  const subnet = (v: any): string => {
    if (typeof v === 'string') return v;
    if (v && typeof v === 'object' && v.address) return v.netbits ? `${v.address}/${v.netbits}` : String(v.address);
    return '';
  };
  // MikroTik sends connected_since as UTC ISO ("...Z"): show it in the reader's time. OPNsense and pfSense send the
  // box's local time with no zone, which cannot be converted, so it stays as given.
  const ipsecPhase2Columns: DataTableColumn<any>[] = [
    { id: 'description', className: DESCRIPTION_COLUMN, headerClassName: DESCRIPTION_COLUMN, header: t('GatewayVpnTab.columns.description'), accessorFn: (r: any) => r.description || r.descr || '-', sortable: true },
    { id: 'local', header: t('GatewayVpnTab.columns.localNetwork'), accessorFn: (r: any) => subnet(r.local_subnet) || subnet(r.local_ts) || subnet(r.localid) || subnet(r.local) || '-' },
    { id: 'remote', header: t('GatewayVpnTab.columns.remoteNetwork'), accessorFn: (r: any) => subnet(r.remote_subnet) || subnet(r.remote_ts) || subnet(r.remoteid) || subnet(r.remote) || '-' },
    { id: 'mode', header: t('GatewayVpnTab.columns.mode'), accessorFn: (r: any) => r.mode || '-' },
    { id: 'proposal', header: t('GatewayVpnTab.columns.proposal'), accessorFn: (r: any) => r.proposal || r.esp_proposals || '-' },
  ];

  return (
    <>
      {show('wireguard') && (<>
      {/* WireGuard */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2"><Lock className="h-4 w-4" /> {t('GatewayVpnTab.wireguard.title')}</CardTitle>
              <CardDescription>{t('GatewayVpnTab.wireguard.description')}</CardDescription>
            </div>
            {configWrites && (
              <div className="flex gap-1">
                <Button disabled={!mayWrite} size="sm" variant="outline" onClick={onAddWgServer}><Plus className="h-4 w-4 mr-1" /> {t('GatewayVpnTab.actions.server')}</Button>
                <Button disabled={!mayWrite} size="sm" variant="outline" onClick={onAddWgPeer}><Plus className="h-4 w-4 mr-1" /> {t('GatewayVpnTab.actions.peer')}</Button>
              </div>
            )}
          </div>
        </CardHeader>
        {wgLoading ? (
          <CardContent><Skeleton className="h-24" /></CardContent>
        ) : (
          <>
            {wgServers.length > 0 && (
              <div className="px-4 pb-2">
                <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayVpnTab.wireguard.servers')}</p>
                <DataTable embedded data={wgServers} emptyState={tableEmpty('wireguard')} columns={wgServerColumns} />
              </div>
            )}
            {wgPeers.length > 0 && (
              <div className="px-4 pb-4">
                <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayVpnTab.wireguard.peers')}</p>
                <DataTable embedded data={wgPeers} emptyState={tableEmpty('wireguard')} columns={wgPeerColumns} />
              </div>
            )}
            {wgServers.length === 0 && wgPeers.length === 0 && (
              <CardContent noOffset>{readNotice('wireguard') ?? <p className="text-sm text-muted-foreground py-4 text-center">{t('GatewayVpnTab.wireguard.empty')}</p>}</CardContent>
            )}
          </>
        )}
      </Card>

      {/* WireGuard Handshakes */}
      {wgHandshakesData?.data?.handshakes && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle className="flex items-center gap-2"><Activity className="h-4 w-4" /> {t('GatewayVpnTab.handshakes.title')}</CardTitle>
            <CardDescription>{t('GatewayVpnTab.handshakes.description')}</CardDescription>
          </CardHeader>
          <DataTable
            embedded
            data={wgHandshakesData.data.handshakes} emptyState={tableEmpty('wg-handshakes')}
            columns={[
              { id: 'peer', header: t('GatewayVpnTab.columns.peer'), accessorKey: 'peer' },
              { id: 'endpoint', header: t('GatewayVpnTab.columns.endpoint'), accessorFn: (r: any) => r.endpoint || '-' },
              { id: 'last_handshake', header: t('GatewayVpnTab.columns.lastHandshake'), accessorKey: 'latest_handshake', cell: (r: any) => {
                // Epoch seconds; null (or 0, as `wg show` prints it) is a peer that never completed one.
                const ts = r.latest_handshake;
                return <span className="text-sm">{ts ? formatDateTime(new Date(ts * 1000)) : t('GatewayVpnTab.handshakes.never')}</span>;
              }},
              // The adapters send OPNsense's words: online while the last handshake is younger than a session.
              { id: 'status', header: t('GatewayVpnTab.columns.status'), accessorKey: 'status', cell: (r: any) => {
                const s = typeof r.status === 'string' ? r.status.trim().toLowerCase() : '';
                if (s === 'online' || s === 'offline') {
                  return <Badge variant={s === 'online' ? 'default' : 'secondary'}>{t(`GatewayVpnTab.status.${s}`)}</Badge>;
                }
                return <span className="text-sm">{s ? r.status : '-'}</span>;
              }},
              { id: 'transfer_rx', header: t('GatewayVpnTab.columns.transferRx'), accessorKey: 'transfer_rx', cell: (r: any) => <span className="text-sm tabular-nums">{transferBytes(r.transfer_rx)}</span> },
              { id: 'transfer_tx', header: t('GatewayVpnTab.columns.transferTx'), accessorKey: 'transfer_tx', cell: (r: any) => <span className="text-sm tabular-nums">{transferBytes(r.transfer_tx)}</span> },
            ] as DataTableColumn<any>[]}
          />
        </Card>
      )}
      </>)}

      {show('openvpn') && (
      /* OpenVPN */
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2"><Globe className="h-4 w-4" /> {t('GatewayVpnTab.openvpn.title')}</CardTitle>
              {/* No count without an answer: "0 instances, 0 active sessions" read as none. */}
              {!ovpnLoading && (ovpnInstances.length > 0 || !readNotice('openvpn')) && <CardDescription>{t('GatewayVpnTab.openvpn.summary', {
                instances: t('GatewayVpnTab.openvpn.instanceCount', { count: ovpnInstances.length }),
                sessions: t('GatewayVpnTab.openvpn.sessionCount', { count: ovpnSessions.length }),
              })}</CardDescription>}
            </div>
            {configWrites && <Button disabled={!mayWrite} size="sm" variant="outline" onClick={onAddOvpn}><Plus className="h-4 w-4 mr-1" /> {t('GatewayVpnTab.actions.instance')}</Button>}
          </div>
        </CardHeader>
        {ovpnLoading ? (
          <CardContent><Skeleton className="h-24" /></CardContent>
        ) : (
          <CardContent>
            {ovpnInstances.length > 0 ? (
              <div className="space-y-3">
                {ovpnInstances.map((inst: any, i: number) => {
                  const instName = inst.description || inst.name || t('GatewayVpnTab.openvpn.instanceFallback', { index: i + 1 });
                  return (
                  <div key={i} className="p-3 rounded-lg border">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-sm">{instName}</span>
                      <div className="flex items-center gap-1">
                      <Badge variant={flagOn(inst.enabled, true) ? 'default' : 'secondary'}>
                        {t(`GatewayVpnTab.openvpn.roles.${inst.role === 'client' ? 'client' : 'server'}`)} · {flagOn(inst.enabled, true) ? t('GatewayVpnTab.status.active') : t('GatewayVpnTab.status.disabled')}
                      </Badge>
                      {configWrites && onEditOvpnInstance && rowWriteId(inst) && (
                        <Button disabled={!mayWrite} aria-label={t('common:editNamed', { name: instName })} title={t('common:edit')} variant="ghost" size="sm" className="ml-1" onClick={() => onEditOvpnInstance(inst)}>
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                      )}
                      {configWrites && (inst.uuid || inst.id) && (
                        <Button disabled={!mayWrite} aria-label={t('common:deleteNamed', { name: instName })} title={t('common:delete')} variant="ghost" size="sm" className="ml-1" onClick={() => onDeleteOvpnInstance(inst)}>
                          <Trash2 className="h-3.5 w-3.5 text-destructive" />
                        </Button>
                      )}
                      </div>
                    </div>
                    {/* pfSense's mode (server_tls_user...) in pfSense's own words; an unknown one as sent. */}
                    {typeof inst.mode === 'string' && inst.mode && (
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('GatewayVpnTab.openvpn.mode')}: {t(`GatewayVpnTab.openvpn.modes.${inst.mode}`, { defaultValue: inst.mode })}
                      </p>
                    )}
                    {(inst.tunnel_network || inst.server) && <p className="text-xs text-muted-foreground mt-1">{t('GatewayVpnTab.openvpn.tunnel')}: {inst.tunnel_network || inst.server}</p>}
                    {inst.proto && <p className="text-xs text-muted-foreground">{t('GatewayVpnTab.openvpn.protocol')}: {inst['%proto'] || inst.proto} · {t('GatewayVpnTab.openvpn.port')}: {inst.port || '-'}</p>}
                    {inst.local && <p className="text-xs text-muted-foreground">{t('GatewayVpnTab.openvpn.local')}: {inst.local}</p>}
                  </div>
                  );
                })}
                {ovpnSessions.length > 0 && (
                  <div className="mt-3 border-t pt-3">
                    <p className="text-xs font-medium text-muted-foreground mb-2">{t('GatewayVpnTab.openvpn.activeSessions')}</p>
                    {ovpnSessions.map((s: any, i: number) => (
                      <div key={i} className="flex items-center justify-between py-1.5 border-b last:border-0">
                        <div className="flex-1 min-w-0">
                          <span className="text-sm font-medium">{s.common_name || s.username || '-'}</span>
                          <span className="text-xs text-muted-foreground ml-2">{s.real_address || s.remote_ip || ''}</span>
                          {s.virtual_address && <span className="text-xs text-muted-foreground ml-2">VPN: {s.virtual_address}</span>}
                          {s.connected_since && <p className="text-xs text-muted-foreground">{t('GatewayVpnTab.openvpn.connected')}: {zonedTime(s.connected_since)}{s.data_channel_cipher ? ` · ${s.data_channel_cipher}` : ''}</p>}
                          {(s.bytes_received || s.bytes_sent) && (
                            <p className="text-xs text-muted-foreground">
                              RX: {formatBytes(Number(s.bytes_received) || 0)} · TX: {formatBytes(Number(s.bytes_sent) || 0)}
                            </p>
                          )}
                        </div>
                        <Button disabled={!mayWrite} variant="ghost" size="sm" aria-label={t('GatewayWords.row.named', { action: t('GatewayVpnTab.actions.kill'), name: s.common_name || s.username || s.real_address || s.remote_ip || '-' })} onClick={() => onKillOvpnSession(s)}>
                          <XCircle className="h-3.5 w-3.5 mr-1" /> {t('GatewayVpnTab.actions.kill')}
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              readNotice('openvpn') ?? <p className="text-sm text-muted-foreground py-4 text-center">{t('GatewayVpnTab.openvpn.empty')}</p>
            )}
          </CardContent>
        )}
      </Card>
      )}

      {show('ipsec') && (<>
      {/* IPsec */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1 basis-40">
              <CardTitle className="flex items-center gap-2"><Shield className="h-4 w-4" /> {t('GatewayVpnTab.ipsec.title')}</CardTitle>
              <CardDescription>{t('GatewayVpnTab.ipsec.description')}</CardDescription>
            </div>
            <div className="flex gap-1">
              {/* OPNsense answers the installed SAs (sad) and policies (spd), not a connected flag: count the SAs.
                  A failed read answers {}, which says nothing, so no badge. */}
              {typeof ipsecStatusData?.data?.status?.connected === 'boolean' ? (
                <Badge variant={ipsecStatusData.data.status.connected ? 'default' : 'secondary'} className="mr-2">
                  {ipsecStatusData.data.status.connected ? t('GatewayVpnTab.status.connected') : t('GatewayVpnTab.status.disconnected')}
                </Badge>
              ) : Array.isArray(ipsecStatusData?.data?.status?.sad) ? (
                <Badge variant={ipsecStatusData.data.status.sad.length > 0 ? 'default' : 'secondary'} className="mr-2">
                  {t('GatewayVpnTab.ipsec.activeSas', { count: ipsecStatusData.data.status.sad.length })}
                </Badge>
              ) : null}
              {onApplyIpsec && (
                <Button disabled={!mayWrite} size="sm" variant="outline" onClick={onApplyIpsec}>
                  <RefreshCw className="h-3.5 w-3.5 mr-1" /> {t('GatewayVpnTab.actions.applyChanges')}
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        {ipsecLoading ? (
          <CardContent><Skeleton className="h-24" /></CardContent>
        ) : ipsecPhase1.length > 0 || ipsecPhase2.length > 0 ? (
          <>
            {ipsecPhase1.length > 0 && (
              <div className="px-4 pb-2">
                <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayVpnTab.ipsec.phase1')}</p>
                <DataTable embedded data={ipsecPhase1} emptyState={tableEmpty('ipsec')} columns={ipsecColumns} />
              </div>
            )}
            {ipsecPhase2.length > 0 && (
              <div className="px-4 pb-4">
                <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayVpnTab.ipsec.phase2')}</p>
                <DataTable embedded data={ipsecPhase2} emptyState={tableEmpty('ipsec')} columns={filledColumns(ipsecPhase2, ipsecPhase2Columns, { proposal: (r: any) => r.proposal || r.esp_proposals })} />
              </div>
            )}
          </>
        ) : (
          <CardContent noOffset>{readNotice('ipsec') ?? <p className="text-sm text-muted-foreground py-4 text-center">{t('GatewayVpnTab.ipsec.empty')}</p>}</CardContent>
        )}
      </Card>

      {/* IPsec Live Status */}
      {ipsecStatusData?.data?.status && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle>{t('GatewayVpnTab.ipsecStatus.title')}</CardTitle>
            <CardDescription>{t('GatewayVpnTab.ipsecStatus.description')}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* OPNsense and pfSense answer the installed security associations (sad) and policies (spd) as lists; the
                card printed each list as one value under its raw key ("Sad", "Spd"). pfREST has no policy read, so
                pfSense's spd is always empty: say it is not reported, not that there are none. */}
            {Array.isArray(ipsecStatusData.data.status.sad) || Array.isArray(ipsecStatusData.data.status.spd) ? (
              <>
                {Array.isArray(ipsecStatusData.data.status.sad) && (
                  <section>
                    <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayVpnTab.ipsecStatus.sad')}</p>
                    <ObjectView value={ipsecStatusData.data.status.sad} labels={ipsecFieldLabels} emptyText={t('GatewayVpnTab.ipsecStatus.noSas')} />
                  </section>
                )}
                {Array.isArray(ipsecStatusData.data.status.spd) && (
                  <section>
                    <p className="text-xs font-medium text-muted-foreground mb-1">{t('GatewayVpnTab.ipsecStatus.spd')}</p>
                    {ipsecStatusData.data.vendor === 'pfsense' && ipsecStatusData.data.status.spd.length === 0 ? (
                      <p className="text-sm text-muted-foreground">{t('GatewayVpnTab.ipsecStatus.spdNotReported')}</p>
                    ) : (
                      <ObjectView value={ipsecStatusData.data.status.spd} labels={ipsecFieldLabels} emptyText={t('GatewayVpnTab.ipsecStatus.noPolicies')} />
                    )}
                  </section>
                )}
              </>
            ) : (
              <ObjectView value={ipsecStatusData.data.status} labels={ipsecFieldLabels} />
            )}
          </CardContent>
        </Card>
      )}
      </>)}

      {/* Tailscale VPN */}
      {show('tailscale') && (() => {
        const ts = tailscaleData?.data?.tailscale;
        const settings = ts?.settings || {};
        return (
          <Card className="border-border/50">
            <CardHeader className="pb-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex-1 basis-40">
                  <CardTitle className="flex items-center gap-2"><Globe className="h-4 w-4" /> {t('GatewayVpnTab.tailscale.title')}</CardTitle>
                  <CardDescription>{t('GatewayVpnTab.tailscale.description')}</CardDescription>
                </div>
                {!tailscaleLoading && !tailscaleError && ts && <Badge variant={ts?.running ? 'default' : 'secondary'}>{ts?.running ? t('GatewayVpnTab.status.running') : t('GatewayVpnTab.status.stopped')}</Badge>}
              </div>
            </CardHeader>
            {tailscaleLoading ? (
          <GatewayLiveReadNotice loading />
        ) : tailscaleError || !tailscaleData ? (
          <GatewayLiveReadNotice read="tailscale" onRetry={onRetryTailscale} />
        ) : (
              <CardContent>
                <dl className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-x-6 gap-y-2 text-sm">
                  {[
                    [t('GatewayVpnTab.tailscale.enabled'), flagOn(settings.enabled) ? t('GatewayVpnTab.common.yes') : t('GatewayVpnTab.common.no')],
                    [t('GatewayVpnTab.tailscale.listenPort'), settings.listen_port || '-'],
                    [t('GatewayVpnTab.tailscale.acceptDns'), settings.accept_dns ? t('GatewayVpnTab.common.yes') : t('GatewayVpnTab.common.no')],
                    [t('GatewayVpnTab.tailscale.exitNode'), settings.advertise_exit_node ? t('GatewayVpnTab.tailscale.advertising') : t('GatewayVpnTab.common.no')],
                    [t('GatewayVpnTab.tailscale.subnetRoutes'), settings.accept_subnet_routes ? t('GatewayVpnTab.tailscale.accepting') : t('GatewayVpnTab.common.no')],
                    [t('GatewayVpnTab.tailscale.ssh'), settings.enable_ssh ? t('GatewayVpnTab.status.enabled') : t('GatewayVpnTab.status.disabled')],
                    [t('GatewayVpnTab.tailscale.snat'), settings.disable_snat ? t('GatewayVpnTab.status.disabled') : t('GatewayVpnTab.status.enabled')],
                  ].map(([label, val]) => (
                    <div key={label} className="flex justify-between">
                      <dt className="text-muted-foreground">{label}</dt>
                      <dd className="font-medium">{val}</dd>
                    </div>
                  ))}
                </dl>
                {settings.use_exit_node && settings.use_exit_node.length > 0 && (
                  <div className="mt-3 pt-3 border-t">
                    <p className="text-xs text-muted-foreground mb-1">{t('GatewayVpnTab.tailscale.exitNodePeers')}</p>
                    <div className="flex flex-wrap gap-1">
                      {settings.use_exit_node.map((n: string) => (
                        <Badge key={n} variant="outline" className="text-xs">{n}</Badge>
                      ))}
                    </div>
                  </div>
                )}
                <div className="mt-4 pt-4 border-t">
                  <p className="text-sm font-medium mb-3">{t('GatewayVpnTab.tailnet.title')}</p>
                  <TailnetDetails tailnet={ts?.tailnet} />
                </div>
              </CardContent>
            )}
          </Card>
        );
      })()}

      {show('netbird') && onRetryNetbird && (
        <NetbirdCard
          data={netbirdData?.data?.netbird as NetbirdStatus | undefined}
          loading={netbirdLoading}
          error={netbirdError}
          onRetry={onRetryNetbird}
        />
      )}

      {/* The whole VPN reply, secrets hidden. The tables above show its tunnels, servers and peers, so the dump of
          device keys stays one click away (as the overview's full reply does) instead of open below them. */}
      {show('raw') && (
        <Card className="border-border/50">
          <CardHeader className="pb-4">
            <CardTitle>{t('GatewayVpnTab.rawStatus.title')}</CardTitle>
            <CardDescription>{t('GatewayVpnTab.rawStatus.description')}</CardDescription>
          </CardHeader>
          {vpnLoading ? <GatewayLiveReadNotice loading /> : vpnError || !vpn ? <GatewayLiveReadNotice read="vpn" onRetry={onRetryVpn} /> : <CardContent className="space-y-2">
            {Array.isArray(vpn.unread) && vpn.unread.length > 0 && (
              <p className="text-sm text-warning">{t('GatewayVpnTab.rawStatus.unread', { kinds: vpn.unread.map((kind: string) => VPN_KINDS[kind] ?? kind).join(', ') })}</p>
            )}
            <details className="text-xs">
              <summary className="cursor-pointer text-muted-foreground">{t('GatewayVpnTab.rawStatus.show')}</summary>
              <div className="mt-2"><ObjectView value={redactVpnSecrets(vpn)} /></div>
            </details>
          </CardContent>}
        </Card>
      )}
    </>
  );
}

// ─── Redaction ────────────────────────────────────────────────────────
// The VPN endpoint returns the controller's raw config blob which on
// pfSense / OPNsense / RouterOS includes WireGuard private keys, OpenVPN
// CA/TLS material, IPsec PSKs, and Tailscale auth tokens. Stringifying
// it into a visible <pre> exposes those to anyone with the operator's
// browser session (DevTools, screen-share, browser history cache, React
// DevTools props). Recurse the response and mask known secret-shaped
// fields by name.
const _VPN_SECRET_KEY_RE = /(?:^|[._-])(?:priv(?:ate)?[_-]?key|preshared(?:_?key)?|psk|secret|password|passphrase|auth[_-]?key|tls[_-]?key|ca[_-]?key|cert[_-]?key|node[_-]?key|auth[_-]?token|api[_-]?key|access[_-]?token|client[_-]?secret)$/i;

function redactVpnSecrets(value: unknown, depth = 0): unknown {
  if (value == null) return value;
  // Never return an uninspected subtree when the recursion limit is reached.
  if (depth > 12) return typeof value === 'object' ? '«redacted»' : value;
  if (Array.isArray(value)) {
    return value.map((v) => redactVpnSecrets(v, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (_VPN_SECRET_KEY_RE.test(k)) {
        out[k] = '«redacted»';
      } else {
        out[k] = redactVpnSecrets(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}
