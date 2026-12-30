// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A gateway's overlay meshes as the router's own clients report them (OPNsense's os-tailscale and os-netbird):
 * the tailnet inside the Tailscale card, and the NetBird card. Both are reads; the backend passes on only named
 * fields (never a login link, a key, a peer's public endpoint or a user name), and lists 500 peers at most, with
 * the full count beside them.
 */
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Network } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { formatDecimal } from '@/lib/number';

const whole = (n: number) => formatDecimal(n, 0);
import { GatewayLiveReadNotice } from './GatewayLiveReadNotice';

export interface TailnetNode {
  hostname: string;
  dns_name: string;
  tailscale_ips: string[];
  os: string;
  online: boolean;
  exit_node: boolean;
  direct: boolean;
  relay: string;
}

/** `tailnet` of GET /firewall/gateways/{id}/tailscale; null when the router's tailscaled could not be read. */
export interface Tailnet {
  backend_state: string;
  self?: TailnetNode | null;
  magic_dns_suffix?: string;
  peers?: TailnetNode[];
  peer_count?: number;
  online_peers?: number;
}

export interface NetbirdPeer {
  hostname: string;
  ip: string;
  status: string;
  direct: boolean;
  routes: string[];
}

/** `mesh` of GET /firewall/gateways/{id}/netbird; null while the daemon is down or not logged in. */
export interface NetbirdMesh {
  connected: boolean;
  management_connected: boolean;
  signal_connected: boolean;
  management_url: string;
  self_ip: string;
  fqdn: string;
  daemon_version: string;
  peers: NetbirdPeer[];
  peer_count: number;
  connected_peers: number;
}

export interface NetbirdStatus {
  running: boolean;
  settings: Record<string, string | boolean | number | null>;
  mesh: NetbirdMesh | null;
}

function Facts({ rows }: { rows: [string, string][] }) {
  return (
    // Columns by the width of the card, not of the window: beside the open menu an address broke over two lines.
    <div className="@container">
      <dl className="grid grid-cols-1 @md:grid-cols-2 @3xl:grid-cols-3 gap-x-6 gap-y-2 text-sm">
        {rows.map(([label, value]) => (
          <div key={label} className="flex justify-between gap-3">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="font-medium text-right wrap-anywhere">{value || '-'}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/** "Showing 500 of 812" when the backend cut the list. */
function Shown({ shown, total }: { shown: number; total: number }) {
  const { t } = useTranslation('firewall');
  if (total <= shown) return null;
  return (
    <p className="text-xs text-muted-foreground">
      {t('GatewayVpnTab.mesh.shownOf', { shown: whole(shown), total: whole(total) })}
    </p>
  );
}

function PeerTable({ caption, head, rows }: { caption: string; head: string[]; rows: { key: string; cells: ReactNode[] }[] }) {
  return (
    <div className="max-h-80 overflow-auto rounded-md border">
      <table className="w-full text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="sticky top-0 bg-muted text-left text-xs text-muted-foreground">
          <tr>{head.map((h) => <th key={h} scope="col" className="px-3 py-2 font-medium">{h}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key} className="border-t">
              {r.cells.map((c, i) => <td key={i} className="px-3 py-1.5 align-top">{c}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Online({ on, onLabel, offLabel }: { on: boolean; onLabel: string; offLabel: string }) {
  return <Badge variant={on ? 'default' : 'secondary'} className="text-xs">{on ? onLabel : offLabel}</Badge>;
}

/** The tailnet part of the Tailscale card. */
export function TailnetDetails({ tailnet }: { tailnet: Tailnet | null | undefined }) {
  const { t } = useTranslation('firewall');
  if (!tailnet) {
    return <p className="text-sm text-muted-foreground">{t('GatewayVpnTab.tailnet.unread')}</p>;
  }
  const self = tailnet.self;
  // A stopped client names its state only, and one without a login an empty list: neither is a tailnet without other
  // devices.
  const peers = tailnet.peers ?? [];
  const listed = tailnet.peers !== undefined && (tailnet.backend_state === 'Running' || peers.length > 0);
  const total = tailnet.peer_count ?? peers.length;
  const path = (n: TailnetNode) => (n.direct ? t('GatewayVpnTab.mesh.direct') : n.relay ? t('GatewayVpnTab.mesh.relayedVia', { relay: n.relay }) : t('GatewayVpnTab.mesh.relayed'));
  return (
    <div className="space-y-3">
      <Facts
        rows={[
          [t('GatewayVpnTab.tailnet.state'), tailnet.backend_state],
          [t('GatewayVpnTab.tailnet.thisNode'), self ? self.dns_name || self.hostname : ''],
          [t('GatewayVpnTab.tailnet.addresses'), self ? self.tailscale_ips.join(', ') : ''],
          [t('GatewayVpnTab.tailnet.magicDns'), tailnet.magic_dns_suffix ?? ''],
          [t('GatewayVpnTab.tailnet.peersOnline'), listed ? t('GatewayVpnTab.mesh.ofTotal', { n: whole(tailnet.online_peers ?? 0), total: whole(total) }) : ''],
        ]}
      />
      {!listed ? null : peers.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('GatewayVpnTab.tailnet.noPeers')}</p>
      ) : (
        <>
          <PeerTable
            caption={t('GatewayVpnTab.tailnet.peersCaption')}
            head={[t('GatewayVpnTab.mesh.name'), t('GatewayVpnTab.mesh.address'), t('GatewayVpnTab.tailnet.os'), t('GatewayVpnTab.mesh.status'), t('GatewayVpnTab.mesh.path')]}
            rows={peers.map((p, i) => ({
              key: `${p.dns_name || p.hostname}-${i}`,
              cells: [
                <span className="font-medium">{p.dns_name || p.hostname || '-'}{p.exit_node && <Badge variant="outline" className="ml-2 text-xs">{t('GatewayVpnTab.tailnet.exitNode')}</Badge>}</span>,
                <span className="font-mono text-xs">{p.tailscale_ips.join(', ') || '-'}</span>,
                p.os || '-',
                <Online on={p.online} onLabel={t('GatewayVpnTab.mesh.online')} offLabel={t('GatewayVpnTab.mesh.offline')} />,
                p.online ? path(p) : '-',
              ],
            }))}
          />
          <Shown shown={peers.length} total={total} />
        </>
      )}
    </div>
  );
}

/** os-netbird on the gateway: settings, the service and the mesh. */
export function NetbirdCard({ data, loading, error, onRetry }: { data: NetbirdStatus | undefined; loading: boolean; error?: boolean; onRetry?: () => void }) {
  const { t } = useTranslation('firewall');
  const yesNo = (v: unknown) => (v === true ? t('GatewayVpnTab.common.yes') : t('GatewayVpnTab.common.no'));
  const s = data?.settings ?? {};
  const mesh = data?.mesh ?? null;
  return (
    <Card className="border-border/50">
      <CardHeader className="pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 basis-40">
            <CardTitle className="flex items-center gap-2"><Network className="h-4 w-4" aria-hidden="true" /> {t('GatewayVpnTab.netbird.title')}</CardTitle>
            <CardDescription>{t('GatewayVpnTab.netbird.description')}</CardDescription>
          </div>
          {!loading && !error && data && (
            <Badge variant={data.running ? 'default' : 'secondary'}>{data.running ? t('GatewayVpnTab.status.running') : t('GatewayVpnTab.status.stopped')}</Badge>
          )}
        </div>
      </CardHeader>
      {loading ? (
        <GatewayLiveReadNotice loading />
      ) : error || !data ? (
        <GatewayLiveReadNotice read="netbird" onRetry={onRetry} />
      ) : (
        <CardContent className="space-y-4">
          <Facts
            rows={[
              [t('GatewayVpnTab.netbird.enabled'), yesNo(s.enabled)],
              [t('GatewayVpnTab.netbird.wireguardPort'), String(s.wireguard_port ?? '')],
              [t('GatewayVpnTab.netbird.accessLan'), yesNo(s.access_lan)],
              [t('GatewayVpnTab.netbird.serverRoutes'), yesNo(s.accept_server_routes)],
              [t('GatewayVpnTab.netbird.clientRoutes'), yesNo(s.accept_client_routes)],
              [t('GatewayVpnTab.netbird.blockInbound'), yesNo(s.block_inbound)],
            ]}
          />
          <div className="border-t pt-3 space-y-3">
            {!mesh ? (
              <p className="text-sm text-muted-foreground">{t('GatewayVpnTab.netbird.noMesh')}</p>
            ) : (
              <>
                <Facts
                  rows={[
                    [t('GatewayVpnTab.netbird.management'), mesh.management_connected ? t('GatewayVpnTab.mesh.connected') : t('GatewayVpnTab.mesh.disconnected')],
                    [t('GatewayVpnTab.netbird.signal'), mesh.signal_connected ? t('GatewayVpnTab.mesh.connected') : t('GatewayVpnTab.mesh.disconnected')],
                    [t('GatewayVpnTab.netbird.managementUrl'), mesh.management_url],
                    [t('GatewayVpnTab.netbird.thisPeer'), mesh.fqdn],
                    [t('GatewayVpnTab.netbird.address'), mesh.self_ip],
                    [t('GatewayVpnTab.netbird.version'), mesh.daemon_version],
                    [t('GatewayVpnTab.netbird.peersConnected'), t('GatewayVpnTab.mesh.ofTotal', { n: whole(mesh.connected_peers), total: whole(mesh.peer_count) })],
                  ]}
                />
                {mesh.peers.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{t('GatewayVpnTab.netbird.noPeers')}</p>
                ) : (
                  <>
                    <PeerTable
                      caption={t('GatewayVpnTab.netbird.peersCaption')}
                      head={[t('GatewayVpnTab.mesh.name'), t('GatewayVpnTab.mesh.address'), t('GatewayVpnTab.mesh.status'), t('GatewayVpnTab.mesh.path'), t('GatewayVpnTab.netbird.routes')]}
                      rows={mesh.peers.map((p, i) => ({
                        key: `${p.hostname || p.ip}-${i}`,
                        cells: [
                          <span className="font-medium">{p.hostname || '-'}</span>,
                          <span className="font-mono text-xs">{p.ip || '-'}</span>,
                          <Online on={p.status === 'connected'} onLabel={t('GatewayVpnTab.mesh.connected')} offLabel={p.status === 'connecting' ? t('GatewayVpnTab.mesh.connecting') : t('GatewayVpnTab.mesh.idle')} />,
                          p.status === 'connected' ? (p.direct ? t('GatewayVpnTab.mesh.direct') : t('GatewayVpnTab.mesh.relayed')) : '-',
                          <span className="font-mono text-xs">{p.routes.join(', ') || '-'}</span>,
                        ],
                      }))}
                    />
                    <Shown shown={mesh.peers.length} total={mesh.peer_count} />
                  </>
                )}
              </>
            )}
          </div>
        </CardContent>
      )}
    </Card>
  );
}
