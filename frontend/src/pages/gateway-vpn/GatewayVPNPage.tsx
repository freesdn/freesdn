// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gateway VPN page, reads live config from the Omada gateway across
 * all 7 protocols (IPsec, OpenVPN, L2TP, PPTP, WireGuard, SSL-VPN, GRE).
 * Writes are staged through the same staging table as firmware; apply
 * happens through the Pending Changes view.
 */

import { useTranslation } from 'react-i18next';
import { isControllerUnreachable } from '@/lib/api/client';
import { useQuery } from '@tanstack/react-query';
import {
  Shield,
  Globe,
  Network,
  Lock,
  Clock,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import { Badge } from '@/components/ui/badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui/tabs';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { EmptyState, ErrorState } from '@/components/ui/empty-state';
import { ObjectView } from '@/components/object-view/ObjectView';
import { Skeleton } from '@/components/ui/skeleton';
import {
  gatewayVpnApi,
  type VPNProtocol,
} from '@/lib/api/gatewayVpn';
import { everyController } from '@/lib/api/everyRow';
import { useSiteStore } from '@/stores/siteStore';
import { useGatewayScope } from '@/hooks/useGatewayScope';
import { GatewayControllerSitePicker } from '../gateway-firmware/GatewayControllerSitePicker';
import { GatewayPendingCard } from '../gateway-firmware/GatewayPendingCard';
import { controllerBytes, controllerTime } from '../gateway-firmware/controllerValue';
import { statusText } from '@/lib/statusText';

const PROTOCOLS: { id: VPNProtocol; label: string; hasUsers: boolean }[] = [
  { id: 'ipsec', label: 'IPsec', hasUsers: false },
  { id: 'wireguard', label: 'WireGuard', hasUsers: false },
  { id: 'openvpn', label: 'OpenVPN', hasUsers: true },
  { id: 'l2tp', label: 'L2TP', hasUsers: true },
  { id: 'pptp', label: 'PPTP', hasUsers: true },
  { id: 'sslvpn', label: 'SSL-VPN', hasUsers: true },
  { id: 'gre', label: 'GRE', hasUsers: false },
];

/** This page's tabs, first is the default (see useGatewayScope). */
const SCOPE_TABS = [...PROTOCOLS.map((p) => p.id), 'pending'];

export default function GatewayVPNPage() {
  const { t } = useTranslation('gateway');
  const selectedSiteId = useSiteStore((s) => s.selectedSiteId);
  const { controllerId, setControllerId, siteId, setSiteId, tab, setTab } = useGatewayScope(SCOPE_TABS);

  const ready = controllerId && siteId;

  const { data: controllersResp, isLoading: controllersLoading, error: controllersError, refetch: refetchControllers } = useQuery({
    queryKey: ['controllers', 'for-vpn', selectedSiteId],
    // Gateway VPN only supports Omada controllers (backend rejects others
    // with 400). Constrain the picker so non-Omada controllers aren't
    // offered as targets that can never work.
    queryFn: async () => ({ data: await everyController(selectedSiteId ?? undefined, 'omada') }),
  });
  const controllers =
    (controllersResp?.data as { items?: unknown[] })?.items ?? [];

  const pendingQuery = useQuery({
    queryKey: ['gw-vpn-pending', controllerId, siteId],
    queryFn: () => gatewayVpnApi.listPendingChanges(controllerId!, siteId!),
    enabled: !!ready,
    refetchInterval: 30_000,
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title={t('GatewayVPNPage.pageTitle')}
        description={t('GatewayVPNPage.pageDescription')}
        icon={Shield}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('GatewayVPNPage.target')}</CardTitle>
        </CardHeader>
        <CardContent>
          <GatewayControllerSitePicker
            loading={controllersLoading}
            error={controllersError}
            onRetry={() => void refetchControllers()}
            controllers={controllers as Array<{ id: string; name: string; site_id?: string }>}
            controllerId={controllerId}
            onControllerChange={setControllerId}
            siteId={siteId}
            onSiteChange={setSiteId}
          />
        </CardContent>
      </Card>

      {!ready && !controllersLoading && !controllersError && (
        <EmptyState
          icon={Globe}
          title={t('GatewayVPNPage.pickControllerAndSite')}
        />
      )}

      {ready && (
        <Tabs
          value={tab}
          onValueChange={setTab}
          className="w-full"
        >
          <TabsList>
            {PROTOCOLS.map((p) => (
              <TabsTrigger key={p.id} value={p.id}>
                {p.label}
              </TabsTrigger>
            ))}
            <TabsTrigger value="pending">
              <Clock className="mr-2 h-4 w-4" /> {t('GatewayVPNPage.tabs.pending')}
              {pendingQuery.data?.data?.length ? (
                <Badge variant="secondary" className="ml-2">
                  {pendingQuery.data.data.length}
                </Badge>
              ) : null}
            </TabsTrigger>
          </TabsList>

          {PROTOCOLS.map((p) => (
            <TabsContent key={p.id} value={p.id}>
              <ProtocolView
                controllerId={controllerId!}
                siteId={siteId!}
                protocol={p.id}
                hasUsers={p.hasUsers}
              />
            </TabsContent>
          ))}

          <TabsContent value="pending">
            <GatewayPendingCard
              title={t('GatewayVPNPage.pendingChanges')}
              empty={t('GatewayVPNPage.noPendingChanges')}
              query={pendingQuery}
              controllerId={controllerId}
              siteId={siteId}
            />
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}

interface ProtocolViewProps {
  controllerId: string;
  siteId: string;
  protocol: VPNProtocol;
  hasUsers: boolean;
}

function ProtocolView({
  controllerId,
  siteId,
  protocol,
  hasUsers,
}: ProtocolViewProps) {
  const { t } = useTranslation('gateway');
  const configQuery = useQuery({
    queryKey: ['gw-vpn-config', controllerId, siteId, protocol],
    queryFn: () =>
      gatewayVpnApi.getProtocolConfig(controllerId, siteId, protocol),
    enabled: protocol !== 'gre',
  });

  const statusQuery = useQuery({
    queryKey: ['gw-vpn-status', controllerId, siteId, protocol],
    queryFn: () =>
      gatewayVpnApi.getProtocolStatus(controllerId, siteId, protocol),
  });

  // Per-protocol list (peers / policies / tunnels / users)
  const listQuery = useQuery({
    queryKey: ['gw-vpn-list', controllerId, siteId, protocol],
    queryFn: async () => {
      if (protocol === 'ipsec')
        return gatewayVpnApi.listIPsecPolicies(controllerId, siteId);
      if (protocol === 'wireguard')
        return gatewayVpnApi.listWireguardPeers(controllerId, siteId);
      if (protocol === 'gre')
        return gatewayVpnApi.listGreTunnels(controllerId, siteId);
      if (hasUsers)
        return gatewayVpnApi.listProtocolUsers(
          controllerId,
          siteId,
          protocol as 'openvpn' | 'l2tp' | 'pptp' | 'sslvpn',
        );
      // Synthesize an empty AxiosResponse-shaped object for protocols
      // that don't have a list endpoint.
      return { data: { items: [] } } as unknown as Awaited<
        ReturnType<typeof gatewayVpnApi.listIPsecPolicies>
      >;
    },
  });

  const label = PROTOCOLS.find((p) => p.id === protocol)?.label ?? protocol;
  const items =
    ((listQuery.data?.data as { items?: unknown[] })?.items ?? []) as Array<
      Record<string, unknown>
    >;
  const status =
    ((statusQuery.data?.data as { items?: unknown[] })?.items ?? []) as Array<
      Record<string, unknown>
    >;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            {t('GatewayVPNPage.protocolConfiguration', { protocol: label })}
          </CardTitle>
          <CardDescription>
            {t('GatewayVPNPage.protocolConfigDescription')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {listQuery.isLoading ? (
            <Skeleton className="h-32 w-full" />
          ) : listQuery.isError ? (
            <ErrorState
              error={listQuery.error}
              message={
                isControllerUnreachable(listQuery.error)
                  ? t('GatewayControllerSitePicker.unreachable')
                  : t('GatewayVPNPage.configLoadError', { protocol: label })
              }
              onRetry={() => {
                listQuery.refetch();
              }}
            />
          ) : items.length === 0 ? (
            <EmptyState
              icon={Lock}
              title={t('GatewayVPNPage.nothingConfiguredDescription', {
                protocol: label,
                entryType: hasUsers
                  ? t('GatewayVPNPage.entryType.users')
                  : t('GatewayVPNPage.entryType.entries'),
              })}
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('GatewayVPNPage.columns.nameId')}</TableHead>
                  <TableHead>{t('GatewayVPNPage.columns.detail')}</TableHead>
                  <TableHead>{t('GatewayVPNPage.columns.enabled')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((it, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-medium">
                      {String(it.name ?? it.username ?? it.id ?? '-')}
                    </TableCell>
                    <TableCell className="min-w-[16rem] max-w-md whitespace-normal break-words text-xs text-muted-foreground">
                      {summariseEntry(it, protocol, t)}
                    </TableCell>
                    <TableCell>
                      <Badge variant={it.enabled ? 'default' : 'secondary'}>
                        {it.enabled === undefined
                          ? '-'
                          : it.enabled
                            ? t('GatewayVPNPage.enabledState.on')
                            : t('GatewayVPNPage.enabledState.off')}
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {/* The protocol's own settings (a WireGuard interface, the OpenVPN server). They were read and never shown:
              a site with an interface and no peers read "Nothing configured", and a failed settings read hid a list
              that had loaded. GRE has no settings of its own. */}
          {protocol !== 'gre' && (
            <section className="mt-6 space-y-2" aria-label={t('GatewayVPNPage.settings')}>
              <h3 className="text-sm font-medium">{t('GatewayVPNPage.settings')}</h3>
              {configQuery.isLoading ? (
                <Skeleton className="h-16 w-full" />
              ) : configQuery.isError ? (
                <ErrorState
                  variant="compact"
                  error={configQuery.error}
                  message={
                    isControllerUnreachable(configQuery.error)
                      ? t('GatewayControllerSitePicker.unreachable')
                      : t('GatewayVPNPage.settingsLoadError', { protocol: label })
                  }
                  onRetry={() => {
                    configQuery.refetch();
                  }}
                />
              ) : (
                <ObjectView value={configQuery.data?.data?.item} emptyText={t('GatewayVPNPage.noSettings')} />
              )}
            </section>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t('GatewayVPNPage.activeConnections')}</CardTitle>
        </CardHeader>
        <CardContent>
          {statusQuery.isLoading ? (
            <Skeleton className="h-24 w-full" />
          ) : statusQuery.isError ? (
            <ErrorState
              error={statusQuery.error}
              message={
                isControllerUnreachable(statusQuery.error)
                  ? t('GatewayControllerSitePicker.unreachable')
                  : t('GatewayVPNPage.statusLoadError', { protocol: label })
              }
              onRetry={() => {
                statusQuery.refetch();
              }}
            />
          ) : status.length === 0 ? (
            <EmptyState
              icon={Network}
              title={t('GatewayVPNPage.noActiveSessions')}
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('GatewayVPNPage.columns.peer')}</TableHead>
                  <TableHead>{t('GatewayVPNPage.columns.state')}</TableHead>
                  <TableHead>{t('GatewayVPNPage.columns.rxTx')}</TableHead>
                  <TableHead>{t('GatewayVPNPage.columns.lastHandshake')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {status.map((s, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-mono text-xs">
                      {String(s.peer ?? s.name ?? '-')}
                    </TableCell>
                    <TableCell>{statusText(t, s.state == null ? null : String(s.state))}</TableCell>
                    <TableCell className="text-xs">
                      {`${controllerBytes(s.bytes_rx)} / ${controllerBytes(s.bytes_tx)}`}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {controllerTime(s.last_handshake)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function summariseEntry(
  it: Record<string, unknown>,
  protocol: VPNProtocol,
  t: (key: string, options?: Record<string, unknown>) => string,
): string {
  if (protocol === 'ipsec') {
    return t('GatewayVPNPage.summary.ipsec', {
      local: String(it.localSubnet ?? '?'),
      remote: String(it.remoteSubnet ?? '?'),
      gateway: String(it.remoteGateway ?? '?'),
    });
  }
  if (protocol === 'wireguard') {
    const ips = Array.isArray(it.allowedIps)
      ? (it.allowedIps as unknown[]).join(', ')
      : String(it.allowedIps ?? '');
    return `${ips}${it.endpoint ? ` → ${String(it.endpoint)}` : ''}`;
  }
  if (protocol === 'gre') {
    return `${String(it.localAddress ?? '?')} → ${String(it.remoteAddress ?? '?')}`;
  }
  // user-style protocols
  return String(it.allowedSubnets ?? it.username ?? '');
}
