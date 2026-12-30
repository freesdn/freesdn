// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayServicesTab · HAProxy load balancer, captive portal zones, system
 * services start/stop/restart, web proxy (Squid), and proxy blacklists.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Receives
 * all data via props and exposes a single `onServiceAction(name, action)`
 * callback so the parent can keep the mutation + queryClient invalidation.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { GatewayLiveReadNotice } from './GatewayLiveReadNotice';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Play, RefreshCw, RotateCcw, Server, Square, Wifi } from 'lucide-react';
import { useMayWrite } from '@/components/auth/writeAccess';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { DataTable, type DataTableColumn } from '@/components/ui/data-table';
import { Skeleton } from '@/components/ui/skeleton';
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
import { useGatewayNotSupported, useGatewayReadNotice, useGatewayTableEmpty } from './useGatewayNotSupported';
import { serviceIsLocked } from './serviceIsLocked';
import { isVpnService } from './vendorWords';
import { flagOn } from '@/lib/vendorFlag';
import { formatBytes } from '@/lib/bytes';
import { formatDateTime } from '@/lib/formatLocale';
import { formatUnit } from '@/lib/duration';

export interface GatewayServicesTabProps {
  vendorLabel: string;
  haproxyData: any;
  haproxyLoading: boolean;
  haproxyError?: boolean;
  onRetryHaproxy?: () => void;
  captivePortalData: any;
  captivePortalLoading: boolean;
  captiveSessionsData?: any;
  captiveSessionsLoading?: boolean;
  captiveSessionsError?: boolean;
  onRetryCaptiveSessions?: () => void;
  services: any[];
  servicesLoading: boolean;
  onServiceAction: (serviceName: string, action: 'start' | 'stop' | 'restart') => void;
  serviceActionPending: boolean;
  proxyData: any;
  proxyLoading: boolean;
  proxyError?: boolean;
  onRetryProxy?: () => void;
  proxyBlacklistsData: any;
  proxyBlacklistsLoading: boolean;
}

export function GatewayServicesTab({
  vendorLabel,
  haproxyData,
  haproxyLoading,
  haproxyError,
  onRetryHaproxy,
  captivePortalData,
  captivePortalLoading,
  captiveSessionsData,
  captiveSessionsLoading = false,
  captiveSessionsError = false,
  onRetryCaptiveSessions,
  services,
  servicesLoading,
  onServiceAction,
  serviceActionPending,
  proxyData,
  proxyLoading,
  proxyError,
  onRetryProxy,
  proxyBlacklistsData,
  proxyBlacklistsLoading,
}: GatewayServicesTabProps) {
  const { t } = useTranslation('firewall');
  // The server's own rule for a change here (modules/firewall/gateway_api.py).
  const mayWrite = useMayWrite('firewall.manage_rules');
  const notSupported = useGatewayNotSupported();
  const readNotice = useGatewayReadNotice();
  const tableEmpty = useGatewayTableEmpty();
  // Stop / restart confirmation, connected clients may drop.
  const [pendingAction, setPendingAction] = useState<{ name: string; action: 'stop' | 'restart' } | null>(null);

  return (
    <>
      {/* HAProxy · Load Balancer */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2"><Server className="h-4 w-4" /> {t('GatewayServicesTab.haproxy.title')}</CardTitle>
          <CardDescription>{t('GatewayServicesTab.haproxy.description')}</CardDescription>
        </CardHeader>
        {haproxyLoading ? (
          <GatewayLiveReadNotice loading />
        ) : haproxyError || !haproxyData ? (
          <GatewayLiveReadNotice read="haproxy" onRetry={onRetryHaproxy} />
        ) : (() => {
          const hp = haproxyData?.data?.haproxy;
          const frontends = hp?.frontends || [];
          const backends = hp?.backends || [];
          const servers = hp?.servers || [];
          return (
            <CardContent noOffset className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-4">
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{frontends.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewayServicesTab.haproxy.frontends')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{backends.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewayServicesTab.haproxy.backends')}</p>
                </div>
                <div className="text-center p-3 rounded-lg border">
                  <p className="text-2xl font-bold">{servers.length}</p>
                  <p className="text-xs text-muted-foreground">{t('GatewayServicesTab.haproxy.servers')}</p>
                </div>
              </div>

              {frontends.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewayServicesTab.haproxy.frontends')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.bind')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.mode')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.defaultBackend')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.ssl')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.status')}</th>
                      </tr></thead>
                      <tbody>
                        {frontends.map((f: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{f.name}</td>
                            <td className="px-3 py-2 font-mono text-xs">{f.bind || '-'}</td>
                            <td className="px-3 py-2">{f.mode || 'http'}</td>
                            <td className="px-3 py-2">{f.default_backend || '-'}</td>
                            <td className="px-3 py-2"><Badge variant={f.ssl_enabled ? 'default' : 'secondary'}>{f.ssl_enabled ? t('GatewayServicesTab.common.yes') : t('GatewayServicesTab.common.no')}</Badge></td>
                            <td className="px-3 py-2"><Badge variant={flagOn(f.enabled) ? 'default' : 'secondary'}>{flagOn(f.enabled) ? t('GatewayServicesTab.common.enabled') : t('GatewayServicesTab.common.disabled')}</Badge></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {backends.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewayServicesTab.haproxy.backends')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.mode')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.algorithm')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.healthCheck')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.persistence')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.status')}</th>
                      </tr></thead>
                      <tbody>
                        {backends.map((b: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{b.name}</td>
                            <td className="px-3 py-2">{b.mode || 'http'}</td>
                            <td className="px-3 py-2">{b.algorithm || '-'}</td>
                            <td className="px-3 py-2"><Badge variant={b.health_check_enabled ? 'default' : 'secondary'}>{b.health_check_enabled ? t('GatewayServicesTab.common.yes') : t('GatewayServicesTab.common.no')}</Badge></td>
                            <td className="px-3 py-2">{b.persistence || t('GatewayServicesTab.common.none')}</td>
                            <td className="px-3 py-2"><Badge variant={flagOn(b.enabled) ? 'default' : 'secondary'}>{flagOn(b.enabled) ? t('GatewayServicesTab.common.enabled') : t('GatewayServicesTab.common.disabled')}</Badge></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {servers.length > 0 && (
                <div>
                  <p className="text-sm font-medium mb-2">{t('GatewayServicesTab.haproxy.realServers')}</p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead><tr className="border-b text-left text-muted-foreground">
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.name')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.address')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.port')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.mode')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.weight')}</th>
                        <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.ssl')}</th>
                      </tr></thead>
                      <tbody>
                        {servers.map((s: any, i: number) => (
                          <tr key={i} className="border-b last:border-0">
                            <td className="px-3 py-2 font-medium">{s.name}</td>
                            <td className="px-3 py-2 font-mono text-xs">{s.address}</td>
                            <td className="px-3 py-2">{s.port || '-'}</td>
                            <td className="px-3 py-2">{s.mode || '-'}</td>
                            <td className="px-3 py-2">{s.weight || '-'}</td>
                            <td className="px-3 py-2"><Badge variant={s.ssl ? 'default' : 'secondary'}>{s.ssl ? t('GatewayServicesTab.common.yes') : t('GatewayServicesTab.common.no')}</Badge></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {frontends.length === 0 && backends.length === 0 && servers.length === 0 && (
                notSupported('haproxy') ?? <p className="text-sm text-muted-foreground text-center py-4">{t('GatewayServicesTab.haproxy.empty')}</p>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* Captive Portal */}
      {(() => {
        const zones = captivePortalData?.data?.captive_portal_zones || [];
        // No zone (or a gateway without a portal, 501): no card. A failed read is not "no portal": the card says so.
        const zonesNotice = zones.length === 0 && !captivePortalLoading && !notSupported('captive-portal') ? readNotice('captive-portal') : undefined;
        if (zones.length === 0 && !captivePortalLoading && !zonesNotice) return null;
        return (
          <Card className="border-border/50">
            <CardHeader className="pb-4">
              <CardTitle className="flex items-center gap-2"><Wifi className="h-4 w-4" /> {t('GatewayServicesTab.captivePortal.title')}</CardTitle>
              <CardDescription>{t('GatewayServicesTab.captivePortal.description')}</CardDescription>
            </CardHeader>
            {captivePortalLoading ? (
              <CardContent><Skeleton className="h-20" /></CardContent>
            ) : zonesNotice ? (
              <CardContent>{zonesNotice}</CardContent>
            ) : (
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead><tr className="border-b text-left text-muted-foreground">
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.zoneId')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.interfaces')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.authServers')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.idleTimeout')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.hardTimeout')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.concurrent')}</th>
                      <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.columns.status')}</th>
                    </tr></thead>
                    <tbody>
                      {zones.map((z: any, i: number) => (
                        <tr key={i} className="border-b last:border-0">
                          <td className="px-3 py-2 font-medium">{z.zoneid || z.description || t('GatewayServicesTab.captivePortal.zoneFallback', { n: i + 1 })}</td>
                          <td className="px-3 py-2">{z.interfaces || '-'}</td>
                          <td className="px-3 py-2">{z.auth_servers || '-'}</td>
                          <td className="px-3 py-2">{minutes(z.idle_timeout)}</td>
                          <td className="px-3 py-2">{minutes(z.hard_timeout)}</td>
                          <td className="px-3 py-2">{z.concurrent_logins ? t('GatewayServicesTab.common.yes') : t('GatewayServicesTab.common.no')}</td>
                          <td className="px-3 py-2"><Badge variant={flagOn(z.enabled) ? 'default' : 'secondary'}>{flagOn(z.enabled) ? t('GatewayServicesTab.common.enabled') : t('GatewayServicesTab.common.disabled')}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <CaptiveSessions zones={zones} data={captiveSessionsData} loading={captiveSessionsLoading} error={captiveSessionsError} onRetry={onRetryCaptiveSessions} />
              </CardContent>
            )}
          </Card>
        );
      })()}

      {/* System Services */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayServicesTab.services.title')}</CardTitle>
          <CardDescription>{t('GatewayServicesTab.services.description', { vendor: vendorLabel })}</CardDescription>
        </CardHeader>
        {servicesLoading ? (
          <CardContent><Skeleton className="h-48" /></CardContent>
        ) : services.length > 0 ? (
          <CardContent>
            <div className="space-y-2">
              {(Array.isArray(services) ? services : []).map((svc: any, i: number) => {
                // OPNsense sends a word and a flag, pfSense a boolean `status`; with neither, the state is not known.
                const running = flagOn(svc.running) || svc.status === true || svc.status === 'running';
                const known = svc.running != null || (svc.status != null && svc.status !== 'unknown');
                // OpenWrt: started, and it keeps no process (`firewall` loads its rules and ends). It can be stopped.
                const loaded = !running && svc.status === 'loaded';
                // Services are addressed by name: pfSense's `id` is the row's place in the list.
                const svcName = String(svc.name || svc.id || `service-${i}`);
                const locked = serviceIsLocked(svc);
                // OpenWrt names what FreeSDN does with each service; the others leave it out.
                const actions: string[] | null = Array.isArray(svc.actions) ? svc.actions : null;
                const offers = (action: string) => !actions || actions.includes(action);
                return (
                  <div key={i} className="flex flex-wrap items-center justify-between gap-y-1 py-2 px-3 rounded-lg border">
                    <div className="flex min-w-0 items-center gap-3">
                      <Badge variant={running ? 'default' : 'secondary'} className="text-xs min-w-16 shrink-0 justify-center whitespace-nowrap">
                        {!known ? t('GatewayServicesTab.services.unknown') : running ? t('GatewayServicesTab.services.running') : loaded ? t('GatewayServicesTab.services.loaded') : t('GatewayServicesTab.services.stopped')}
                      </Badge>
                      <div>
                        <span className="font-medium text-sm">{svc.name || svc.id || '-'}</span>
                        {svc.description && <p className="text-xs text-muted-foreground">{svc.description}</p>}
                      </div>
                    </div>
                    <div className="ml-auto flex items-center gap-1">
                      {!running && !loaded && offers('start') && (
                        <Button variant="ghost" size="sm" aria-label={t('GatewayWords.row.named', { action: t('GatewayServicesTab.actions.start'), name: svcName })} onClick={() => onServiceAction(svcName, 'start')} disabled={!mayWrite || serviceActionPending}>
                          <Play className="h-3.5 w-3.5 mr-1" /> {t('GatewayServicesTab.actions.start')}
                        </Button>
                      )}
                      {(running || loaded) && !locked && offers('stop') && (
                        <Button variant="ghost" size="sm" aria-label={t('GatewayWords.row.named', { action: t('GatewayServicesTab.actions.stop'), name: svcName })} onClick={() => setPendingAction({ name: svcName, action: 'stop' })} disabled={!mayWrite || serviceActionPending}>
                          <Square className="h-3.5 w-3.5 mr-1" /> {t('GatewayServicesTab.actions.stop')}
                        </Button>
                      )}
                      {actions?.length === 0 && (
                        <span className="text-xs text-muted-foreground">{t('GatewayServicesTab.services.notControlled')}</span>
                      )}
                      {offers('restart') && <Button variant="ghost" size="sm" aria-label={t('GatewayWords.row.named', { action: t('GatewayServicesTab.actions.restart'), name: svcName })} onClick={() => setPendingAction({ name: svcName, action: 'restart' })} disabled={!mayWrite || serviceActionPending}>
                        <RotateCcw className="h-3.5 w-3.5 mr-1" /> {t('GatewayServicesTab.actions.restart')}
                      </Button>}
                    </div>
                  </div>
                );
              })}
            </div>
          </CardContent>
        ) : (
          <CardContent noOffset>{readNotice('services') ?? <p className="text-sm text-muted-foreground py-4 text-center">{t('GatewayServicesTab.services.empty')}</p>}</CardContent>
        )}
      </Card>

      {/* ─── Web Proxy / Squid ──────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayServicesTab.proxy.title')}</CardTitle>
          <CardDescription>{t('GatewayServicesTab.proxy.description')}</CardDescription>
        </CardHeader>
        {proxyLoading ? (
          <GatewayLiveReadNotice loading />
        ) : proxyError || !proxyData ? (
          <GatewayLiveReadNotice read="proxy" onRetry={onRetryProxy} />
        ) : (() => {
          const proxy = proxyData?.data?.proxy || {};
          const proxyEnabled = flagOn(proxy.enabled);
          const proxyRunning = proxy.running === true || proxy.running === 'running';
          return (
            <CardContent noOffset>
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t('GatewayServicesTab.proxy.proxyStatus')}</dt>
                  <dd><Badge variant={proxyEnabled ? 'default' : 'secondary'}>{proxyEnabled ? t('GatewayServicesTab.common.enabled') : t('GatewayServicesTab.common.disabled')}</Badge></dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayServicesTab.proxy.service')}</dt>
                  <dd><Badge variant={proxyRunning ? 'default' : 'secondary'}>{proxyRunning ? t('GatewayServicesTab.common.on') : t('GatewayServicesTab.common.off')}</Badge></dd>
                </div>
                {proxy.port != null && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayServicesTab.columns.port')}</dt>
                    <dd className="font-mono text-xs">{proxy.port}</dd>
                  </div>
                )}
                {proxy.ssl_inspection != null && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayServicesTab.proxy.sslBumping')}</dt>
                    <dd><Badge variant={proxy.ssl_inspection === true || proxy.ssl_inspection === '1' ? 'default' : 'secondary'}>{proxy.ssl_inspection === true || proxy.ssl_inspection === '1' ? t('GatewayServicesTab.common.on') : t('GatewayServicesTab.common.off')}</Badge></dd>
                  </div>
                )}
                {proxy.cache_enabled != null && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayServicesTab.proxy.cache')}</dt>
                    <dd><Badge variant={flagOn(proxy.cache_enabled) ? 'default' : 'secondary'}>{flagOn(proxy.cache_enabled) ? t('GatewayServicesTab.common.on') : t('GatewayServicesTab.common.off')}</Badge></dd>
                  </div>
                )}
              </dl>
            </CardContent>
          );
        })()}
      </Card>

      {/* ─── Proxy Blacklists ────────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayServicesTab.blacklists.title')}</CardTitle>
          <CardDescription>{t('GatewayServicesTab.blacklists.description')}</CardDescription>
        </CardHeader>
        {proxyBlacklistsLoading ? (
          <CardContent><div className="flex items-center gap-2 text-muted-foreground"><RefreshCw className="h-4 w-4 animate-spin" /> {t('GatewayServicesTab.blacklists.loading')}</div></CardContent>
        ) : (() => {
          const lists = proxyBlacklistsData?.data?.proxy_blacklists || [];
          return lists.length === 0 ? (
            <CardContent>{readNotice('proxy-blacklists') ?? <p className="text-muted-foreground text-sm">{t('GatewayServicesTab.blacklists.empty')}</p>}</CardContent>
          ) : (
            <DataTable
              data={lists} emptyState={tableEmpty('proxy-blacklists')}
              isLoading={proxyBlacklistsLoading}
              columns={[
                { header: t('GatewayServicesTab.columns.enabled'), accessorKey: 'enabled', cell: (r: any) => <Badge variant={flagOn(r.enabled) ? 'default' : 'secondary'}>{flagOn(r.enabled) ? t('GatewayServicesTab.common.yes') : t('GatewayServicesTab.common.no')}</Badge> },
                { header: t('GatewayServicesTab.columns.filename'), accessorKey: 'filename' },
                { header: t('GatewayServicesTab.columns.url'), accessorKey: 'url', cell: (r: any) => <span title={r.url} className="font-mono text-xs truncate max-w-[300px] block">{r.url}</span> },
                { header: t('GatewayServicesTab.columns.description'), accessorKey: 'description' },
              ] as DataTableColumn<any>[]}
              searchable
              embedded
            />
          );
        })()}
      </Card>

      {/* Stop / Restart confirmation */}
      <AlertDialog open={!!pendingAction} onOpenChange={(o) => { if (!o) setPendingAction(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('GatewayServicesTab.confirm.title', {
                action: pendingAction?.action === 'stop' ? t('GatewayServicesTab.actions.stop') : t('GatewayServicesTab.actions.restart'),
                name: pendingAction?.name,
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('GatewayServicesTab.confirm.description', {
                action: pendingAction?.action === 'stop' ? t('GatewayServicesTab.actions.stop') : t('GatewayServicesTab.actions.restart'),
                name: pendingAction?.name,
              })}
              {pendingAction && isVpnService(pendingAction.name) && (
                <span className="mt-2 block text-foreground">
                  {pendingAction.action === 'stop' ? t('GatewayServicesTab.confirm.vpnStop') : t('GatewayServicesTab.confirm.vpnRestart')}
                </span>
              )}
              {pendingAction?.action === 'stop' && pendingAction.name === 'firewall' && (
                <span className="mt-2 block text-foreground">{t('GatewayServicesTab.confirm.firewallStop')}</span>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('GatewayServicesTab.actions.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              disabled={!mayWrite}
              onClick={() => {
                if (pendingAction) onServiceAction(pendingAction.name, pendingAction.action);
                setPendingAction(null);
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {pendingAction?.action === 'stop' ? t('GatewayServicesTab.actions.stop') : t('GatewayServicesTab.actions.restart')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

/** A portal timeout in minutes, as OPNsense keeps it, in the reader's language; none set reads "-". */
function minutes(value: unknown): string {
  const v = typeof value === 'number' ? String(value) : typeof value === 'string' ? value.trim() : '';
  if (!v || v === '0') return '-';
  const n = Number(v);
  return Number.isFinite(n) ? formatUnit(n, 'minute') : v;
}

/** OPNsense's session start: epoch seconds (a float), as a number or a string. */
function sessionStart(value: unknown): string {
  const n = typeof value === 'number' ? value : typeof value === 'string' && value.trim() ? Number(value) : NaN;
  return Number.isFinite(n) && n > 0 ? formatDateTime(new Date(n * 1000)) : '-';
}

function traffic(value: unknown): string {
  const n = typeof value === 'number' ? value : typeof value === 'string' && value.trim() ? Number(value) : NaN;
  return Number.isFinite(n) && n >= 0 ? formatBytes(n) : '-';
}

/** The clients signed in to the portal (OPNsense session list), under the zones they belong to. */
function CaptiveSessions({ zones, data, loading, error, onRetry }: { zones: any[]; data: any; loading: boolean; error: boolean; onRetry?: () => void }) {
  const { t } = useTranslation('firewall');
  const sessions: any[] = data?.data?.captive_portal_sessions ?? [];
  const zoneName = (id: unknown) => {
    const z = zones.find((x) => String(x.zoneid) === String(id));
    // The label the zones table above uses.
    return (z && (z.zoneid || z.description)) || (id === '' || id == null ? '-' : String(id));
  };
  return (
    <div className="mt-6">
      <h3 className="mb-2 text-sm font-medium">{t('GatewayServicesTab.captivePortal.sessionsTitle')}</h3>
      {loading ? (
        <Skeleton className="h-16" />
      ) : error || !data ? (
        // A failed read is not "no one signed in" (the session list is not yet proven on a live OPNsense).
        <GatewayLiveReadNotice read="captive-portal-sessions" onRetry={onRetry} />
      ) : sessions.length === 0 ? (
        <p className="py-4 text-sm text-muted-foreground">{t('GatewayServicesTab.captivePortal.sessionsEmpty')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b text-left text-muted-foreground">
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.user')}</th>
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.ip')}</th>
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.mac')}</th>
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.zone')}</th>
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.since')}</th>
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.in')}</th>
              <th className="px-3 py-2 font-medium">{t('GatewayServicesTab.captivePortal.col.out')}</th>
            </tr></thead>
            <tbody>
              {sessions.map((s, i) => (
                <tr key={s.session_id || i} className="border-b last:border-0">
                  <td className="px-3 py-2 font-medium">{s.username || t('GatewayServicesTab.captivePortal.anonymous')}</td>
                  <td className="px-3 py-2 font-mono text-xs">{s.ip_address || '-'}</td>
                  <td className="px-3 py-2 font-mono text-xs">{s.mac_address || '-'}</td>
                  <td className="px-3 py-2">{zoneName(s.zone)}</td>
                  <td className="px-3 py-2 whitespace-nowrap">{sessionStart(s.start_time)}</td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">{traffic(s.bytes_in)}</td>
                  <td className="px-3 py-2 tabular-nums whitespace-nowrap">{traffic(s.bytes_out)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
