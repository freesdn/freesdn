// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * GatewayMonitoringTab · temperature, disk, traffic, PF state, health-check,
 * Monit, Telegraf, NetFlow / sFlow.
 *
 * Extracted from GatewayDetailPage as part of the monolith breakup. Owns its
 * own data queries (temperature/disk/traffic/pfInfo/healthCheck/monit/telegraf/netflow)
 * since they are only consumed by this tab and only run when the tab is active.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { validatedAggregate } from './gatewayAggregateRead';
import { GatewayLiveReadNotice } from './GatewayLiveReadNotice';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { formatDeviceSpan } from '@/lib/duration';
import { useConfigValueFormatter } from '@/lib/format-value';
import { Activity, HardDrive, Shield } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { StatsGrid, type StatItem } from '@/components/ui/stats-grid';
import { gatewayApi } from '@/lib/api';
import { liveReadQueryOptions, pollUntilFinal } from '@/lib/api/liveRead';
import { formatLocale } from '@/lib/formatLocale';
import { formatDecimal, formatMeasure, formatPercent } from '@/lib/number';
import { flagOn } from '@/lib/vendorFlag';
import { humanizeValue, keyLabel, statusText } from '@/lib/statusText';

export interface GatewayMonitoringTabProps {
  gatewayId: string;
  isActive: boolean;
}

/**
 * One gateway measurement: OPNsense sends text with its unit ("9.4 ms", "0.0 %", "~" for none), the pfSense adapter
 * a number in a named field (delay_ms, loss_pct). The card read only the text, so pfSense gateways showed no figures.
 * Numbers read as the Overview tab's WAN health card writes them ("16.2 ms", "0.4%").
 */
function gatewayMeasure(text: unknown, value: unknown, unit: string): string | null {
  if (typeof text === 'string' && text && text !== '~') {
    const figure = /^(\d+(?:\.\d+)?)\s*(?:ms|%)$/.exec(text.trim());
    return figure ? `${formatDecimal(Number(figure[1]), 1)}${unit}` : text;
  }
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return `${formatDecimal(value, 1)}${unit}`;
  return null;
}

export function GatewayMonitoringTab({ gatewayId, isActive }: GatewayMonitoringTabProps) {
  const { t } = useTranslation('firewall');
  const formatValue = useConfigValueFormatter();

  const { data: temperatureData } = useQuery({
    queryKey: ['gateways', gatewayId, 'temperature'],
    queryFn: () => gatewayApi.getTemperature(gatewayId),
    enabled: !!gatewayId && isActive,
    refetchInterval: pollUntilFinal(30_000),
  });

  const { data: diskUsageData } = useQuery({
    queryKey: ['gateways', gatewayId, 'disk-usage'],
    queryFn: () => gatewayApi.getDiskUsage(gatewayId),
    enabled: !!gatewayId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  const { data: trafficData } = useQuery({
    queryKey: ['gateways', gatewayId, 'traffic'],
    queryFn: () => gatewayApi.getTrafficStats(gatewayId),
    enabled: !!gatewayId && isActive,
    refetchInterval: pollUntilFinal(15_000),
  });

  const { data: pfInfoData } = useQuery({
    queryKey: ['gateways', gatewayId, 'pf-info'],
    queryFn: () => gatewayApi.getPFInfo(gatewayId),
    enabled: !!gatewayId && isActive,
  });

  const { data: telegrafData, isPending: telegrafPending, isFetching: telegrafFetching, isError: telegrafError, refetch: retryTelegraf } = useQuery({
    queryKey: ['gateways', gatewayId, 'telegraf'],
    queryFn: async () => validatedAggregate(await gatewayApi.getTelegrafStatus(gatewayId), gatewayId, 'telegraf'),
    ...liveReadQueryOptions(),
    enabled: !!gatewayId && isActive,
  });
  const telegrafLoading = telegrafPending || telegrafFetching;

  const { data: monitData, isPending: monitPending, isFetching: monitFetching, isError: monitError, refetch: retryMonit } = useQuery({
    queryKey: ['gateways', gatewayId, 'monit'],
    queryFn: async () => validatedAggregate(await gatewayApi.getMonitStatus(gatewayId), gatewayId, 'monit'),
    ...liveReadQueryOptions(),
    enabled: !!gatewayId && isActive,
  });
  const monitLoading = monitPending || monitFetching;

  const { data: netflowData, isPending: netflowPending, isFetching: netflowFetching, isError: netflowError, refetch: retryNetflow } = useQuery({
    queryKey: ['gateways', gatewayId, 'netflow'],
    queryFn: async () => validatedAggregate(await gatewayApi.getNetFlowStatus(gatewayId), gatewayId, 'netflow'),
    ...liveReadQueryOptions(),
    enabled: !!gatewayId && isActive,
  });
  const netflowLoading = netflowPending || netflowFetching;

  const { data: healthCheckData } = useQuery({
    queryKey: ['gateways', gatewayId, 'health-check'],
    queryFn: () => gatewayApi.getHealthCheck(gatewayId),
    ...liveReadQueryOptions(),
    enabled: !!gatewayId && isActive,
    refetchInterval: pollUntilFinal(60_000),
  });

  // Build the monitoring stats from whichever reads answered a number. A card for an answer in another shape
  // (OPNsense passes its own API's answer through) would show "-" or a made-up 0, so it is left out instead.
  const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
  const monitoringStats: StatItem[] = [];
  const temperature = temperatureData?.data?.temperature;
  const temp = num(temperature?.current) ?? num(temperature?.value);
  if (temp !== undefined) {
    monitoringStats.push({
      title: t('GatewayMonitoringTab.stats.temperature'),
      value: formatMeasure(temp, '°C'),
      icon: Activity,
      variant: temp > 75 ? 'destructive' : 'primary',
      // OPNsense answers the hottest sensor as `current`, with every sensor listed.
      description: Array.isArray(temperature?.sensors) && temperature.sensors.length > 1
        ? t('GatewayMonitoringTab.stats.hottestSensor', { count: temperature.sensors.length })
        : undefined,
    });
  }
  const diskUsage = diskUsageData?.data?.disk_usage;
  const diskPercent = num(diskUsage?.used_percent);
  if (diskPercent !== undefined) {
    monitoringStats.push({
      title: t('GatewayMonitoringTab.stats.diskUsage'),
      value: `${formatPercent(diskPercent)}`,
      icon: HardDrive,
      variant: 'primary',
      description: typeof diskUsage?.used === 'string' && typeof diskUsage?.total === 'string'
        ? t('GatewayMonitoringTab.stats.diskUsedOf', { used: diskUsage.used, total: diskUsage.total })
        : diskUsage?.total ? `${diskUsage.total}` : undefined,
    });
  }
  // healthy is a boolean on every real answer; anything else (an empty body) says nothing, so no card.
  if (typeof healthCheckData?.data?.healthy === 'boolean') {
    monitoringStats.push({
      title: t('GatewayMonitoringTab.stats.health'),
      value: healthCheckData.data.healthy ? t('GatewayMonitoringTab.stats.healthy') : t('GatewayMonitoringTab.stats.degraded'),
      icon: Activity,
      variant: healthCheckData.data.healthy ? 'success' : 'destructive',
    });
  }
  const pfStates = num(pfInfoData?.data?.pf_info?.states) ?? num(pfInfoData?.data?.pf_info?.entries);
  if (pfStates !== undefined) {
    monitoringStats.push({
      title: t('GatewayMonitoringTab.stats.pfStates'),
      value: pfStates,
      icon: Shield,
      variant: 'primary',
      description: num(pfInfoData?.data?.pf_info?.limit) !== undefined
        ? t('GatewayMonitoringTab.stats.pfLimit', { limit: num(pfInfoData?.data?.pf_info?.limit)!.toLocaleString(formatLocale()) })
        : undefined,
    });
  }

  return (
    <>
      {monitoringStats.length > 0 && (
        <StatsGrid columns={4} stats={monitoringStats} />
      )}

      {trafficData?.data?.traffic && (
        <Card className="border-border/50">
          <CardHeader className="pb-4"><CardTitle>{t('GatewayMonitoringTab.traffic.title')}</CardTitle></CardHeader>
          <CardContent>
            <div className="space-y-4">
              {Object.entries(trafficData.data.traffic).map(([iface, stats]: [string, any]) => {
                const records = Array.isArray(stats?.records) ? stats.records : Array.isArray(stats) ? stats : [];
                return (
                  <div key={iface} className="border rounded-lg overflow-hidden">
                    <div className="bg-muted/50 px-4 py-2 flex items-center justify-between">
                      <p className="font-medium text-sm uppercase">{iface}</p>
                      {stats?.status && <Badge variant="outline" className="text-xs">{statusText(t, stats.status)}</Badge>}
                    </div>
                    {records.length > 0 ? (
                      <div className="overflow-x-auto">
                        <table className="w-full text-sm">
                          <thead>
                            <tr className="border-b text-left text-muted-foreground">
                              <th className="px-4 py-2 font-medium">{t('GatewayMonitoringTab.traffic.address')}</th>
                              <th className="px-4 py-2 font-medium text-right">{t('GatewayMonitoringTab.traffic.rateIn')}</th>
                              <th className="px-4 py-2 font-medium text-right">{t('GatewayMonitoringTab.traffic.rateOut')}</th>
                              <th className="px-4 py-2 font-medium text-right">{t('GatewayMonitoringTab.traffic.cumulative')}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {records.map((rec: any, idx: number) => (
                              <tr key={idx} className="border-b last:border-0">
                                <td className="px-4 py-2 font-mono text-xs">{rec.rname || rec.address || '-'}</td>
                                <td className="px-4 py-2 text-right font-mono text-xs text-success">{rec.rate_in || rec.rate_bits_in || '-'}</td>
                                <td className="px-4 py-2 text-right font-mono text-xs text-info">{rec.rate_out || rec.rate_bits_out || '-'}</td>
                                <td className="px-4 py-2 text-right font-mono text-xs">{rec.cumulative || '-'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="px-4 py-3 text-sm text-muted-foreground">{t('GatewayMonitoringTab.traffic.noData')}</p>
                    )}
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>
      )}

      {healthCheckData?.data?.health && (() => {
        const health = healthCheckData.data.health;
        const gatewayItems = health?.gateways?.items || (Array.isArray(health?.gateways) ? health.gateways : []);
        return (
          <>
            {/* Top-level health fields */}
            <Card className="border-border/50">
              <CardHeader className="pb-4"><CardTitle>{t('GatewayMonitoringTab.healthCheck.title')}</CardTitle></CardHeader>
              <CardContent>
                <dl className="space-y-2 text-sm">
                  {Object.entries(health).filter(([k]) => k !== 'gateways').map(([k, v]) => (
                    <div key={k} className="flex justify-between">
                      <dt className="text-muted-foreground">{t(`GatewayMonitoringTab.healthCheck.fields.${k}`, { defaultValue: keyLabel(k) })}</dt>
                      {/* Was JSON.stringify for objects (raw JSON, and "null" for null). */}
                      <dd className="min-w-0 wrap-anywhere font-medium text-right">{k === 'uptime' ? formatDeviceSpan(v) : formatValue(v)}</dd>
                    </div>
                  ))}
                </dl>
              </CardContent>
            </Card>

            {/* Gateways rendered as cards */}
            {gatewayItems.length > 0 && (
              <Card className="border-border/50">
                <CardHeader className="pb-4"><CardTitle>{t('GatewayMonitoringTab.gatewayHealth.title')}</CardTitle></CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                    {gatewayItems.map((g: any, i: number) => {
                      const isOnline = g.status === 'none' || g.status_translated === 'Online' || g.status === 'online';
                      // pfSense's adapter sends a state code (online, loss, delay, offline...) and its raw text; OPNsense
                      // translates its own. The names are the Overview tab's, so one gateway reads the same on both tabs.
                      // A degraded gateway still passes traffic, so it is not shown as down.
                      const degraded = ['loss', 'delay', 'pending'].includes(String(g.status));
                      // A known state code reads in the UI's language, as on the Overview tab. OPNsense's
                      // status_translated is in the box's own language (English on most), so it is only the fallback
                      // for a code FreeSDN does not know, before pfSense's raw text.
                      const known = ['online', 'offline', 'none', 'pending', 'loss', 'delay'].includes(String(g.status));
                      const stateText = (known ? t(`GatewayOverviewTab.wanHealth.states.${g.status}`) : '')
                        || g.status_translated
                        || (g.status_text || g.status ? humanizeValue(String(g.status_text || g.status)) : '')
                        || t('GatewayMonitoringTab.common.unknown');
                      return (
                        <div key={i} className="p-3 rounded-lg border space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="font-medium text-sm">{g.name || t('GatewayMonitoringTab.gatewayHealth.gatewayN', { n: i + 1 })}</span>
                            <Badge variant={isOnline ? 'success' : degraded ? 'warning' : 'destructive'}>
                              {stateText}
                            </Badge>
                          </div>
                          {g.address && g.address !== '~' && <p className="text-xs text-muted-foreground">{t('GatewayMonitoringTab.gatewayHealth.ip')}: <span className="font-mono">{g.address}</span></p>}
                          {(() => {
                            const monitor = g.monitor ?? g.monitor_ip;
                            return monitor && monitor !== '~' && <p className="text-xs text-muted-foreground">{t('GatewayMonitoringTab.gatewayHealth.monitor')}: <span className="font-mono">{monitor}</span></p>;
                          })()}
                          <div className="flex gap-3 text-xs">
                            {([
                              ['latency', gatewayMeasure(g.delay, g.delay_ms, ' ms')],
                              ['loss', gatewayMeasure(g.loss, g.loss_pct, '%')],
                              ['stddev', gatewayMeasure(g.stddev, g.stddev_ms, ' ms')],
                            ] as const).map(([key, value]) => value && (
                              <span key={key} className="text-muted-foreground">{t(`GatewayMonitoringTab.gatewayHealth.${key}`)}: <span className="font-mono">{value}</span></span>
                            ))}
                          </div>
                          {g.default_gateway === true && <Badge variant="outline" className="text-xs">{t('GatewayOverviewTab.wanHealth.default')}</Badge>}
                        </div>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>
            )}
          </>
        );
      })()}

      {/* ─── Monit Service Monitor ──────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayMonitoringTab.monit.title')}</CardTitle>
          <CardDescription>{t('GatewayMonitoringTab.monit.description')}</CardDescription>
        </CardHeader>
        {monitLoading ? (
          <GatewayLiveReadNotice loading />
        ) : monitError || !monitData ? (
          <GatewayLiveReadNotice read="monit" onRetry={() => { void retryMonit(); }} />
        ) : (() => {
          const m = monitData?.data?.monit || {};

          const services = m.services || [];
          const tests = m.tests || [];
          const alerts = m.alerts || [];
          return (
            <CardContent noOffset className="space-y-4">
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.monit.service')}</dt>
                  <dd><Badge variant={m.running ? 'default' : 'secondary'}>{m.running ? t('GatewayLiveRead.running') : t('GatewayLiveRead.stopped')}</Badge></dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.monit.monitoredServices')}</dt>
                  <dd className="font-medium">{services.length}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.monit.tests')}</dt>
                  <dd className="font-medium">{tests.length}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.monit.alertRules')}</dt>
                  <dd className="font-medium">{alerts.length}</dd>
                </div>
              </dl>
              {services.length > 0 && (
                <div>
                  <h3 className="text-sm font-medium mb-2">{t('GatewayMonitoringTab.monit.monitoredServices')}</h3>
                  <div className="overflow-auto max-h-[200px] rounded border">
                    <table className="w-full text-xs">
                      <thead className="bg-muted sticky top-0"><tr><th className="px-3 py-2 text-left">{t('GatewayMonitoringTab.monit.table.name')}</th><th className="px-3 py-2 text-left">{t('GatewayMonitoringTab.monit.table.type')}</th><th className="px-3 py-2 text-left">{t('GatewayMonitoringTab.monit.table.address')}</th><th className="px-3 py-2 text-left">{t('GatewayMonitoringTab.monit.table.enabled')}</th></tr></thead>
                      <tbody>
                        {services.map((s: any, i: number) => (
                          <tr key={i} className="border-t"><td className="px-3 py-1.5 font-medium">{s.name}</td><td className="px-3 py-1.5">{s.type}</td><td className="px-3 py-1.5 font-mono">{s.address || s.path || '-'}</td><td className="px-3 py-1.5"><Badge variant={flagOn(s.enabled) ? 'default' : 'secondary'}>{flagOn(s.enabled) ? t('GatewayMonitoringTab.common.yes') : t('GatewayMonitoringTab.common.no')}</Badge></td></tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </CardContent>
          );
        })()}
      </Card>

      {/* ─── Telegraf ───────────────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayMonitoringTab.telegraf.title')}</CardTitle>
          <CardDescription>{t('GatewayMonitoringTab.telegraf.description')}</CardDescription>
        </CardHeader>
        {telegrafLoading ? (
          <GatewayLiveReadNotice loading />
        ) : telegrafError || !telegrafData ? (
          <GatewayLiveReadNotice read="telegraf" onRetry={() => { void retryTelegraf(); }} />
        ) : (() => {
          const tg = telegrafData?.data?.telegraf || {};
          const settings = tg;

          const tEnabled = flagOn(settings.enabled);
          const outputs = [settings.output_influxdb && 'InfluxDB', settings.output_graphite && 'Graphite', settings.output_prometheus && 'Prometheus'].filter(Boolean).join(', ');
          return (
            <CardContent noOffset>
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.telegraf.enabled')}</dt>
                  <dd><Badge variant={tEnabled ? 'default' : 'secondary'}>{tEnabled ? t('GatewayMonitoringTab.common.yes') : t('GatewayMonitoringTab.common.no')}</Badge></dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.telegraf.service')}</dt>
                  <dd><Badge variant={tg.running ? 'default' : 'secondary'}>{tg.running ? t('GatewayLiveRead.running') : t('GatewayLiveRead.stopped')}</Badge></dd>
                </div>
                {outputs && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayMonitoringTab.telegraf.outputs')}</dt>
                    <dd>{outputs}</dd>
                  </div>
                )}
                {settings.influx_url && (
                  <div className="max-md:col-span-2">
                    <dt className="text-muted-foreground">{t('GatewayMonitoringTab.telegraf.influxUrl')}</dt>
                    <dd className="wrap-anywhere font-mono text-xs">{settings.influx_url}</dd>
                  </div>
                )}
                {settings.influx_v2_url && (
                  <div className="max-md:col-span-2">
                    <dt className="text-muted-foreground">{t('GatewayMonitoringTab.telegraf.influxV2Url')}</dt>
                    <dd className="wrap-anywhere font-mono text-xs">{settings.influx_v2_url}</dd>
                  </div>
                )}
                {settings.influx_database && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayMonitoringTab.telegraf.influxDatabase')}</dt>
                    <dd className="wrap-anywhere font-mono text-xs">{settings.influx_database}</dd>
                  </div>
                )}
              </dl>
            </CardContent>
          );
        })()}
      </Card>

      {/* ─── NetFlow / sFlow ─────────────────────────────────── */}
      <Card className="border-border/50">
        <CardHeader className="pb-4">
          <CardTitle>{t('GatewayMonitoringTab.netflow.title')}</CardTitle>
          <CardDescription>{t('GatewayMonitoringTab.netflow.description')}</CardDescription>
        </CardHeader>
        {netflowLoading ? (
          <GatewayLiveReadNotice loading />
        ) : netflowError || !netflowData ? (
          <GatewayLiveReadNotice read="netflow" onRetry={() => { void retryNetflow(); }} />
        ) : (() => {
          const nf = netflowData?.data?.netflow || {};
          const settings = nf;

          const nfEnabled = flagOn(settings.enabled);
          return (
            <CardContent noOffset>
              <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.netflow.capture')}</dt>
                  <dd><Badge variant={nfEnabled ? 'default' : 'secondary'}>{nfEnabled ? t('GatewayMonitoringTab.common.enabled') : t('GatewayMonitoringTab.common.disabled')}</Badge></dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('GatewayMonitoringTab.netflow.service')}</dt>
                  <dd><Badge variant={nf.running ? 'default' : 'secondary'}>{nf.running ? t('GatewayLiveRead.running') : t('GatewayLiveRead.stopped')}</Badge></dd>
                </div>
                {settings.interfaces && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayMonitoringTab.netflow.interfaces')}</dt>
                    <dd className="wrap-anywhere font-mono text-xs">{settings.interfaces}</dd>
                  </div>
                )}
                {settings.version && (
                  <div>
                    <dt className="text-muted-foreground">{t('GatewayMonitoringTab.netflow.version')}</dt>
                    <dd className="font-medium">v{settings.version}</dd>
                  </div>
                )}
              </dl>
            </CardContent>
          );
        })()}
      </Card>
    </>
  );
}
