// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The analytics replies of the demo, worked out from its own devices, controllers, phones, cameras and alerts.
 *
 * They were fixed numbers: choosing a site changed nothing on the dashboard, and the site comparison disagreed with the
 * Analytics page beside it. As on the server (app/api/v1/endpoints/analytics.py), a site narrows devices, clients,
 * ports, controllers, alerts, audit and incidents, while security stays that of the whole organization (named in
 * `organization_wide`), and only
 * those of a period follow `hours`.
 */
import { deviceFirmwareStatus } from './firmwareFixtures';
import {
  alerts, countedControllers as controllers, dashboardSummary, demoAvg, demoCameras, demoDeviceMetrics, demoVendorLabels, demoVoipPhones,
  devices, enterpriseAnalytics, incidents, sites,
} from './fixtures';

type Query = Record<string, unknown>;

const DAY_MS = 86_400_000;
const pct = (part: number, whole: number) => (whole > 0 ? Math.round((1000 * part) / whole) / 10 : null);
const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);
const countBy = (values: string[]) =>
  values.reduce<Record<string, number>>((acc, v) => ({ ...acc, [v]: (acc[v] ?? 0) + 1 }), {});

const onlinePct = (rows: { status: string }[]) => pct(rows.filter((d) => d.status === 'online').length, rows.length) ?? 0;

/** The organization's score, moved by the site's own online share, which the server weighs 40%. */
const siteScore = (rows: { status: string }[]) =>
  Math.round(enterpriseAnalytics.health_score + 0.4 * (onlinePct(rows) - onlinePct(demoDeviceMetrics)));

/** How much of the organization's clients and port traffic belongs to a site. */
function shares(siteId: string) {
  const clients = (rows: object[]) => sum(rows.map((d) => Number((d as Query).connected_clients ?? 0)));
  const switches = (rows: { device_type: string }[]) => rows.filter((d) => d.device_type === 'switch').length;
  const own = devices.filter((d) => d.site_id === siteId);
  return { clients: clients(own) / clients(devices), ports: switches(own) / switches(devices) };
}

/** Every number of a flat object times a share; the rest as it is. */
function scaled<T extends object>(from: T, share: number): T {
  return Object.fromEntries(
    Object.entries(from).map(([k, v]) => [k, typeof v === 'number' ? Math.round(v * share) : v]),
  ) as T;
}

export function demoSummaryReply(q: Query) {
  if (!q.site_id) return dashboardSummary;
  const siteId = String(q.site_id);
  const own = demoDeviceMetrics.filter((d) => d.site_id === siteId);
  const ownAlerts = new Set(alerts.filter((a) => a.site_id === siteId).map((a) => a.id));
  const firing = dashboardSummary.top_issues.filter((a) => ownAlerts.has(a.id));
  const share = shares(siteId);
  return {
    ...dashboardSummary,
    total_devices: own.length,
    devices_online: own.filter((d) => d.status === 'online').length,
    devices_offline: own.filter((d) => d.status === 'offline').length,
    devices_warning: own.filter((d) => d.status === 'degraded').length,
    total_sites: 1,
    total_clients: Math.round(dashboardSummary.total_clients * share.clients),
    active_alerts: firing.length,
    critical_alerts: firing.filter((a) => a.severity === 'critical').length,
    total_rx_bytes_24h: Math.round(dashboardSummary.total_rx_bytes_24h * share.ports),
    total_tx_bytes_24h: Math.round(dashboardSummary.total_tx_bytes_24h * share.ports),
    health_score_avg: siteScore(own),
    top_issues: firing,
    recent_alerts: dashboardSummary.recent_alerts.filter((a) => ownAlerts.has(a.id)),
  };
}

export function demoEnterpriseReply(q: Query) {
  const all = enterpriseAnalytics;
  const hours = Number(q.hours) || 24;
  const period = hours / 24;
  const byLevel = scaled(all.audit.by_level, period);
  const reply = {
    ...all,
    hours,
    organization_wide: [] as string[],
    security: {
      ...all.security,
      failed_logins_window: Math.round(all.security.failed_logins_window * period),
      total_security_events: Math.round(all.security.total_security_events * period),
    },
    audit: { total_events: sum(Object.values(byLevel)), by_level: byLevel, by_source: scaled(all.audit.by_source, period) },
  };
  if (!q.site_id) return reply;

  const siteId = String(q.site_id);
  const own = demoDeviceMetrics.filter((d) => d.site_id === siteId);
  const share = shares(siteId);
  const cpu = own.map((d) => d.cpu).filter((v) => v > 0);
  const memory = own.map((d) => d.memory).filter((v) => v > 0);
  const top = (key: 'cpu' | 'memory') => own.filter((d) => d[key] > 0).sort((a, b) => b[key] - a[key]).slice(0, 8);
  const ports = scaled(all.ports, share.ports);
  const auditShare = own.length / demoDeviceMetrics.length;
  const siteLevels = scaled(reply.audit.by_level, auditShare);
  const siteIncidents = incidents.filter((i) => i.site_id === siteId);
  const incidentsIn = (status: string) => siteIncidents.filter((i) => i.status === status).length;
  return {
    ...reply,
    health_score: siteScore(own),
    organization_wide: [
      'security.unresolved_anomalies', 'security.total_security_events', 'security.failed_logins_window', 'security.active_ip_blocks',
    ],
    audit: {
      total_events: sum(Object.values(siteLevels)), by_level: siteLevels, by_source: scaled(reply.audit.by_source, auditShare),
    },
    incidents: {
      open: incidentsIn('open'), investigating: incidentsIn('investigating'), resolved: incidentsIn('resolved'), total: siteIncidents.length,
    },
    total_sites: 1,
    sites: reply.sites.filter((s) => s.id === siteId),
    controllers: reply.controllers.filter((c) => controllers.find((x) => x.id === c.id)?.site_id === siteId),
    fleet: {
      ...all.fleet,
      total: own.length,
      online: own.filter((d) => d.status === 'online').length,
      offline: own.filter((d) => d.status === 'offline').length,
      degraded: own.filter((d) => d.status === 'degraded').length,
      avg_cpu: demoAvg(cpu),
      avg_memory: demoAvg(memory),
      max_cpu: Math.max(0, ...cpu),
      max_memory: Math.max(0, ...memory),
      by_type: Object.fromEntries([...new Set(own.map((d) => d.type))].map((type) => {
        const rows = own.filter((d) => d.type === type);
        const online = rows.filter((d) => d.status === 'online').length;
        return [type, { total: rows.length, online, offline: rows.length - online }];
      })),
      by_manufacturer: Object.entries(countBy(own.map((d) => demoVendorLabels[d.vendor] ?? d.vendor)))
        .map(([name, count]) => ({ name, count }))
        .sort((a, b) => b.count - a.count),
    },
    clients: {
      ...scaled(all.clients, share.clients),
      avg_signal_dbm: share.clients > 0 ? all.clients.avg_signal_dbm : null,
      signal_distribution: share.clients > 0 ? scaled(all.clients.signal_distribution, share.clients) : {},
      top_ssids: share.clients > 0 ? all.clients.top_ssids.map((s) => scaled(s, share.clients)) : [],
    },
    ports: { ...ports, down: ports.total - ports.up },
    top_devices_cpu: top('cpu').map(({ id, name, type, cpu: value, status }) => ({ id, name, type, cpu: value, status })),
    top_devices_memory: top('memory').map(({ id, name, type, memory: value, status }) => ({ id, name, type, memory: value, status })),
  };
}

export function demoComparisonReply() {
  const now = Date.now();
  const rows = sites.map((site) => {
    const at = <T extends { site_id?: string | null }>(list: T[]) => list.filter((x) => x.site_id === site.id);
    const own = at(demoDeviceMetrics);
    const type = (name: string) => own.filter((d) => d.type === name).length;
    const online = own.filter((d) => d.status === 'online').length;
    // Neither online nor offline, and no part of the share, as on the server.
    const unknown = own.filter((d) => d.status === 'unknown').length;
    const phones = at(demoVoipPhones);
    const ownAlerts = at(alerts);
    const open = ownAlerts.filter((a) => a.status === 'active');
    const since = (days: number) => ownAlerts.filter((a) => now - new Date(a.triggered_at).getTime() <= days * DAY_MS).length;
    const ownControllers = at(controllers);
    // Comparable only: both versions known, as on the server.
    const tracked = at(deviceFirmwareStatus).filter((f) => f.latest_version && f.current_version);
    const compliant = tracked.filter((f) => f.is_up_to_date).length;
    return {
      site_id: site.id,
      name: site.name,
      slug: site.slug,
      devices: {
        total: own.length, online, unknown, online_pct: pct(online, own.length - unknown),
        switches: type('switch'), access_points: type('access_point'), cameras: at(demoCameras).length,
        firewalls: type('firewall'), phones: type('voip_phone'),
      },
      phones: {
        total: phones.length,
        sip_registered: phones.filter((p) => p.sip_registered).length,
        managed: phones.filter((p) => p.lifecycle_state === 'managed').length,
      },
      alerts: {
        open: open.length, critical_open: open.filter((a) => a.severity === 'critical').length,
        last_24h: since(1), last_7d: since(7),
      },
      controllers: { total: ownControllers.length, connected: ownControllers.filter((c) => c.status === 'connected').length },
      firmware: { tracked: tracked.length, compliant, compliance_pct: pct(compliant, tracked.length) },
    };
  });
  const total = (value: (row: (typeof rows)[number]) => number) => sum(rows.map(value));
  return {
    sites: rows,
    summary: {
      total_sites: rows.length,
      total_devices: total((r) => r.devices.total),
      total_online_devices: total((r) => r.devices.online),
      total_phones: total((r) => r.phones.total),
      total_alerts_open: total((r) => r.alerts.open),
      total_critical_open: total((r) => r.alerts.critical_open),
      total_controllers: total((r) => r.controllers.total),
      generated_at: new Date(now).toISOString(),
    },
  };
}
