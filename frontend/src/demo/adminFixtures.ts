// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo fixtures for the admin surfaces: users, roles, credentials, webhooks
 * and integrations. One team, so the Users page, the role counts and the audit
 * log name the same people.
 *
 * Honesty rules kept here:
 * - built-in roles come from systemRoles.ts (parity-tested against the backend);
 * - integration types, event categories and templates are the backend's own
 *   (app/api/v1/endpoints/integrations.py, parity-tested), and the demo
 *   integrations only use types that work through a webhook (n8n, generic
 *   webhook) and only events the platform publishes;
 * - credentials never carry a secret (the API never returns one).
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import type { EventCategory, Integration, IntegrationTemplate, IntegrationType } from '@/lib/api/types';
import { demoIds, demoUser } from './identity';
import { systemRoleSource } from './systemRoles';

const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();

// ── Users ───────────────────────────────────────────────────────────────────
const user = (
  n: number,
  email: string,
  username: string,
  full_name: string,
  role: string,
  is_active: boolean,
  mfa: boolean,
  lastLoginMin: number | null,
) => ({
  id: n === 1 ? demoUser.id : `10000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
  email,
  username,
  full_name,
  role,
  organization_id: demoIds.org,
  is_active,
  is_verified: true,
  mfa_enabled: mfa,
  last_login: lastLoginMin === null ? null : iso(lastLoginMin),
  language: 'en',
  created_at: iso(43_200 - n * 900),
  updated_at: iso(1_440),
});

export const demoUsers = [
  user(1, demoUser.email, demoUser.username, demoUser.full_name, 'super_admin', true, false, 1),
  user(2, 'front-desk@example.com', 'front-desk', 'Front Desk (shared)', 'viewer', true, false, 95),
  user(3, 'security@example.com', 'secops', 'Security Operations', 'operator', true, true, 30),
  user(4, 'auditor@example.com', 'auditor', 'External Auditor (time limited)', 'viewer', false, true, 20_160),
  user(5, 'priya@example.com', 'priya', 'Priya Nandakumar', 'org_admin', true, true, 52),
  user(6, 'riley@example.com', 'riley', 'Riley Okafor', 'operator', true, false, null),
  user(7, 'marta@example.com', 'marta', 'Marta Lindqvist', 'admin', true, true, 12),
  user(8, 'tomas@example.com', 'tomas', 'Tomas Ferreira-Albuquerque', 'site_admin', true, true, 240),
  user(9, 'noc-night@example.com', 'noc-night', 'NOC Night Shift (shared)', 'operator', true, true, 410),
  user(10, 'ana@example.com', 'ana', 'Ana Kowalczyk', 'site_admin', true, false, 1_900),
  user(11, 'dc-vendor@example.com', 'dc-vendor', 'Datacenter Remote Hands', 'guest', true, true, 8_600),
  user(12, 'helpdesk@example.com', 'helpdesk', 'Help Desk', 'viewer', true, false, 33),
  user(13, 'jun@example.com', 'jun', 'Jun Takahashi', 'operator', false, false, 64_800),
  user(14, 'sam@example.com', 'sam', 'Sam Achterberg', 'viewer', true, true, 5),
];

// ── Roles ───────────────────────────────────────────────────────────────────
// Who is limited to which sites; anyone without a row reaches every site.
const siteGrant = (n: number, who: number, site_id: string, access_level: string | null): S['UserSiteAccessResponse'] => ({
  id: `11000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
  user_id: demoUsers[who - 1].id,
  site_id,
  site_deleted: false,
  access_level,
  created_at: iso(20_160),
  updated_at: iso(20_160),
});
const siteGrants = [
  siteGrant(1, 6, demoIds.hq, null),
  siteGrant(2, 6, demoIds.branch, 'read'),
  siteGrant(3, 8, demoIds.branch, null),
  siteGrant(4, 11, demoIds.dc, 'read'),
];
/** GET /organizations/{id}/site-access. */
export const siteAccess = (userId?: unknown) => siteGrants.filter((g) => !userId || g.user_id === userId);

const countRole = (slug: string) => demoUsers.filter((u) => u.role === slug).length;

const customRoles: S['RoleResponse'][] = [
  {
    id: 'c1000000-0000-4000-8000-000000000001',
    name: 'Network Admin',
    slug: 'network_admin',
    description: 'Switching, Wi-Fi and VLANs at every site; no users, firewall or firmware upgrades.',
    permissions: ['site:read', 'controller:read', 'device:*', 'network:*', 'network.vlan.manage', 'network.wifi.manage', 'firmware:read', 'alert:*', 'audit:read'],
    level: 50,
    is_system: false,
    is_default: false,
    user_count: 0, // the backend reports 0 for custom roles (roles.py _custom_to_response)
    organization_id: demoIds.org,
  },
  {
    id: 'c1000000-0000-4000-8000-000000000002',
    name: 'Camera Reviewer',
    slug: 'camera_reviewer',
    description: 'Live view, playback and evidence export for the security team.',
    permissions: ['site:read', 'cameras.view', 'cameras.playback', 'cameras.export', 'audit:read'],
    level: 15,
    is_system: false,
    is_default: false,
    user_count: 0,
    organization_id: demoIds.org,
  },
];

export const demoRoles: S['RoleResponse'][] = [
  ...systemRoleSource.map((r) => ({
    ...r,
    is_system: true,
    is_default: r.slug === 'viewer',
    user_count: countRole(r.slug),
    organization_id: null,
  })),
  ...customRoles,
];

// ── Credentials (no secrets: the API never returns one) ─────────────────────
const cred = (
  n: number,
  name: string,
  credential_type: S['CredentialType'],
  scope: S['CredentialScope'],
  vendor: string | null,
  site_id: string | null,
  username: string | null,
  devices_count: number,
  test: string | null,
  usedMin: number | null,
  extra: Partial<S['CredentialResponse']> = {},
): S['CredentialResponse'] => ({
  id: `c2000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
  name,
  description: null,
  credential_type,
  scope,
  vendor,
  site_id,
  username,
  is_default: false,
  is_active: true,
  last_used: usedMin === null ? null : iso(usedMin),
  last_test_result: test,
  options: {},
  devices_count,
  created_at: iso(60 * 24 * (90 - n * 4)),
  updated_at: iso(60 * 24 * (10 - (n % 7))),
  ...extra,
});

export const demoCredentials: S['CredentialResponse'][] = [
  cred(1, 'Omada controller API', 'api_key', 'vendor', 'omada', null, null, 38, 'reachable', 3, { is_default: true, description: 'Open API client for the HQ Omada controller.' }),
  cred(2, 'OPNsense API (HQ and DC)', 'api_key', 'vendor', 'opnsense', null, 'freesdn-api', 3, 'reachable', 2, { is_default: true }),
  cred(3, 'MikroTik REST (read-write)', 'username_password', 'vendor', 'mikrotik', null, 'freesdn', 9, 'reachable', 5),
  cred(4, 'UniFi Network (branch)', 'username_password', 'site', 'unifi', demoIds.branch, 'freesdn-svc', 12, 'reachable', 4),
  cred(5, 'Proxmox API token', 'token', 'vendor', 'proxmox', null, 'freesdn@pve!monitor', 3, 'reachable', 1, { description: 'PVEAuditor plus VM.PowerMgmt on /vms.' }),
  cred(6, 'TrueNAS API key', 'api_key', 'vendor', 'truenas', null, null, 1, 'reachable', 6),
  cred(7, 'Hikvision ISAPI (cameras)', 'basic_auth', 'vendor', 'hikvision', null, 'freesdn-view', 18, 'failed', 45, { description: 'Lobby NVR refused the password after its firmware reset.' }),
  cred(8, 'FreePBX REST', 'token', 'vendor', 'freepbx', null, null, 1, 'reachable', 9),
  cred(9, 'Grandstream phone admin', 'username_password', 'vendor', 'grandstream', null, 'admin', 24, null, null),
  cred(10, 'OpenWrt ubus (annex and LTE)', 'username_password', 'vendor', 'openwrt', null, 'freesdn', 4, 'reachable', 11),
  cred(11, 'SNMP v2c read-only (legacy)', 'snmp_community', 'global', null, null, null, 7, 'reachable', 15, { options: { version: '2c' } }),
  cred(12, 'Datacenter jump host', 'ssh_key', 'site', null, demoIds.dc, 'netops', 2, 'reachable', 300),
  cred(13, 'pfSense (retired branch firewall)', 'api_key', 'vendor', 'pfsense', null, 'freesdn', 0, null, 60 * 24 * 40, { is_active: false, description: 'Kept until the branch archive is signed off.' }),
];

// ── Webhooks and deliveries ─────────────────────────────────────────────────
export const demoWebhooks: S['WebhookResponse'][] = [
  { id: 'e1000000-0000-4000-8000-000000000001', name: 'n8n: device status', description: 'Feeds the on-call workflow in n8n.', url: 'https://n8n.example.com/webhook/freesdn-device-status', enabled: true, verify_ssl: true, event_types: ['device.status.changed', 'alert.fired'], retry_count: 3, success_count: 4_812, failure_count: 3, last_triggered: iso(4), last_success: iso(4), last_failure: iso(60 * 24 * 3), created_at: iso(60 * 24 * 80), updated_at: iso(60 * 24 * 5) },
  { id: 'e1000000-0000-4000-8000-000000000002', name: 'SIEM: security stream', description: 'Security and collector events to the log platform.', url: 'https://siem.example.com/ingest/freesdn', enabled: true, verify_ssl: true, event_types: ['security.alert', 'collector.syslog.received', 'collector.trap.received'], retry_count: 5, success_count: 19_204, failure_count: 41, last_triggered: iso(1), last_success: iso(1), last_failure: iso(130), created_at: iso(60 * 24 * 60), updated_at: iso(60 * 24 * 2) },
  { id: 'e1000000-0000-4000-8000-000000000003', name: 'Change board: sync results', description: null, url: 'https://changes.example.com/hooks/freesdn', enabled: true, verify_ssl: true, event_types: ['controller.sync.failed', 'gateway.sync.failed', 'controller.unreachable'], retry_count: 3, success_count: 212, failure_count: 19, last_triggered: iso(47), last_success: iso(60 * 6), last_failure: iso(47), created_at: iso(60 * 24 * 30), updated_at: iso(47) },
  { id: 'e1000000-0000-4000-8000-000000000004', name: 'Lab receiver (paused)', description: 'Test endpoint; paused while the lab is rebuilt.', url: 'https://lab-hooks.example.test/freesdn', enabled: false, verify_ssl: false, event_types: ['discovery.completed', 'adoption.completed'], retry_count: 0, success_count: 77, failure_count: 0, last_triggered: iso(60 * 24 * 12), last_success: iso(60 * 24 * 12), last_failure: null, created_at: iso(60 * 24 * 20), updated_at: iso(60 * 24 * 12) },
];

export function webhookList(q: Record<string, unknown>): S['WebhookListResponse'] {
  const page = Math.max(1, Number(q.page) || 1);
  const per_page = Math.max(1, Number(q.per_page) || 20);
  const items = demoWebhooks.slice((page - 1) * per_page, page * per_page);
  return { items, total: demoWebhooks.length, page, per_page, pages: Math.max(1, Math.ceil(demoWebhooks.length / per_page)) };
}

export function webhookDeliveries(webhookId: string, q: Record<string, unknown>): S['WebhookDeliveryListResponse'] {
  const wh = demoWebhooks.find((w) => w.id === webhookId);
  const events = wh?.event_types?.length ? wh.event_types : ['device.status.changed'];
  const failing = webhookId.endsWith('3');
  const items: S['WebhookDeliveryResponse'][] = Array.from({ length: 25 }, (_, i) => {
    const failed = failing ? i % 3 === 0 : i === 7;
    const retrying = failing && i === 0;
    return {
      id: `${webhookId.slice(0, 8)}-d${String(i).padStart(3, '0')}`,
      webhook_id: webhookId,
      event_id: `evt-${String(9_000 - i)}`,
      event_type: events[i % events.length],
      status: retrying ? 'retrying' : failed ? 'failed' : 'delivered',
      attempt_number: failed ? 3 : 1,
      response_code: retrying || failed ? (failing ? 502 : 504) : 200,
      response_time_ms: failed ? 10_000 : 80 + ((i * 37) % 220),
      error_message: failed ? (failing ? 'HTTP 502 from changes.example.com' : 'Timed out after 10 s') : null,
      sent_at: iso(4 + i * 17),
      created_at: iso(4 + i * 17),
    };
  });
  const page = Math.max(1, Number(q.page) || 1);
  const per_page = Math.max(1, Number(q.per_page) || 50);
  return { items: items.slice((page - 1) * per_page, page * per_page), total: items.length, page, per_page };
}

export function webhookStats(webhookId: string): S['WebhookStatsResponse'] {
  const wh = demoWebhooks.find((w) => w.id === webhookId);
  const ok = wh?.success_count ?? 0;
  const bad = wh?.failure_count ?? 0;
  return {
    webhook_id: webhookId,
    enabled: wh?.enabled ?? false,
    total_deliveries: ok + bad,
    success: ok,
    failed: bad,
    pending: 0,
    retrying: webhookId.endsWith('3') ? 1 : 0,
    failure_count: bad,
    success_rate: ok + bad ? Math.round((ok / (ok + bad)) * 1000) / 10 : 0,
    avg_response_time_ms: 142,
    last_triggered: wh?.last_triggered ?? null,
  };
}

// ── Integrations (backend lists, copied verbatim; parity-tested) ────────────
export const integrationTypes: IntegrationType[] = [
  { id: 'n8n', label: 'n8n', description: 'Send FreeSDN events to an n8n workflow via webhook trigger.', default_events: ['device.status.changed', 'alert.fired'], setup_docs_url: 'https://docs.freesdn.org/integrations/n8n', icon: 'Workflow' },
  { id: 'slack', label: 'Slack', description: 'Sends the raw FreeSDN event payload, which Slack rejects. Use Settings -> Notifications for Slack, which formats the message properly.', use_instead: 'notifications', default_events: ['alert.fired', 'device.status.changed'], icon: 'MessageSquare' },
  { id: 'teams', label: 'Microsoft Teams', description: 'Sends the raw FreeSDN event payload, which Teams rejects. Use Settings -> Notifications for Teams, which formats the message properly.', use_instead: 'notifications', default_events: ['alert.fired'], icon: 'MessageSquare' },
  { id: 'pagerduty', label: 'PagerDuty', description: 'Creating and resolving incidents needs a PagerDuty routing key and its Events API payload, neither of which a webhook can carry. Install the PagerDuty plugin.', requires_plugin: 'pagerduty-incidents', default_events: ['alert.fired', 'alert.resolved'], icon: 'Bell' },
  { id: 'jira', label: 'Jira', description: 'Opening issues needs Jira credentials and its own issue payload, neither of which a webhook can carry. Install the Jira plugin.', requires_plugin: 'jira-tickets', default_events: ['alert.fired'], icon: 'TicketCheck' },
  { id: 'servicenow', label: 'ServiceNow', description: 'Creating incidents needs ServiceNow credentials and its Table API payload, neither of which a webhook can carry. Install the ServiceNow plugin.', requires_plugin: 'servicenow-incidents', default_events: ['alert.fired'], icon: 'TicketCheck' },
  { id: 'webhook', label: 'Generic Webhook', description: 'Send FreeSDN events to any HTTPS endpoint.', default_events: [], icon: 'Webhook' },
];

export const eventCategories: EventCategory[] = [
  { name: 'Device Events', events: ['device.status.changed', 'device.discovered', 'device.adopted', 'device.updated'] },
  { name: 'Service Events', events: ['sla.breach.created', 'sla.breach.resolved', 'camera.status.offline', 'camera.status.online'] },
  { name: 'Alert Events', events: ['alert.fired', 'alert.resolved'] },
  { name: 'Observability Events', events: ['collector.syslog.received', 'collector.trap.received'] },
  { name: 'Controller Events', events: ['controller.sync.started', 'controller.sync.completed', 'controller.sync.failed', 'controller.unreachable', 'controller.recovered'] },
  { name: 'Gateway Events', events: ['gateway.sync.completed', 'gateway.sync.failed'] },
  { name: 'Discovery Events', events: ['discovery.started', 'discovery.completed', 'discovery.failed'] },
  { name: 'Adoption Events', events: ['adoption.started', 'adoption.completed', 'adoption.failed'] },
  { name: 'Network Events', events: ['network.vlan.created', 'network.vlan.updated', 'network.vlan.deleted', 'network.wifi.created', 'network.wifi.updated', 'network.wifi.deleted'] },
  { name: 'VPN Events', events: ['vpn.connection.down', 'vpn.connection.degraded', 'vpn.connection.restored'] },
  { name: 'Security Events', events: ['security.alert'] },
];

export const integrationTemplates: IntegrationTemplate[] = [
  { id: 'n8n-device-monitor', name: 'n8n Device Monitor', integration_type: 'n8n', description: 'Send device status changes to an n8n workflow', default_events: ['device.status.changed'] },
  { id: 'security-event-stream', name: 'All events', integration_type: 'webhook', description: 'For a SIEM, a log aggregator or any other HTTPS endpoint.', default_events: [] },
];

export const demoIntegrations: Integration[] = [
  { id: 'a7000000-0000-4000-8000-000000000001', name: 'On-call workflow (n8n)', description: 'Device state changes and fired alerts into the n8n on-call flow.', integration_type: 'n8n', webhook_id: demoWebhooks[0].id, is_enabled: true, event_subscriptions: ['device.status.changed', 'alert.fired'], config: {}, last_delivery_at: iso(4), last_delivery_status: 'success', delivery_count_7d: 611, success_count_7d: 610, created_at: iso(60 * 24 * 80), updated_at: iso(60 * 24 * 5) },
  { id: 'a7000000-0000-4000-8000-000000000002', name: 'SIEM security stream', description: 'Security alerts and warning-level syslog/traps.', integration_type: 'webhook', webhook_id: demoWebhooks[1].id, is_enabled: true, event_subscriptions: ['security.alert', 'collector.syslog.received', 'collector.trap.received'], config: {}, last_delivery_at: iso(1), last_delivery_status: 'success', delivery_count_7d: 2_904, success_count_7d: 2_897, created_at: iso(60 * 24 * 60), updated_at: iso(60 * 24 * 2) },
  { id: 'a7000000-0000-4000-8000-000000000003', name: 'Change board sync failures', description: 'Failed controller and gateway syncs open a change-board ticket.', integration_type: 'webhook', webhook_id: demoWebhooks[2].id, is_enabled: true, event_subscriptions: ['controller.sync.failed', 'gateway.sync.failed', 'controller.unreachable'], config: {}, last_delivery_at: iso(47), last_delivery_status: 'failed', delivery_count_7d: 31, success_count_7d: 22, created_at: iso(60 * 24 * 30), updated_at: iso(47) },
];

/**
 * API keys, OAuth2 apps and SSO providers (Settings). Shapes are the backend's APIKeyResponse,
 * AppResponse and SSOProviderResponse; scopes are permission strings the API key form offers.
 * SSO stays within what the product claims (capability `sso`, beta): OIDC verified live, LDAP
 * implemented but not live-verified (shown as testing), SAML disabled, so no SAML provider.
 */
export const demoApiKeys: S['APIKeyResponse'][] = [
  { id: 'a8000000-0000-4000-8000-000000000001', name: 'Grafana dashboards', description: 'Read-only metrics for the NOC wall.', key_prefix: 'fsd_3f9a1c07', scopes: ['device:read', 'network:read'], is_active: true, created_at: iso(60 * 24 * 120), last_used: iso(3), expires_at: null },
  { id: 'a8000000-0000-4000-8000-000000000002', name: 'Backup exporter (nightly)', description: 'Pulls config backups to the offsite store.', key_prefix: 'fsd_b27e45d1', scopes: [], is_active: true, created_at: iso(60 * 24 * 64), last_used: iso(60 * 7), expires_at: iso(-60 * 24 * 300) },
  { id: 'a8000000-0000-4000-8000-000000000003', name: 'Change automation (Ansible AWX)', description: 'Runs approved playbooks against switch ports and VLANs.', key_prefix: 'fsd_6c0d92ae', scopes: ['device:read', 'device:write', 'network:read', 'network:write'], is_active: true, created_at: iso(60 * 24 * 30), last_used: iso(60 * 26), expires_at: iso(-60 * 24 * 60) },
  { id: 'a8000000-0000-4000-8000-000000000004', name: 'Camera snapshot kiosk', description: null, key_prefix: 'fsd_e81475bf', scopes: ['cameras.view'], is_active: true, created_at: iso(60 * 24 * 200), last_used: null, expires_at: iso(-60 * 24 * 12) },
  { id: 'a8000000-0000-4000-8000-000000000005', name: 'Old monitoring probe', description: 'Replaced by the Grafana key; kept for the audit trail.', key_prefix: 'fsd_09ab33c4', scopes: ['device:read'], is_active: false, created_at: iso(60 * 24 * 410), last_used: iso(60 * 24 * 95), expires_at: iso(60 * 24 * 30) },
];

export const demoOAuth2Apps: S['AppResponse'][] = [
  { id: 'a9000000-0000-4000-8000-000000000001', name: 'NOC status board', description: 'NOC wall display, registered ahead of the token endpoint.', client_id: 'Zq3c8Lr1V0nXbT6yEw2kHs9mPd4uAf7jGi5oNc1x', client_secret_prefix: 'b4Kx9Qm2Tz7R', redirect_uris: ['https://noc.example.com/auth/callback'], scopes: ['device:read', 'network:read', 'cameras:read'], grant_types: ['authorization_code', 'refresh_token'], is_confidential: true, is_active: true, logo_url: null, homepage_url: 'https://noc.example.com', created_at: iso(60 * 24 * 90) },
  { id: 'a9000000-0000-4000-8000-000000000002', name: 'Ticketing integration', description: 'Planned service desk lookup of device state.', client_id: 'Hn7Wd2Kp5Ys0Cq8Lb3Rv6Tx1Mz9Ge4Fa2Uj7Io0P', client_secret_prefix: 'P0sLw6Ne3Vd8', redirect_uris: [], scopes: ['device:read', 'automation:read'], grant_types: ['client_credentials'], is_confidential: true, is_active: true, logo_url: null, homepage_url: 'https://servicedesk.example.com', created_at: iso(60 * 24 * 45) },
  { id: 'a9000000-0000-4000-8000-000000000003', name: 'Field tech mobile app', description: 'Public client for the field technician app (not in use).', client_id: 'Tm4Rb8Ve1Xc6Nd0Qa3Ls7Wk2Hy5Gz9Jf1Uo4Ip8S', client_secret_prefix: 'n7Hq2Zc5Ke0W', redirect_uris: ['https://fieldtech.example.com/callback', 'http://127.0.0.1:8765/callback'], scopes: ['device:read', 'network:read'], grant_types: ['authorization_code', 'refresh_token'], is_confidential: false, is_active: false, logo_url: null, homepage_url: null, created_at: iso(60 * 24 * 15) },
];

const ssoBase = {
  organization_id: demoIds.org,
  icon_url: null,
  ldap_base_dn: null, ldap_bind_dn: null, ldap_group_search_filter: null, ldap_url: null, ldap_use_tls: null, ldap_user_search_filter: null,
  oidc_client_id: null, oidc_discovery_url: null, oidc_issuer: null, oidc_scopes: null,
  saml_entity_id: null, saml_name_id_format: null, saml_slo_url: null, saml_sso_url: null,
  extra_settings: { allowed_redirect_uris: [] as string[], trust_idp_mfa: false },
};
export const demoSsoProviders: S['SSOProviderResponse'][] = [
  { ...ssoBase, id: 'aa000000-0000-4000-8000-000000000001', name: 'Corporate Keycloak', slug: 'keycloak', description: 'Staff sign-in; groups map to FreeSDN roles.', protocol: 'oidc', status: 'active', display_order: 1, jit_provisioning: true, default_role: 'viewer', oidc_client_id: 'freesdn', oidc_discovery_url: 'https://sso.example.com/realms/staff/.well-known/openid-configuration', oidc_issuer: 'https://sso.example.com/realms/staff', oidc_scopes: 'openid profile email groups', attribute_mapping: { email: 'email', username: 'preferred_username', full_name: 'name' }, role_mapping: { site_admin: 'noc-admins', operator: 'noc-operators' }, created_at: iso(60 * 24 * 150), updated_at: iso(60 * 24 * 9) },
  { ...ssoBase, id: 'aa000000-0000-4000-8000-000000000002', name: 'Branch directory (LDAP)', slug: 'branch-ldap', description: 'Branch office directory, being tested before rollout.', protocol: 'ldap', status: 'testing', display_order: 2, jit_provisioning: false, default_role: 'viewer', ldap_url: 'ldaps://ldap.branch.example.test:636', ldap_use_tls: true, ldap_base_dn: 'dc=branch,dc=example,dc=test', ldap_bind_dn: 'cn=freesdn-bind,ou=service,dc=branch,dc=example,dc=test', ldap_user_search_filter: '(&(objectClass=person)(uid={username}))', ldap_group_search_filter: '(&(objectClass=groupOfNames)(member={user_dn}))', attribute_mapping: { email: 'mail', username: 'uid', full_name: 'cn' }, role_mapping: {}, created_at: iso(60 * 24 * 6), updated_at: iso(60 * 5) },
];
