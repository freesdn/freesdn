// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The plugins of the demo: the ones FreeSDN really publishes. The demo used to show an invented "n8n Bridge" with a
 * rating, 1280 downloads and reviews nobody wrote.
 *
 * `pluginCatalog.json` holds the fields the pages use of `registry/public/plugins.json`; `pluginsParity.test.ts` fails
 * when the registry moves on. A server counts installs, ratings and reviews for itself, so here they are all zero.
 */
import catalog from './pluginCatalog.json';

const seconds = (minutesAgo: number) => Math.round(Date.now() / 1000 - minutesAgo * 60);

const summary = (p: (typeof catalog)[number]) => ({
  plugin_id: p.plugin_id, slug: p.slug, name: p.name, short_description: p.short_description, author_name: p.author_name,
  category: p.category, tags: p.tags, latest_version: p.latest_version, icon_url: null,
  download_count: 0, rating: 0, rating_count: 0, is_verified: false, signed_catalog: true, is_featured: false, status: 'published',
});

/** The manifest of plugins/new-device-watch in the registry, as the loader keeps it. */
export const demoPluginManifest = {
  id: 'new-device-watch',
  name: 'New Device Watch',
  version: '2.2.2',
  description: 'Raises an alert when a device appears that is not on your allowlist. Matches by MAC, by OUI vendor prefix, or by device type, and can hold new devices for review during a learning period so an existing network does not alert on everything at once.',
  author: 'FreeSDN',
  license: 'MIT',
  homepage: 'https://registry.freesdn.org/p/new-device-watch',
  min_core_version: '26.06.1',
  permissions: [
    { code: 'devices.read', name: 'Read Devices', description: 'Inspect a newly appeared device to describe it in the alert' },
    { code: 'sites.read', name: 'Read Sites', description: 'Name the site in the alert instead of showing a bare UUID' },
    { code: 'alerts.read', name: 'Read Alerts', description: 'Avoid raising a duplicate alert for a device already flagged' },
    { code: 'alerts.write', name: 'Write Alerts', description: 'Raise the alert when an unrecognised device appears' },
  ],
  event_subscriptions: ['device.discovered', 'device.adopted'],
  api_prefix: '/new-device-watch',
  nav_items: [{ path: '/new-device-watch', label: 'New Device Watch', icon: 'ShieldAlert', order: 82 }],
  dependencies: [],
  settings_schema: {
    type: 'object',
    properties: {
      enabled: { type: 'boolean', default: true, description: 'Master on/off switch' },
      severity: { type: 'string', enum: ['info', 'warning', 'error', 'critical'], default: 'warning', description: 'Severity for the alert raised on an unrecognised device' },
      allowed_macs: { type: 'string', default: '', description: 'Comma-separated MAC addresses that never alert. Separators and case are ignored, so aa:bb:cc:dd:ee:ff and AA-BB-CC-DD-EE-FF are the same entry.' },
      allowed_ouis: { type: 'string', default: '', description: 'Comma-separated OUI prefixes (first three MAC bytes) that never alert, e.g. "78:8a:20,b4:fb:e4". Use this to allow a whole vendor.' },
      allowed_types: { type: 'string', default: '', description: 'Comma-separated device types that never alert, e.g. "camera,phone"' },
      learning_mode: { type: 'boolean', default: false, description: 'Record what appears without raising alerts. Turn this on when first installing onto an established network, let a discovery run finish, then copy the learned MACs into allowed_macs and turn it off.' },
    },
  },
};

const installed = {
  plugin_id: demoPluginManifest.id,
  name: demoPluginManifest.name,
  version: demoPluginManifest.version,
  description: demoPluginManifest.description,
  author: demoPluginManifest.author,
  license: demoPluginManifest.license,
  homepage: demoPluginManifest.homepage,
  is_active: true,
  status: 'installed',
  plugin_dir: 'new-device-watch',
  manifest_cache: demoPluginManifest,
  installed_from: 'https://registry.freesdn.org/dl/new-device-watch-2.2.2.zip',
};

/** What the server says about each permission (app/plugins/capabilities.py), for the ones the installed plugin asks. */
export const demoPluginCapabilities = [
  { code: 'alerts.read', summary: 'Read existing alerts.', core_permissions: ['alert:read'], mutating: false },
  { code: 'alerts.write', summary: 'Raise and resolve alerts.', core_permissions: ['alert:create', 'alert:update'], mutating: true },
  { code: 'devices.read', summary: 'Read the device inventory: names, addresses, status and ports.', core_permissions: ['device:read'], mutating: false },
  { code: 'sites.read', summary: "Read the sites in this organization, subject to the caller's own site grants.", core_permissions: ['site:read'], mutating: false },
];

function browse(q: Record<string, unknown>) {
  const text = String(q.q ?? '').toLowerCase();
  const perPage = Number(q.per_page ?? 20);
  const page = Number(q.page ?? 1);
  const found = catalog
    .filter((p) => !q.category || p.category === q.category)
    .filter((p) => !text || p.name.toLowerCase().includes(text) || p.short_description.toLowerCase().includes(text))
    .sort((a, b) => a.name.localeCompare(b.name));
  return {
    plugins: found.slice((page - 1) * perPage, page * perPage).map(summary),
    total: found.length, page, per_page: perPage, pages: Math.ceil(found.length / perPage),
  };
}

function categories() {
  const counts = new Map<string, number>();
  for (const p of catalog) counts.set(p.category, (counts.get(p.category) ?? 0) + 1);
  return { categories: [...counts].map(([category, count]) => ({ category, count })) };
}

/** The demo's answer to a read of the plugin pages; undefined for a path this file does not know. */
export function pluginRead(path: string, q: Record<string, unknown>): unknown {
  const parts = path.replace(/\/$/, '').split('/').slice(1);
  if (parts[0] === 'plugins') {
    if (parts.length === 1) return [installed];
    if (parts[1] === 'capabilities') return demoPluginCapabilities;
    if (parts[1] === 'supervision') return { quarantined: [], plugins: {} };
    if (parts[1] !== installed.plugin_id) return undefined;
    if (parts.length === 2) return installed;
    if (parts[2] === 'settings') return { settings: { enabled: true, severity: 'warning', allowed_macs: '02:00:00:00:10:01', allowed_ouis: '', allowed_types: 'phone', learning_mode: false } };
    if (parts[2] === 'schedules') return [{
      name: 'inventory_audit', method: 'scheduled_audit', interval_seconds: 1800,
      description: 'Sweep the whole inventory for devices that are not on the allowlist. Catches what the event path cannot see: anything that appeared while the plugin was not running, or before it was installed.',
      enabled: true, next_run_at: seconds(-18), last_run: { status: 'ok', started_at: seconds(12), duration_ms: 420, error: null },
      runs_this_worker: 47, failures_this_worker: 0, blocked_this_worker: null,
    }];
    return undefined;
  }
  if (parts[0] !== 'marketplace' || parts[1] !== 'plugins') return undefined;
  if (parts.length === 2) return browse(q);
  if (parts[2] === 'featured') return [];
  if (parts[2] === 'categories') return categories();
  const entry = catalog.find((p) => p.slug === parts[2]);
  if (!entry) return undefined;
  if (parts[3] === 'versions') return { versions: [] };
  if (parts[3] === 'reviews') return { reviews: [], page: 1 };
  if (parts.length > 3) return undefined;
  return {
    ...summary(entry), description: entry.description, author_url: null, banner_url: null, screenshots: [],
    download_url: entry.download_url, checksum_sha256: entry.checksum_sha256, package_size: null, min_core_version: entry.min_core_version,
  };
}
