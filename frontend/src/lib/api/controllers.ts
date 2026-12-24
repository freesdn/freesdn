// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { toPublicHost } from './asked';
import { api } from './client';

export interface TestConnectionResult {
  success: boolean;
  message: string;
  controller_id?: string;
  status?: string;
  error?: string;
  details?: {
    latency_ms?: number;
    controller_version?: string;
    controller_name?: string;
    site_count?: number;
    device_count?: number;
    api_version?: string;
  };
}

export interface ControllerMetadata {
  controller_id: string;
  controller_name: string;
  controller_type: string;
  status: string;
  runtime_status: {
    cpu_util?: number;
    mem_util?: number;
    disk_util?: number;
    uptime?: number;
    version?: string;
    model?: string;
    device_count?: number;
    site_count?: number;
    client_count?: number;
  };
  device_counts: {
    total: number;
    online: number;
    offline: number;
    switches: number;
    access_points: number;
    gateways: number;
  };
  /** Null: nothing says how many. */
  client_count: number | null;
  poe_budget: {
    /** Null: not every switch with a budget says its part, so there is no total. */
    total_budget_watts: number | null;
    total_consumed_watts: number | null;
    total_remaining_watts: number | null;
    switches_with_poe: number;
  };
  firmware: {
    total_devices: number;
    up_to_date: number;
    needs_upgrade: number;
    devices: Array<{
      mac: string;
      name: string;
      current: string | null;
      latest: string | null;
      /** Null: nobody compared this version with a newer one. */
      needs_upgrade: boolean | null;
    }>;
  };
  sync: {
    last_sync: string | null;
    last_sync_duration_seconds: number | null;
    last_error: string | null;
    error_history: Array<{ timestamp: string; error: string }>;
  };
  site_mappings: Record<string, string>;
  devices: Array<{
    id: string;
    name: string;
    type: string;
    status: string;
    mac: string;
    ip: string | null;
    model: string | null;
    firmware_version: string | null;
    cpu_usage: number | null;
    memory_usage: number | null;
    uptime: number | null;
    poe_budget_watts: number | null;
    poe_consumed_watts: number | null;
    radios: Array<{
      band: string;
      channel: number;
      channel_width: string;
      tx_power: number;
      clients: number;
    }> | null;
    clients: number | null;
  }>;
}

/** Returned by ``GET /controllers/{id}/capabilities``. Sourced from
 *  the adapter's ``AdapterManifest``; flat ``capabilities`` is the
 *  set the UI checks against, ``by_device_type`` lets a page scope
 *  by device type (e.g. show "WIDS/WIPS" only when ``access_point``
 *  advertises it). */
export interface ControllerCapabilities {
  controller_id: string;
  adapter_id: string;
  adapter_name?: string;
  vendor?: string;
  version?: string;
  supported_versions?: string[];
  capabilities: string[];
  by_device_type: Record<string, string[]>;
  auth_methods?: string[];
  supports_bulk_operations?: boolean;
}

/** Live read-only storage inventory for a TrueNAS appliance.
 *  Returned by ``GET /controllers/{id}/storage`` (proxied to the
 *  TrueNAS WS JSON-RPC API). */
export interface StoragePoolRedundancy {
  type: string; // RAIDZ1/2/3, MIRROR, STRIPE, UNKNOWN
  vdevs: number;
  width: number;
}

export interface StoragePoolScrub {
  function: string | null;
  state: string | null; // FINISHED / SCANNING / …
  errors: number | null;
  percentage: number | null;
  finished_at_ms: number | null;
}

export interface StoragePool {
  name: string;
  status: string;
  healthy: boolean;
  size: number;
  allocated: number;
  free: number;
  fragmentation: string;
  usage_percent: number;
  is_decrypted: boolean;
  redundancy: StoragePoolRedundancy;
  scrub: StoragePoolScrub | null;
}

export interface StorageDisk {
  name: string;
  type: string;
  model: string;
  serial: string;
  size: number;
  pool: string | null;
  vdev_type: string | null;
  zfs_status: string | null;
  read_errors: number | null;
  write_errors: number | null;
  checksum_errors: number | null;
  temperature_c: number | null;
  transfermode: string;
  /** In no imported pool, as TrueNAS's disk.details says (boot disks are not); null when it could not say. */
  unused: boolean | null;
  /** The exported pool an unused disk still holds: a new pool on it would destroy that pool. */
  exported_pool: string | null;
}

export interface StorageAlert {
  level: string; // INFO/NOTICE/WARNING/ERROR/CRITICAL/ALERT
  klass: string;
  message: string;
  at_ms: number | null;
  one_shot: boolean;
}

export interface StorageService {
  service: string; // cifs/nfs/iscsitarget/ssh/…
  state: string; // RUNNING / STOPPED
  enabled: boolean;
}

export interface StorageDataset {
  id: string;
  name: string;
  pool: string;
  type: string;
  mountpoint: string | null;
  encrypted: boolean;
  locked: boolean;
  used_bytes: number;
  available_bytes: number;
  quota_bytes: number;
}

export interface StorageSnapshot {
  id: string;          // dataset@name
  name: string;
  dataset: string;
  created_at: string | null;
  used_bytes: number;
}

export interface StorageInventory {
  controller_id: string;
  name: string;
  host: string;
  transport: string | null;
  system: {
    version: string;
    hostname: string;
    product: string;
    serial: string;
    physmem: number;
    uptime_seconds: number;
    timezone: string;
  };
  health: {
    /** "unknown" (since 27.01): nothing is wrong in what was read, and the alerts were not. */
    status: 'ok' | 'unknown' | 'warning' | 'error';
    status_reason?: string | null;
    pool_count: number;
    /** null when the appliance did not give its alerts (`unread` names them then). */
    alert_count: number | null;
    critical_alert_count: number | null;
  };
  /**
   * What the appliance did not give, since 27.01: `alerts`, `disk_temperatures`, `unused_disks`, `services`,
   * `snapshot_tasks`, `replication`, `cloudsync`. An older backend leaves it out and answers empty lists and 0.
   */
  unread?: string[];
  alerts: StorageAlert[];
  services: StorageService[];
  data_protection: { snapshot_tasks: number | null; replication: number | null; cloudsync: number | null };
  pools: StoragePool[];
  disks: StorageDisk[];
  datasets: StorageDataset[];
  snapshot_count: number;
  snapshots: StorageSnapshot[];
}

/** GET /controllers/{id}/remote-sites: the sites the controller names now, and where they are mapped (Omada only). */
export interface ControllerRemoteSites {
  controller_id: string;
  remote_sites: Array<{ id: string; name: string | null }>;
  freesdn_sites: Array<{ id: string; name: string }>;
  current_mappings: Record<string, string>;
}

export const controllersApi = {
  /** One page (`{ items, total }`); the server allows at most 100 a page. */
  getAll: (siteId?: string, perPage?: number, controllerType?: string, page?: number, isActive?: boolean) =>
    api.get('/controllers/', {
      params: { site_id: siteId, per_page: perPage, controller_type: controllerType, page, is_active: isActive },
    }),
  getById: (id: string) => api.get(`/controllers/${id}`),
  getMetadata: (id: string) => api.get<ControllerMetadata>(`/controllers/${id}/metadata`),
  /** Adapter-advertised capabilities. UI uses these to hide tabs / buttons
   *  for features the underlying adapter doesn't support. */
  getCapabilities: (id: string) =>
    api.get<ControllerCapabilities>(`/controllers/${id}/capabilities`),
  /** Both are asked about first (409, `useAskedRequest`) when the address is a public one. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  create: (data: Record<string, any>, confirmed = false) => api.post('/controllers/', data, toPublicHost(confirmed)),
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  update: (id: string, data: Record<string, any>, confirmed = false) =>
    api.patch(`/controllers/${id}`, data, toPublicHost(confirmed)),
  delete: (id: string) => api.delete(`/controllers/${id}`),
  sync: (id: string) => api.post(`/controllers/${id}/sync`),
  /** Test connection for an existing (saved) controller */
  test: (id: string) => api.post<TestConnectionResult>(`/controllers/${id}/test`),
  /** Live read-only TrueNAS storage inventory (system + pools + disks + datasets). */
  getStorage: (id: string) => api.get<StorageInventory>(`/controllers/${id}/storage`),
  /** Test connection before creating a controller (pre-creation probe). Asked about first, as `create`. */
  testConnection: (data: Record<string, unknown>, confirmed = false) =>
    api.post<TestConnectionResult>('/controllers/test-connection', data, toPublicHost(confirmed)),
  // Site mapping endpoints
  getRemoteSites: (id: string) => api.get<ControllerRemoteSites>(`/controllers/${id}/remote-sites`),
  /** Replaces the whole map `{omada_site_id: freesdn_site_id}`. The body is the map itself, without a wrapper. */
  updateSiteMappings: (id: string, mappings: Record<string, string>) =>
    api.put(`/controllers/${id}/site-mappings`, mappings),
  probeRemoteSites: (data: Record<string, unknown>, confirmed = false) =>
    api.post('/controllers/probe-remote-sites', data, toPublicHost(confirmed)),
  // WiFi management
  getChannelUtilization: (id: string) => api.get(`/controllers/${id}/wifi/channel-utilization`),
  getRogueAps: (id: string) => api.get(`/controllers/${id}/wifi/rogue-aps`),
  getRadioSettings: (id: string) => api.get(`/controllers/${id}/wifi/radio-settings`),
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  updateRadioSettings: (id: string, data: Record<string, any>) =>
    api.put(`/controllers/${id}/wifi/radio-settings`, data),
};
