// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** One switch behind the API client: canned answers per route, and a list of what the page wrote. */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { configure } from '@testing-library/react';
import { api } from '@/lib/api/client';

// The page mounts a dozen queries: the default second is short on a busy machine.
configure({ asyncUtilTimeout: 5000 });

export const SWITCH = {
  id: 'sw-1', name: 'Core', model: 'SG3428', vendor: 'omada', site_id: 's1', site_name: 'HQ',
  total_ports: 2, poe_ports: 2, sfp_ports: 0, status: 'online', uptime: 1000, cpu_usage: 3, memory_usage: 20,
  ports_up: 1, ports_down: 1, ports_disabled: 0, poe_budget: 250, poe_used: 10, firmware_version: '1.0',
};

/** A port as the server sends it when it read the VLANs and the PoE state but nothing else. */
export const apiPort = (index: number, over: Record<string, unknown> = {}) => ({
  id: `p${index}`, device_id: 'sw-1', port_index: index, port_type: 'ethernet', name: `Port ${index}`,
  enabled: true, auto_negotiation: true, mtu: 1500, flow_control: false,
  vlan_config: { mode: 'trunk', native_vlan: 5, tagged_vlans: [10, 20] },
  poe_config: { enabled: true, mode: 'auto', power_limit: null },
  stp_config: null, security_config: null, status: { link_status: 'up' }, ...over,
});

export interface Write { method: string; path: string; body: unknown }
export type Answer = { status?: number; data: unknown };
export type Routes = Record<string, Answer | ((body: unknown) => Answer)>;

const CAPS = { can_port_control: true, can_poe_control: true, effective_caps: {}, profile_restrictions: {} };

/** Answer the client's requests: `routes` by "METHOD /path" or "/path" (any method). Returns the writes seen. */
export function fakeSwitchApi(routes: Routes = {}): Write[] {
  const writes: Write[] = [];
  const base: Routes = {
    '/switches': { data: { items: [SWITCH], total: 1 } },
    '/switches/sw-1/ports': { data: [apiPort(1), apiPort(2)] },
    '/switches/profiles': { data: [] },
    ...routes,
  };
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const method = (config.method ?? 'get').toUpperCase();
    const body = typeof config.data === 'string' && config.data ? JSON.parse(config.data) : config.data;
    if (method !== 'GET') writes.push({ method, path, body });
    const route = base[`${method} ${path}`] ?? base[path]
      ?? { data: path.endsWith('/capabilities') ? CAPS : method === 'GET' ? [] : { success: true } };
    const { status = 200, data } = typeof route === 'function' ? route(body) : route;
    const response = { config, data, status, statusText: String(status), headers: {} } as AxiosResponse;
    if (status >= 400) throw new AxiosError(`Request failed with status code ${status}`, 'ERR_BAD_RESPONSE', config, null, response);
    return response;
  };
  return writes;
}

/** The error envelope the backend sends. */
export const refused = (status: number, message: string): Answer => ({
  status, data: { error: { code: status, message, request_id: 'r1' } },
});
