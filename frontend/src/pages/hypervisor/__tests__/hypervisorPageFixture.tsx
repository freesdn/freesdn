// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The real Hypervisor page, Axios and stores; only the answers of the API are controlled. */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { cleanup, configure, screen } from '@testing-library/react';
import { afterEach, beforeEach } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useUIStore } from '@/stores';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import HypervisorPage from '../HypervisorPage';

// The page is large: its first render can take longer than the default second.
configure({ asyncUtilTimeout: 10_000 });

export const MAIN = 'c1';
export const node = (name: string, over: Record<string, unknown> = {}) => ({
  node: name, status: 'online', cpu_usage: 1, cpu_count: 4, memory_used: 1, memory_total: 4, memory_percent: 25,
  disk_used: 1, disk_total: 4, uptime: 100, pve_version: '', kernel_version: '', cpu_model: '', subscription_level: '', ...over,
});
export const guest = (vmid: number, over: Record<string, unknown> = {}) => ({
  vmid, name: `guest-${vmid}`, node: 'pve1', vm_type: 'qemu', status: 'running', template: false, tags: [],
  cpu_cores: 2, cpu_usage: 0, memory_mb: 2048, memory_used_mb: 512, disk_gb: 32, uptime: 100, ...over,
});

type Answer = unknown | ((config: InternalAxiosRequestConfig) => unknown);
export class Fail { constructor(public status = 502, public message = 'Proxmox did not answer') {} }

export function installHypervisorFixture() {
  const state = {
    controllers: [{ id: MAIN, name: 'Main cluster', controller_type: 'proxmox' }] as Record<string, unknown>[],
    /** Answers by method and path ("GET /hypervisor/controllers/c1/nodes"); a Fail is an HTTP error, a promise waits. */
    answers: {} as Record<string, Answer>,
    requests: [] as InternalAxiosRequestConfig[],
  };
  const oldAdapter = api.defaults.adapter;
  const oldAuth = useAuthStore.getState();
  const defaults: Record<string, Answer> = {
    [`GET /hypervisor/controllers/${MAIN}/nodes`]: [node('pve1')],
  };
  beforeEach(() => {
    localStorage.clear();
    state.controllers = [{ id: MAIN, name: 'Main cluster', controller_type: 'proxmox' }];
    state.answers = { ...defaults };
    state.requests.length = 0;
    useUIStore.setState({ readOnlyMode: false });
    useAuthStore.setState({
      user: { id: 'u', username: 'u', organization_id: 'o', role: 'admin', is_org_admin: true, is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
      isAuthenticated: true,
    });
    api.defaults.adapter = async (config) => {
      state.requests.push(config);
      const path = (config.url ?? '').split('?')[0];
      const reply = (status: number, data: unknown) =>
        ({ config, data, status, statusText: String(status), headers: {} } as AxiosResponse);
      if (path === '/controllers/') return reply(200, { items: state.controllers, total: state.controllers.length });
      const known = state.answers[`${(config.method ?? 'get').toUpperCase()} ${path}`];
      const data = await (typeof known === 'function' ? (known as (c: InternalAxiosRequestConfig) => unknown)(config) : known);
      if (data instanceof Fail) {
        throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(data.status, { error: { code: data.status, message: data.message } }));
      }
      return reply(200, data === undefined ? [] : data);
    };
  });
  afterEach(() => {
    cleanup();
    api.defaults.adapter = oldAdapter;
    useAuthStore.setState(oldAuth);
  });
  return {
    state,
    mount(tab = '') {
      const queryClient = makeTestQueryClient();
      return renderWithProviders(<HypervisorPage />, {
        initialPath: `/hypervisor${tab ? `/${tab}` : ''}`, routePath: '/hypervisor/:tab?', queryClient,
      });
    },
    sent: (method: string, path: RegExp) =>
      state.requests.filter((c) => c.method === method && path.test(c.url ?? '')),
  };
}

/** The guests of `GET /vms` by type: the page asks for VMs and containers apart. */
export const guests = (vms: unknown[], containers: unknown[] = []) =>
  (config: InternalAxiosRequestConfig) => (config.params?.type === 'lxc' ? containers : vms);

export const body = (config: InternalAxiosRequestConfig) =>
  (typeof config.data === 'string' ? JSON.parse(config.data) : config.data) as Record<string, unknown>;

export const tab = (name: RegExp) => screen.findByRole('tab', { name });
