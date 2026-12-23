// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What Proxmox VE did not answer read as good news or as nothing at all: a Ceph part that could not be read was left
 * out in silence, "no Ceph here" hid the reason, and a replication job without a known state was "OK" as soon as one
 * of its fields was there. A job that never ran was "OK" with a last sync of "-".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';
import { hypervisorApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { CephTab } from '../CephTab';
import { ReplicationTab } from '../ReplicationTab';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, hypervisorApi: { getCephStatus: vi.fn(), getCephDetail: vi.fn(), getClusterReplication: vi.fn() } };
});

const config = { headers: new AxiosHeaders() };
const ok = (data: unknown) => ({ data, status: 200, statusText: 'OK', headers: {}, config }) as never;
const refused = (status: number, detail: string) =>
  new AxiosError(`HTTP ${status}`, undefined, config, null, { status, statusText: '', headers: {}, config, data: { detail } } as AxiosResponse);
const status = {
  health: 'HEALTH_OK', num_osds: 3, num_osds_up: 3, num_osds_in: 3, num_pgs: 33, num_pools: 1,
  total_bytes: 100, used_bytes: 10, avail_bytes: 90, used_percent: 10,
};
const detail = { status, osds: null, pools: [{ pool_name: 'vm' }], monitors: [{ name: 'pve1', rank: 0 }], mds: [], fs: [], crush_rules: [] };
const nodes = [{ node: 'pve1', status: 'online' }];

beforeEach(() => { vi.resetAllMocks(); });
afterEach(cleanup);

describe('Ceph', () => {
  it.each([
    ['named by the backend', { ...detail, unavailable: ['osds'] }],
    ['an older backend, which only leaves it null', detail],
  ])('names a part that could not be read: %s', async (_name, body) => {
    vi.mocked(hypervisorApi.getCephStatus).mockResolvedValue(ok(status));
    vi.mocked(hypervisorApi.getCephDetail).mockResolvedValue(ok(body));
    renderWithProviders(<CephTab controllerId="c1" nodes={nodes} />);
    expect(await screen.findByRole('status')).toHaveTextContent('Could not be read: OSDs. A missing table');
    expect(screen.getByText('Monitors')).toBeInTheDocument();
  });

  it('a complete answer has no such line, also when the cluster has no pool yet', async () => {
    vi.mocked(hypervisorApi.getCephStatus).mockResolvedValue(ok(status));
    vi.mocked(hypervisorApi.getCephDetail).mockResolvedValue(ok({ ...detail, osds: [], pools: [], unavailable: [] }));
    renderWithProviders(<CephTab controllerId="c1" nodes={nodes} />);
    expect(await screen.findByText('Monitors')).toBeInTheDocument();
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('says that the details failed when only the status came', async () => {
    vi.mocked(hypervisorApi.getCephStatus).mockResolvedValue(ok(status));
    vi.mocked(hypervisorApi.getCephDetail).mockRejectedValue(refused(502, 'pve1 did not answer'));
    renderWithProviders(<CephTab controllerId="c1" nodes={nodes} />);
    expect(await screen.findByText(/pve1 did not answer/)).toBeInTheDocument();
    expect(screen.getByText('HEALTH_OK')).toBeInTheDocument();
  });

  it('gives the reason when no node has Ceph', async () => {
    vi.mocked(hypervisorApi.getCephStatus).mockRejectedValue(refused(404, 'Ceph is installed but not set up on node pve1'));
    vi.mocked(hypervisorApi.getCephDetail).mockRejectedValue(refused(404, 'Ceph is installed but not set up on node pve1'));
    renderWithProviders(<CephTab controllerId="c1" nodes={nodes} />);
    expect(await screen.findByText('No online node gave a Ceph status: Ceph is installed but not set up on node pve1')).toBeInTheDocument();
  });
});

describe('replication', () => {
  const job = { id: '110-0', type: 'local', source: 'pve1', target: 'pve2', guest: 110, schedule: '*/15', disable: false };
  const row = async (state: Record<string, unknown>) => {
    vi.mocked(hypervisorApi.getClusterReplication).mockResolvedValue(ok([{ ...job, ...state }]));
    renderWithProviders(<ReplicationTab controllerId="c1" />);
    return within((await screen.findByText('110-0')).closest('tr')!);
  };

  it('a state that could not be read is unknown, not OK', async () => {
    const cells = await row({ last_sync: null, last_try: null, next_sync: null, duration: null, fail_count: null, error: null });
    expect(cells.getByText('Unknown')).toBeInTheDocument();
    expect(cells.queryByText('OK')).toBeNull();
  });

  it('a last sync without a fail count does not say that it went well', async () => {
    expect((await row({ last_sync: 1_760_000_000 })).getByText('Unknown')).toBeInTheDocument();
  });

  it('a job that never synced says so', async () => {
    const cells = await row({ last_sync: 0, fail_count: 0, error: null });
    expect(cells.getByText('Not run yet')).toBeInTheDocument();
    expect(cells.getByText('Never')).toBeInTheDocument();
  });

  it('a job that failed before its first sync is still a failure', async () => {
    const cells = await row({ last_sync: 0, fail_count: 2, error: 'no space left' });
    expect(cells.getByText('Error')).toBeInTheDocument();
    expect(cells.getByText('Never')).toBeInTheDocument();
  });

  it('a good run is OK', async () => {
    expect((await row({ last_sync: 1_760_000_000, fail_count: 0, error: null })).getByText('OK')).toBeInTheDocument();
  });
});
