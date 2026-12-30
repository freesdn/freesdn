// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A deep probe said only that it was sent; its answer stayed in the agent's task (E1253). */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { agentsApi } from '@/lib/api/agents';
import { discoveryApi } from '@/lib/api/discovery';
import { renderWithProviders } from '@/test-utils/render';
import { Toaster } from '@/components/ui/toast';
import { AgentDiscoveriesTab } from '../AgentDiscoveriesTab';
import { ProbeResult } from '../ProbeResult';

vi.mock('@/lib/api/discovery', () => ({ discoveryApi: { listDiscoveredHosts: vi.fn(), bulkAdoptDevices: vi.fn(), adoptDevice: vi.fn() } }));
vi.mock('@/lib/api/agents', () => ({ agentsApi: { fingerprintHost: vi.fn(), getScanStatus: vi.fn() } }));

const IP = '192.0.2.15';
const status = vi.mocked(agentsApi.getScanStatus);
const answer = (task: Record<string, unknown>) => status.mockResolvedValue({ data: task } as never);
const card = () => screen.findByRole('region', { name: `Deep probe of ${IP}` });

beforeEach(() => { vi.clearAllMocks(); });

const oneHost = () => vi.mocked(discoveryApi.listDiscoveredHosts).mockResolvedValue({ data: [{
    id: 'h-1', site_id: 's-1', ip_address: IP, mac_address: '02:00:00:00:00:15', discovered_by_agent_id: 'a-1', discovered_via: ['arp'],
    open_ports: [], services: {}, is_adopted: false, is_known: false, last_seen_at: '2026-12-23T10:00:00Z', first_seen_at: '2026-12-23T10:00:00Z',
  }] } as never);

it('shows no card where nothing was sent (the demo)', async () => {
  const user = userEvent.setup();
  oneHost();
  vi.mocked(agentsApi.fingerprintHost).mockResolvedValue({ data: { demo: true, message: 'Demo mode: changes are disabled' } } as never);
  renderWithProviders(<Toaster><AgentDiscoveriesTab siteId="s-1" /></Toaster>);
  await user.click(await screen.findByRole('button', { name: /^Deep probe this host: / }));
  expect(await screen.findByText('Demo mode: changes are disabled')).toBeInTheDocument();
  expect(screen.queryByRole('region', { name: /Deep probe of/ })).not.toBeInTheDocument();
  expect(status).not.toHaveBeenCalled();
});

it('follows the probe that was sent and shows what the host answered', async () => {
  const user = userEvent.setup();
  oneHost();
  vi.mocked(agentsApi.fingerprintHost).mockResolvedValue({ data: { task_id: 't-1' } } as never);
  answer({ status: 'running', result: null });
  renderWithProviders(<AgentDiscoveriesTab siteId="s-1" />);
  await user.click(await screen.findByRole('button', { name: /^Deep probe this host: / }));
  const shown = within(await card());
  expect(shown.getByText(/agent is probing the host/)).toBeInTheDocument();
  expect(agentsApi.fingerprintHost).toHaveBeenCalledWith('a-1', IP);

  answer({ status: 'completed', result: { total: 2, devices: [
    { ip_address: '192.0.2.99', hostname: 'other' },
    { ip_address: IP, hostname: 'printer', vendor: null, model: 'X1', open_ports: [80, 443], http_title: '', device_type: 'unknown' },
  ] } });
  expect(await shown.findByText('80, 443', undefined, { timeout: 6_000 })).toBeInTheDocument();
  expect(shown.getAllByRole('term').map((e) => e.textContent)).toEqual(['Hostname', 'Model', 'Open ports']);
  expect(shown.getByText('printer')).toBeInTheDocument();
  expect(status).toHaveBeenCalledWith('a-1', 't-1');

  await user.click(shown.getByRole('button', { name: 'Close' }));
  await waitFor(() => expect(screen.queryByText('printer')).not.toBeInTheDocument());
}, 20_000);

it.each([
  ['the reason of a failed one', { status: 'failed', error_message: 'The agent lost its network' }, 0, 'The agent lost its network'],
  ['that a cancelled one did not finish', { status: 'cancelled' }, 0, 'The probe did not finish.'],
  ['that no host answered', { status: 'completed', result: { devices: [], total: 0 } }, 0, 'The host did not answer the probe.'],
  ['that nothing more is known', { status: 'completed', result: { devices: [{ ip_address: IP, open_ports: [] }] } }, 0, /found nothing more about it/],
  ['that the agent never reported', { status: 'running' }, 6 * 60_000, /agent has not reported a result/],
])('says %s', async (_name, task, ago, words) => {
  answer(task);
  renderWithProviders(<ProbeResult probe={{ agentId: 'a-1', taskId: 't-1', ip: IP, sentAt: Date.now() - ago }} onClose={vi.fn()} />);
  expect(await screen.findByText(words)).toBeInTheDocument();
  expect(document.querySelector('.animate-spin')).not.toBeInTheDocument();
});

it('says when the result cannot be read', async () => {
  status.mockRejectedValue(new Error('x'));
  renderWithProviders(<ProbeResult probe={{ agentId: 'a-1', taskId: 't-1', ip: IP, sentAt: Date.now() }} onClose={vi.fn()} />);
  expect(await screen.findByRole('button', { name: /try again|retry/i })).toBeInTheDocument();
});
