// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Proxmox records no disk reads and writes for a node: the chart was an empty grid, without a word. */
import { screen, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { installHypervisorFixture } from '../../__tests__/hypervisorPageFixture';

vi.setConfig({ testTimeout: 20_000 });

const { state, mount } = installHypervisorFixture();

it('a chart whose figures are not in the answer says that there is no data', async () => {
  state.answers['GET /hypervisor/controllers/c1/nodes/pve1/rrd'] = [1, 2].map((i) => (
    { time: 1_790_000_000 + i * 60, cpu: 0.1, maxcpu: 4, mem: 1e9, maxmem: 4e9, netin: 10, netout: 0, diskread: null, diskwrite: null, iowait: 0 }
  ));
  mount('monitoring');
  const card = (title: string) => within(screen.getByText(title).closest('.rounded-xl, .rounded-lg') as HTMLElement);
  // The tab and its charts are loaded when they are opened: on a busy machine that took longer than the usual wait.
  await screen.findByText('Disk I/O', undefined, { timeout: 15_000 });
  expect(card('Disk I/O').getByText('No data available')).toBeInTheDocument();
  expect(card('Network I/O').queryByText('No data available')).toBeNull();
  // Two lines in one chart: without a legend only the pointer told which is which.
  expect(card('Network I/O').getAllByRole('listitem').map((item) => item.textContent)).toEqual(['In', 'Out']);
  expect(card('CPU usage').queryByRole('listitem')).toBeNull();
});
