// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * VLANs by device maker, and one set of settings for many ports.
 *
 * The page said "Applied VLAN changes to 0 ports" and "Profile applied: 1/3 ports" as good news, showed a refusal
 * without its reason, counted clients as ports, and read the port list "1-5" as port 1.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { fakeSwitchApi, refused, type Answer } from '../../__tests__/fakeSwitchApi';
import { parsePortList } from '../../vlanMatrix';
import { AdvancedTab } from '../AdvancedTab';

const oldAdapter = api.defaults.adapter;
const toast = vi.fn();
beforeEach(() => toast.mockClear());
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

const OUI = 'POST /switches/sw-1/oui-vlan/apply';
const CLI = 'POST /switches/sw-1/cli-profile/apply';
const client = (port: number, mac: string) => ({ port, mac, oui: 'AABBCC', vlan_id: 20 });

async function run(button: 'Preview' | 'Apply', answer: Answer) {
  fakeSwitchApi({ [OUI]: answer });
  const user = userEvent.setup();
  renderWithProviders(<AdvancedTab selectedSwitchId="sw-1" toast={toast} />);
  await user.type(screen.getByRole('textbox', { name: 'OUI prefix' }), 'AA:BB:CC');
  await user.click(screen.getByRole('button', { name: button }));
  await waitFor(() => expect(toast).toHaveBeenCalledTimes(1));
  return toast.mock.calls[0][0];
}

describe('VLANs by device maker', () => {
  it('names the ports that were not changed, with the reason', async () => {
    expect(await run('Apply', { data: {
      success: false, applied: 1, changes: [client(1, 'm1')],
      results: [{ port: 1, success: true }, { port: 2, success: false, error: 'The clients on port 2 belong in different VLANs' }],
    } })).toEqual({
      title: 'Not every port was changed (1 of 2)', variant: 'destructive',
      description: 'Port 2: The clients on port 2 belong in different VLANs',
    });
  });

  it('does not call it applied when an older server left ports out without a word', async () => {
    expect(await run('Apply', { data: { success: true, applied: 0, changes: [client(1, 'm1'), client(2, 'm2')] } }))
      .toMatchObject({ title: 'Not every port was changed (0 of 2)', variant: 'destructive' });
  });

  it('says how many ports were changed when all were', async () => {
    expect(await run('Apply', { data: { success: true, applied: 1, changes: [client(1, 'm1')] } }))
      .toEqual({ title: 'Applied VLAN changes to 1 port' });
  });

  it('counts ports in the preview, not clients, and names the ones that cannot be changed', async () => {
    expect(await run('Preview', { data: {
      success: true, dry_run: true, changes: [client(1, 'm1'), client(1, 'm2')],
      results: [{ port: 3, success: false, error: 'different VLANs' }],
    } })).toEqual({ title: 'Preview: 1 port would change', description: 'Port 3: different VLANs' });
  });

  it('shows why the switch refused it', async () => {
    expect(await run('Apply', refused(501, 'FreeSDN cannot write the VLAN of a port on this switch')))
      .toEqual({ title: 'OUI VLAN assignment failed', description: 'FreeSDN cannot write the VLAN of a port on this switch', variant: 'destructive' });
  });
});

describe('settings for many ports', () => {
  async function apply(ports: string, answer: Answer) {
    const writes = fakeSwitchApi({ [CLI]: answer });
    const user = userEvent.setup();
    renderWithProviders(<AdvancedTab selectedSwitchId="sw-1" toast={toast} />);
    await user.type(screen.getByRole('textbox', { name: 'Profile name' }), 'Hardening');
    await user.type(screen.getByRole('textbox', { name: 'Ports' }), ports);
    return { writes, press: () => user.click(screen.getByRole('button', { name: 'Apply profile' })) };
  }

  it('sends every port of a range, and names those that failed', async () => {
    const { writes, press } = await apply('1-3, 5', { data: {
      success: true, succeeded: 3, failed: 1, total_ports: 4,
      results: [1, 2, 3].map((port) => ({ port, success: true })).concat([{ port: 5, success: false, error: 'No such port' } as never]),
    } });
    await press();
    await waitFor(() => expect(toast).toHaveBeenCalledWith({
      title: 'Not every port was changed (3 of 4)', description: 'Port 5: No such port', variant: 'destructive',
    }));
    expect(writes[0].body).toMatchObject({ port_indices: [1, 2, 3, 5] });
  });

  it('sends nothing for a list it cannot read, and says which entry', async () => {
    await apply('1, x', { data: {} });
    expect(screen.getByText(/“x” is not a port/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Apply profile' })).toBeDisabled();
  });

  it('shows why it was refused', async () => {
    const { press } = await apply('1', refused(422, 'A profile can set spanningTreeEnable, each to true or false'));
    await press();
    await waitFor(() => expect(toast).toHaveBeenCalledWith({
      title: 'Profile apply failed', description: 'A profile can set spanningTreeEnable, each to true or false', variant: 'destructive',
    }));
  });
});

it.each([
  ['1, 2,2', { ports: [1, 2] }], ['5-8', { ports: [5, 6, 7, 8] }], [' ', { ports: [] }],
  ['8-5', { ports: [], bad: '8-5' }], ['0', { ports: [], bad: '0' }], ['1.5', { ports: [], bad: '1.5' }],
])('port list %s', (text, result) => expect(parsePortList(text)).toEqual(result));
