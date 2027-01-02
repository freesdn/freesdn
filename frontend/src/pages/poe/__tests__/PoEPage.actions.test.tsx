// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * PoE writes. The port dialog sent all its fields on every save, among them a power limit the server had invented and
 * a priority nothing uses, and offered modes that make the switch's port list fail. A bulk change that failed looked
 * done. A schedule was saved in UTC without saying so, and its card called the last run the next one.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, configure, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import PoEPage from '../PoEPage';
import { deviceControlApi, poeApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    poeApi: Object.fromEntries(Object.keys(actual.poeApi).map((k) => [k, vi.fn()])),
  };
});

configure({ asyncUtilTimeout: 5000 });
const poe = vi.mocked(poeApi);

const SWITCH = {
  device_id: 'sw-1', device_name: 'Core', model: 'SG3428', power_budget: 100, power_used: 90, power_available: 10,
  power_percentage: 90, total_poe_ports: 2, active_poe_ports: 2, disabled_poe_ports: 0, fault_poe_ports: 0,
  near_budget: true, over_budget: false,
};
const port = (n: number, over: object = {}) => ({
  port_id: `p-${n}`, port_index: n, port_name: `Port ${n}`, device_id: 'sw-1', device_name: 'Core', poe_enabled: true,
  poe_mode: 'auto', poe_status: 'delivering', power_draw: 5, power_limit: 30, power_class: 3, voltage: 52, ...over,
});
const SCHEDULE = {
  id: 's-1', name: 'Night', enabled: true, device_id: 'sw-1', port_numbers: [1], power_off_time: '22:00',
  power_on_time: '06:00', days_of_week: [0], timezone: 'UTC', last_action: 'off', last_action_at: '2026-12-20T22:00:00Z',
};

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: 's1' });
  poe.listSwitches.mockResolvedValue({ data: [SWITCH, { ...SWITCH, device_id: 'sw-2', device_name: 'Edge', near_budget: false, over_budget: true }] } as never);
  poe.listPorts.mockResolvedValue({ data: [port(1), port(2)] } as never);
  poe.getDevicePorts.mockResolvedValue({ data: [port(1), port(2)] } as never);
  poe.listSchedules.mockResolvedValue({ data: [SCHEDULE] } as never);
  poe.updatePort.mockResolvedValue({ data: { success: true } } as never);
  poe.createSchedule.mockResolvedValue({ data: SCHEDULE } as never);
  poe.updateSchedule.mockResolvedValue({ data: SCHEDULE } as never);
});

const open = (tab: string) => renderWithProviders(<PoEPage />, { initialPath: `/poe/${tab}`, routePath: '/poe/:tab' });
const row = async (name: string) => (await screen.findByRole('cell', { name })).closest('tr') as HTMLElement;

async function openPort(user: ReturnType<typeof userEvent.setup>) {
  await user.click(within(await row('Port 1')).getByRole('button', { name: 'Actions for Port 1 Core' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Configure' }));
  return screen.findByRole('dialog');
}

it('lets go of the ports the switch page read, after PoE was switched', async () => {
  const user = userEvent.setup();
  const { queryClient } = open('ports');
  const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
  await user.click(within(await row('Port 1')).getByRole('button', { name: 'Actions for Port 1 Core' }));
  await user.click(await screen.findByRole('menuitem', { name: /Disable PoE|Turn PoE off|Turn off/i }));
  await waitFor(() => expect(poe.updatePort).toHaveBeenCalledWith('p-1', { poe_enabled: false }));
  await waitFor(() => expect(invalidate.mock.calls.map(([filter]) => filter?.queryKey?.[0]).sort()).toEqual(['poe-ports', 'poe-switches', 'switch-ports']));
}, 20_000);

/** What the server answers when it cannot give a list. */
const refused = (message: string) => Object.assign(new Error('Request failed'), { isAxiosError: true, response: { status: 503, data: { detail: message } } });

// "Something went wrong" stood there instead of the server's reason.
it.each([
  ['devices', () => poe.listSwitches],
  ['ports', () => poe.listPorts],
  ['schedules', () => poe.listSchedules],
])('%s: a list that fails says why', async (tab, list) => {
  list().mockRejectedValue(refused('The controller is in maintenance.'));
  open(tab);
  expect(await screen.findByText('The controller is in maintenance.')).toBeInTheDocument();
  expect(screen.queryByText('Something went wrong')).not.toBeInTheDocument();
}, 20_000);

// In the middle of a table wider than a phone, the words were cut off at the edge of the screen.
it.each([
  ['no port', () => poe.listPorts.mockResolvedValue({ data: [] } as never), 'No ports found'],
  ['a failed list', () => poe.listPorts.mockRejectedValue(refused('The controller is in maintenance.')), 'The controller is in maintenance.'],
])('says %s beside the table, not inside it', async (_what, answer, text) => {
  answer();
  open('ports');
  expect((await screen.findByText(text)).closest('table')).toBeNull();
}, 20_000);

describe('PoE port dialog', { timeout: 20_000 }, () => {
  it('sends only what was changed', async () => {
    const user = userEvent.setup();
    open('ports');
    const dialog = await openPort(user);
    expect(within(dialog).getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await user.click(within(dialog).getByRole('switch', { name: 'PoE enabled' }));
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(poe.updatePort).toHaveBeenCalledTimes(1));
    expect(poe.updatePort.mock.calls[0]).toEqual(['p-1', { poe_enabled: false }]);
  });

  it('shows no invented limit, and no control for what a switch does not take from FreeSDN', async () => {
    const user = userEvent.setup();
    poe.listPorts.mockResolvedValue({ data: [port(1, { power_limit: null })] } as never);
    open('ports');
    expect(await row('Port 1')).not.toHaveTextContent('/');
    const dialog = await openPort(user);
    expect(dialog).toHaveTextContent('Not reported');
    expect(dialog).toHaveTextContent('FreeSDN cannot change this. Set it on the controller.');
    expect(within(dialog).queryByRole('combobox')).toBeNull();
    expect(within(dialog).queryByRole('slider')).toBeNull();
  });

  // 30 W is the limit of 802.3at; the server sends null, not 30, for one it does not know.
  it.each([12, 30])('shows a power limit the switch reported (%s W)', async (power_limit) => {
    poe.listPorts.mockResolvedValue({ data: [port(1, { power_limit })] } as never);
    const user = userEvent.setup();
    open('ports');
    expect(await row('Port 1')).toHaveTextContent(`/ ${power_limit} W`);
    expect(within(await openPort(user)).getByText('Power limit').parentElement).toHaveTextContent(`${power_limit} W`);
  });
});

describe('PoE values the switch did not report', { timeout: 20_000 }, () => {
  const SILENT = { ...SWITCH, model: null, power_budget: null, power_used: null, power_available: null, power_percentage: null, near_budget: false };
  const total = () => screen.getByText('Total power').closest('[data-slot="card"]') as HTMLElement;

  it('shows a dash, not 0 W, for the draw and the budget of a switch', async () => {
    poe.listSwitches.mockResolvedValue({ data: [SILENT] } as never);
    open('devices');
    const card = (await screen.findByText('Core')).closest('[data-slot="card"]') as HTMLElement;
    expect(within(card).getByText('Power usage').parentElement).toHaveTextContent('- / -');
    expect(within(card).queryByRole('progressbar')).toBeNull();
    expect(total()).not.toHaveTextContent(/\d/);
  });

  it('gives no share of a budget that only some of the switches reported', async () => {
    poe.listSwitches.mockResolvedValue({ data: [SWITCH, { ...SILENT, device_id: 'sw-2', device_name: 'Edge', power_used: 50 }] } as never);
    open('devices');
    await screen.findByText('Edge');
    expect(total()).toHaveTextContent('140.0 W');
    expect(total()).not.toHaveTextContent('%');
  });

  // One of three left out: "90.0 W" under "Total power" read as the use of all three.
  it('says when the total leaves out a switch that did not answer', async () => {
    poe.listSwitches.mockResolvedValue({ data: [SWITCH, { ...SILENT, device_id: 'sw-2', device_name: 'Edge' }] } as never);
    open('devices');
    await screen.findByText('Edge');
    expect(total()).toHaveTextContent('90.0 W');
    expect(total()).toHaveTextContent('1 of 2 PoE switches read');
  });

  it('shows no 0 W, class or voltage for a port that gives power', async () => {
    poe.listPorts.mockResolvedValue({ data: [port(1, { power_draw: null, power_limit: null, poe_mode: null, power_class: null, voltage: null })] } as never);
    open('ports');
    const cells = await row('Port 1');
    expect(cells).not.toHaveTextContent(/0\.0 ?W|null/);
    expect(within(cells).getAllByText('-').length).toBeGreaterThanOrEqual(2);
    act(() => within(cells).getAllByText('-').forEach((el) => (el.closest('[tabindex="0"]') as HTMLElement | null)?.focus()));
    expect(screen.queryByText(/^Class:|^Voltage:/)).toBeNull();
  });

  it('claims no figures when the switches could not be read', async () => {
    poe.listSwitches.mockRejectedValue(new Error('Request failed'));
    open('ports');
    await waitFor(() => expect(total()).toHaveTextContent('Could not be read'));
  });
});

describe('PoE bulk change', { timeout: 20_000 }, () => {
  async function turnOff() {
    const user = userEvent.setup();
    open('ports');
    await row('Port 1');
    await user.click(screen.getByRole('button', { name: 'Bulk select' }));
    for (const box of screen.getAllByRole('checkbox')) await user.click(box);
    await user.click(screen.getByRole('button', { name: /Disable/ }));
    await user.click(await screen.findByRole('button', { name: 'Turn off' }));
  }

  it('names what failed and keeps the selection', async () => {
    poe.bulkUpdate.mockResolvedValue({ data: { success: false, ports_updated: 0, warnings: ['Device Core: controller push failed'] } } as never);
    await turnOff();
    expect(await screen.findByText(/Ports changed: 0 of 2\. Device Core: controller push failed/)).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Select Port 1, Core' })).toBeChecked();
  });

  it('says how many ports changed', async () => {
    poe.bulkUpdate.mockResolvedValue({ data: { success: true, ports_updated: 2 } } as never);
    await turnOff();
    expect(await screen.findByText('2 ports changed')).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('turns off only the ticked ports the search leaves showing, after a question', async () => {
    poe.bulkUpdate.mockResolvedValue({ data: { success: true, ports_updated: 1 } } as never);
    const user = userEvent.setup();
    open('ports');
    await row('Port 1');
    await user.click(screen.getByRole('button', { name: 'Bulk select' }));
    for (const box of screen.getAllByRole('checkbox')) await user.click(box);
    expect(screen.getByRole('button', { name: 'Disable (2)' })).toBeInTheDocument();
    await user.type(screen.getByRole('textbox'), 'Port 2');
    await user.click(await screen.findByRole('button', { name: 'Disable (1)' }));
    const question = await screen.findByRole('alertdialog');
    expect(question).toHaveTextContent('Core · Port 2');
    expect(question).not.toHaveTextContent('Port 1');
    expect(poe.bulkUpdate).not.toHaveBeenCalled();
    await user.click(within(question).getByRole('button', { name: 'Turn off' }));
    await waitFor(() => expect(poe.bulkUpdate).toHaveBeenCalledWith({ port_ids: ['p-2'], poe_enabled: false }));
  });
});

describe('PoE schedules', { timeout: 20_000 }, () => {
  it('shows the zone and calls the last run the last run', async () => {
    open('schedules');
    expect(await screen.findByText(/Last run/)).toBeInTheDocument();
    expect(screen.queryByText(/Next run/)).toBeNull();
    expect(screen.getByText(/22:00 - 06:00/)).toHaveTextContent('UTC');
  });

  it('keeps the stored zone on edit, under its own title', async () => {
    const user = userEvent.setup();
    open('schedules');
    await user.click(await screen.findByRole('button', { name: 'Actions for Night' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit PoE schedule' });
    expect(within(dialog).getByText(/time zone UTC/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(poe.updateSchedule).toHaveBeenCalledTimes(1));
    expect(poe.updateSchedule.mock.calls[0][1]).toMatchObject({ timezone: 'UTC', power_off_time: '22:00' });
  });

  it('lets another zone be chosen', async () => {
    // The switches stand in Kathmandu, the reader does not: the zone was named, but could not be chosen.
    const user = userEvent.setup();
    open('schedules');
    await user.click(await screen.findByRole('button', { name: 'Actions for Night' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    const again = await screen.findByRole('dialog', { name: 'Edit PoE schedule' });
    await user.click(within(again).getByRole('combobox', { name: 'Time zone' }));
    await user.click(within(await screen.findByRole('listbox')).getByText('Asia/Kathmandu'));
    expect(within(again).getByText(/time zone Asia\/Kathmandu/)).toBeInTheDocument();
    await user.click(within(again).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(poe.updateSchedule).toHaveBeenCalledTimes(1));
    expect(poe.updateSchedule.mock.calls[0][1]).toMatchObject({ timezone: 'Asia/Kathmandu' });
  });

  it('makes a new schedule in the zone of the browser', async () => {
    const zone = 'America/New_York';
    const real = Intl.DateTimeFormat.prototype.resolvedOptions;
    const spy = vi.spyOn(Intl.DateTimeFormat.prototype, 'resolvedOptions').mockImplementation(function (this: Intl.DateTimeFormat) {
      return { ...real.call(this), timeZone: zone };
    });
    const user = userEvent.setup();
    open('schedules');
    await user.click(await screen.findByRole('button', { name: 'Create schedule' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create PoE schedule' });
    expect(within(dialog).getByText(/time zone America\/New_York/)).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox', { name: 'Schedule name' }), 'Night');
    await user.click(within(dialog).getByRole('combobox', { name: 'Switch' }));
    await user.click(await screen.findByRole('option', { name: 'Core' }));
    await user.click(await within(dialog).findByRole('button', { name: 'Port 1' }));
    await user.click(within(dialog).getByRole('button', { name: 'Create schedule' }));
    await waitFor(() => expect(poe.createSchedule).toHaveBeenCalledTimes(1));
    expect(poe.createSchedule.mock.calls[0][1]).toMatchObject({ timezone: zone, power_off_time: '22:00' });
    spy.mockRestore();
  });
});

it('counts switches over budget as budget warnings', { timeout: 20_000 }, async () => {
  open('devices');
  await screen.findByText('Edge');
  const tile = screen.getByText('Near/over budget').closest('[class*="rounded"]') as HTMLElement;
  expect(tile.textContent).toMatch(/^2Budget warnings/);
});

it('a site administrator changes ports, and only the organization changes schedules', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({ user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['network:*', 'device:*'] }) });
  try {
    const { unmount } = open('ports');
    await user.click(within(await row('Port 1')).getByRole('button', { name: 'Actions for Port 1 Core' }));
    for (const item of await screen.findAllByRole('menuitem')) expect(item).not.toHaveAttribute('data-disabled');
    expect(screen.queryByText('Your access lets you view this page, but not change anything on it.')).not.toBeInTheDocument();
    unmount();
    open('schedules');
    expect(await screen.findByText(/Only administrators of the organization can change schedules/)).toBeInTheDocument();
    expect(await screen.findByText('Night')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create schedule' })).toBeDisabled();
    expect(screen.getByRole('switch')).toBeDisabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 20_000);

it('offers no change without the right to write, or where the site gives only read', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  try {
    for (const account of [
      { role: 'operator', is_org_admin: false, permissions: ['network:read'] },
      { role: 'site_admin', is_org_admin: false, permissions: ['network:*'], site_access: { 's-1': 'read' as const } },
    ]) {
      useAuthStore.setState({ user: makeUser(account) });
      const { unmount } = open('ports');
      await user.click(within(await row('Port 1')).getByRole('button', { name: 'Actions for Port 1 Core' }));
      for (const item of await screen.findAllByRole('menuitem')) expect(item).toHaveAttribute('data-disabled');
      expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
      unmount();
    }
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
}, 20_000);

describe('PoE support of the chosen switch', { timeout: 20_000 }, () => {
  const choose = async () => {
    const user = userEvent.setup();
    open('ports');
    await user.click(await screen.findByRole('combobox', { name: 'Device' }));
    await user.click(await screen.findByRole('option', { name: /Core/ }));
  };

  it('a failed read is not "does not support PoE control"', async () => {
    vi.spyOn(deviceControlApi, 'getCapabilities').mockRejectedValue(new Error('503'));
    await choose();
    expect(await screen.findByText(/Could not check whether this device supports PoE control/)).toBeInTheDocument();
    expect(screen.queryByText('This device does not support PoE control.')).not.toBeInTheDocument();
  });

  it('says so when the switch really has none', async () => {
    vi.spyOn(deviceControlApi, 'getCapabilities').mockResolvedValue({ data: { can_poe_control: false, effective_caps: {}, profile_restrictions: {} } } as never);
    await choose();
    expect(await screen.findByText('This device does not support PoE control.')).toBeInTheDocument();
  });
});
