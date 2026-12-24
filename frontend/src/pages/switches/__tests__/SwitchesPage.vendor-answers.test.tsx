// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What each vendor really sends to a switch's tabs: event times in milliseconds, a numeric spanning tree mode (the
 * page crashed on it), a VLAN's range as `subnet`, and LLDP neighbours without an address.
 */
import { afterEach, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import SwitchesPage from '../SwitchesPage';
import { formatEventTime } from '../tabs/_formatters';
import { formatDateTime } from '@/lib/formatLocale';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { fakeSwitchApi } from './fakeSwitchApi';

const oldAdapter = api.defaults.adapter;
afterEach(() => { api.defaults.adapter = oldAdapter; });
const open = (tab: string) => renderWithProviders(<SwitchesPage />, { initialPath: `/switches/sw-1/${tab}`, routePath: '/switches/:deviceId/:tab' });

const AT = Date.UTC(2026, 11, 22, 12, 0, 0);

it('reads an event time in seconds, milliseconds or as a text', () => {
  const shown = formatDateTime(new Date(AT));
  for (const value of [AT / 1000, AT, String(AT), new Date(AT).toISOString()]) expect(formatEventTime(value)).toBe(shown);
  for (const none of [undefined, null, '', 0]) expect(formatEventTime(none)).toBe('-');
});

it('dates the events of an Omada switch, and names the device of an alert', async () => {
  fakeSwitchApi({
    '/switches/sw-1/events': { data: [{ id: 'e1', timestamp: AT, level: 'info', message: 'Port up', device_name: 'Core' }] },
    '/switches/sw-1/alerts': { data: [{ id: 'a1', timestamp: AT, level: 'critical', message: 'Fan slow', device_name: 'Attic switch' }] },
  });
  open('logs');
  const row = (await screen.findByText('Port up')).closest('tr') as HTMLElement;
  expect(within(row).getByText(formatDateTime(new Date(AT)))).toBeInTheDocument();
  expect(await screen.findByText('Attic switch')).toBeInTheDocument();
  // The level in words, not as its code.
  expect(screen.getByText('Critical')).toBeInTheDocument();
  expect(within(row).getByText('Info')).toBeInTheDocument();
});

it('shows the settings of a switch whose spanning tree mode is a number', async () => {
  fakeSwitchApi({ '/switches/sw-1/stp': { data: { mode: 2, priority: 32768 } } });
  open('config');
  expect(await screen.findByText('32768')).toBeInTheDocument();
});

it.each([[undefined, false], ['192.0.2.9', true]])('has an address column for LLDP only when a neighbour has one (%s)', async (ip, shown) => {
  fakeSwitchApi({ '/switches/sw-1/lldp': { data: [{ port_index: 1, port_name: 'Port 1', system_name: 'core-sw', neighbor_port: 'gi2', neighbor_ip: ip }] } });
  open('network');
  const table = (await screen.findByText('core-sw')).closest('table') as HTMLElement;
  expect(within(table).queryAllByRole('columnheader')).toHaveLength(shown ? 4 : 3);
});
