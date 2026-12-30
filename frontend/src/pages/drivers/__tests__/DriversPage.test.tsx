// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The drivers page: the type filter offered 5 of the types in the list, capabilities were raw ids ("firewall_rules")
 * and the details were an empty box after a failed read.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import en from '../../../../public/locales/en/drivers.json';
import es from '../../../../public/locales/es/drivers.json';
import zh from '../../../../public/locales/zh/drivers.json';
import DriversPage from '../DriversPage';

const oldAdapter = api.defaults.adapter;
let failDetails = false;

beforeEach(() => {
  failDetails = false;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (failDetails && /\/discovery\/drivers\/./.test(String(config.url))) throw new Error('boom');
    return (await demoAxiosAdapter(config)) as AxiosResponse;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('filters by every type a driver has', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DriversPage />);
  await screen.findByText('FreePBX / Asterisk');
  await user.click(screen.getByRole('combobox', { name: /device type/i }));
  for (const name of ['Firewall', 'Gateway', 'VoIP phone', 'Hypervisor', 'Storage', 'NVR']) {
    expect(await screen.findByRole('option', { name })).toBeInTheDocument();
  }
  await user.click(screen.getByRole('option', { name: 'PBX' }));
  expect(await screen.findByText('FreePBX / Asterisk')).toBeInTheDocument();
  expect(screen.queryByText('OPNsense Firewall')).not.toBeInTheDocument();
}, 15_000);

it('names the capabilities', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DriversPage />);
  expect(await screen.findAllByText('Discovery, Monitoring')).not.toHaveLength(0);
  await user.click(screen.getByText('OPNsense Firewall'));
  const dialog = await screen.findByRole('dialog');
  await user.click(await within(dialog).findByRole('tab', { name: 'Capabilities' }));
  expect(await within(dialog).findByText('Firewall rules')).toBeInTheDocument();
  expect(within(dialog).getByText('DHCP')).toBeInTheDocument();
}, 15_000);

it('says when the details could not be read', async () => {
  failDetails = true;
  const user = userEvent.setup();
  renderWithProviders(<DriversPage />);
  await user.click(await screen.findByText('OPNsense Firewall'));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByRole('button', { name: 'Try again' }, { timeout: 5000 })).toBeInTheDocument();
}, 15_000);

it('finds a driver by the device type it shows', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DriversPage />);
  await screen.findByText('FreePBX / Asterisk');
  await user.type(screen.getByRole('textbox'), 'voip phone ');
  await waitFor(() => expect(screen.queryByText('FreePBX / Asterisk')).toBeNull());
  expect(screen.getAllByText('VoIP phone').length).toBeGreaterThan(0);
});

it('says that a filter hides the drivers, not that there are none', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DriversPage />);
  await screen.findByText('FreePBX / Asterisk');
  await user.click(screen.getByRole('combobox', { name: /vendor/i }));
  await user.click(await screen.findByRole('option', { name: 'MikroTik' }));
  await user.click(screen.getByRole('combobox', { name: /device type/i }));
  await user.click(await screen.findByRole('option', { name: 'PBX' }));
  await waitFor(() => expect(screen.queryByText('MikroTik RouterOS')).toBeNull());
  expect(screen.queryByText(/No drivers available/)).toBeNull();
  // It exports the rows of the list: without one it did nothing at all.
  expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled();
  await user.click(screen.getAllByRole('button', { name: 'Clear filters' }).slice(-1)[0]);
  expect(await screen.findByText('FreePBX / Asterisk')).toBeInTheDocument();
}, 15_000);

it('"Clear selection" takes the ticks, and each tick names its driver', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DriversPage />);
  await user.click(await screen.findByRole('checkbox', { name: 'Select Proxmox VE' }));
  expect(screen.getByText('1 selected')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Clear selection' }));
  await waitFor(() => expect(screen.getByRole('checkbox', { name: 'Select Proxmox VE' })).not.toBeChecked());
}, 15_000);

it('describes every driver in the language of the page', async () => {
  // The server has these sentences in English only (DRIVER_REGISTRY).
  const drivers = (await api.get('/discovery/drivers')).data as { id: string; description: string }[];
  expect(drivers.length).toBeGreaterThan(10);
  for (const lang of [en, es, zh]) {
    const words = lang.DriversPage.descriptions as Record<string, string>;
    for (const d of drivers) expect(words[d.id], d.id).toBeTruthy();
  }
  for (const d of drivers) expect((en.DriversPage.descriptions as Record<string, string>)[d.id]).toBe(d.description);
});
