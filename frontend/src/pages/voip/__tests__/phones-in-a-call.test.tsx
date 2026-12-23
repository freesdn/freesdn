// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A phone in a call is online: the phone list, the fleet overview and the dot in the PBX's extension list counted it
 * with the unreachable ones, while the server's device list says online.
 */
import { screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoVoipFleetDashboard, demoVoipPhones } from '@/demo/fixtures';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import FleetDashboardPage from '../FleetDashboardPage';
import PhonesListPage from '../PhonesListPage';
import { isPhoneOnline } from '../phoneOnline';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

const tile = async (title: string) => (await screen.findAllByText(title)).map((el) => el.parentElement!).find((el) => /\d/.test(el.textContent ?? ''))!;

it('knows the states in which a phone answers', () => {
  expect(['online', 'registered', 'ringing', 'in_call', 'dnd'].every(isPhoneOnline)).toBe(true);
  expect(['offline', 'warning', 'unknown', '', null, undefined].some(isPhoneOnline)).toBe(false);
});

it('the fleet overview counts phones in a call as online and says how many', async () => {
  const { online, in_call: inCall } = demoVoipFleetDashboard;
  expect(inCall).toBeGreaterThan(0);
  renderWithProviders(<FleetDashboardPage />);
  await screen.findByText(`${inCall} in a call`);
  expect(within(await tile('Online')).getByText(String(online + inCall))).toBeInTheDocument();
});

it('the phone list counts them too', async () => {
  const answering = demoVoipPhones.filter((p) => isPhoneOnline(p.status)).length;
  expect(answering).toBeGreaterThan(demoVoipPhones.filter((p) => p.status === 'online').length);
  renderWithProviders(<PhonesListPage />);
  expect(await screen.findByText(`${Math.round((answering / demoVoipPhones.length) * 100)}% reachable`)).toBeInTheDocument();
});
