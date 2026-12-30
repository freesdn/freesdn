// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Backspace took the selected site off the VPN map (React Flow's default delete key), and its tunnels with it: the map
 * and the count above it then showed fewer sites than there are, until the page was opened again.
 */
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNTopologyTab from '../VPNTopologyTab';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

const sites = () => [...document.querySelectorAll<HTMLElement>('.react-flow__node')];

it('never takes a site off the map', async () => {
  const user = userEvent.setup();
  renderWithProviders(<VPNTopologyTab />, { initialPath: '/vpn/topology' });
  await waitFor(() => expect(sites().length).toBeGreaterThan(1));
  const before = sites().length;
  fireEvent.click(sites()[0]);
  act(() => sites()[0].focus());
  await waitFor(() => expect(sites()[0]).toHaveClass('selected'));
  await user.keyboard('{Backspace}');
  await new Promise((r) => setTimeout(r, 300));
  expect(sites()).toHaveLength(before);
  expect(screen.getByText(new RegExp(`^${before} sites`))).toBeInTheDocument();
}, 30_000);
