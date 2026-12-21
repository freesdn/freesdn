// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * At tablet width (1024 px, so about 720 px of main beside the sidebar) the VPN page scrolled sideways: the
 * overview's four provider cards were 168 px wide, and the connection, Tailscale and NetBird cards let a long name or relay
 * address push the status badge out (phone/tablet walk, 2026-12-19). A card's name now truncates with the full text
 * on hover, its badge keeps its size, and a label/value row wraps the value. The layout itself is measured by
 * `scripts/ui-sweep.mjs walk` at UI_SWEEP_VIEWPORT=tablet; jsdom has no layout, so this checks the markup that holds it.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const LONG = 'branch-office-edge-gateway-with-a-very-long-hostname-01';
const RELAY = 'relay-eu-central-1.netbird.example.com';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    const url = String(config.url);
    if (url.endsWith('/vpn/tailscale/status') && res.data?.peers?.length) {
      res.data = { ...res.data, peers: [{ ...res.data.peers[0], name: LONG, dns_name: `${LONG}.tailnet.example.com` }] };
    }
    if (url.endsWith('/vpn/connections') && Array.isArray(res.data) && res.data.length) {
      res.data = [{ ...res.data[0], name: LONG }];
    }
    if (url.endsWith('/vpn/netbird/status') && res.data?.peers?.length) {
      res.data = { ...res.data, peers: [{ ...res.data.peers[0], name: LONG, direct: false, relay: RELAY }] };
    }
    return res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

function expectHeld(name: HTMLElement) {
  expect(name).toHaveClass('truncate');
  expect(name).toHaveAttribute('title', LONG);
  const header = name.closest('.justify-between') as HTMLElement;
  const badge = header.lastElementChild as HTMLElement;
  expect(badge).toHaveClass('shrink-0');
}

it('keeps a long Tailscale device name inside its card', async () => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/tailscale', routePath: '/vpn/:tab' });
  expectHeld(await screen.findByText(LONG));
});

it('keeps a long NetBird peer name and relay inside its card', async () => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/netbird', routePath: '/vpn/:tab' });
  expectHeld(await screen.findByText(LONG));
  const relay = screen.getByText(new RegExp(RELAY.replace(/\./g, '\\.')));
  expect(relay).toHaveClass('min-w-0', 'break-words');
});

it('keeps a long connection name inside its card', async () => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' });
  expectHeld(await screen.findByText(LONG));
});
