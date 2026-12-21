// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Error-state sweep of 2026-12-19 (scripts/ui-sweep-states.mjs): with a page's reads failing, several pages showed
 * an error and then contradicted it with an empty state or counts of zero ("No switches found", "No extensions
 * found"): things the server never said. Each case renders the page on the demo adapter with the sweep hook
 * (window.__demoFail) failing its reads, as the sweep did, and checks the empty texts are gone.
 */
import type { ComponentType } from 'react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import SwitchesPage from '@/pages/switches/SwitchesPage';
import ExtensionsPage from '@/pages/voip/ExtensionsPage';
import VPNPage from '@/pages/vpn/VPNPage';
import BackupsPage from '@/pages/backups/BackupsPage';
import NetworkDashboardPage from '@/pages/network/NetworkDashboardPage';
import FleetDashboardPage from '@/pages/voip/FleetDashboardPage';
import HealthDashboardPage from '@/pages/enterprise/health/HealthDashboardPage';
import AlertRulesPage from '@/pages/enterprise/alert-rules/AlertRulesPage';
import LogsPage from '@/pages/logs/LogsPage';
import FirmwarePage from '@/pages/firmware/FirmwarePage';
import VoipDiscoveryPage from '@/pages/voip/DiscoveryPage';
import DownloadsPage from '@/pages/agents/DownloadsPage';
import AIAssistantPage from '@/pages/ai/AIAssistantPage';
import NotificationProvidersPage from '@/pages/enterprise/notification-providers/NotificationProvidersPage';
import SiteDetailPage from '@/pages/sites/SiteDetailPage';

type Case = [string, ComponentType, string, string, RegExp, RegExp[]];
const CASES: Case[] = [
  ['/switches', SwitchesPage, '/switches', '^/(switches|devices)', /Could not fetch switch data/, [/No switches found/, /No switches have been discovered/]],
  ['/alert-rules/alerts', AlertRulesPage, '/alert-rules/:tab', '^/(alert|notification)', /Something went wrong/, [/^All clear$/, /No rule-based alerts found/]],
  ['/logs/all-logs', LogsPage, '/logs/:tab', '^/(logs|audit|system)', /Failed to load log data/, [/No log entries found/]],
  ['/firmware/jobs', FirmwarePage, '/firmware/*', '^/firmware', /Could not be read/, [/No upgrade jobs yet/]],
  ['/health', HealthDashboardPage, '/health/*', '^/(health|enterprise)', /Failed to load health data/, [/No health data available yet/, /Counted\./]],
  ['/voip', FleetDashboardPage, '/voip', '^/voip', /Something went wrong/, [/^No data$/, /^0%$/]],
  ['/network', NetworkDashboardPage, '/network', '^/network', /Something went wrong/, [/No devices found/, /No topology data available/, /^Critical$/, /^0%$/]],
  ['/backups', BackupsPage, '/backups/*', '^/backups', /Something went wrong/, [/No storage locations configured/, /No backups yet/, /^0 B$/]],
  ['/agents/downloads', DownloadsPage, '/agents/downloads', '^/agents', /Could not be read/, [/No releases available yet/]],
  ['/ai', AIAssistantPage, '/ai', '^/ai', /Could not be read/, [/No conversations yet/]],
  ['/notification-providers/health', NotificationProvidersPage, '/notification-providers/:tab', '^/notification', /Could not be read/, [/No providers configured/]],
  ['/sites/22222222-2222-4222-8222-222222222222', SiteDetailPage, '/sites/:siteId', '^/(vpn|sites/[^/]+/vpn)', /Could not be read/, [/No VPN configured/]],
  ['/vpn/metrics', VPNPage, '/vpn/:tab', '^/vpn', /Something went wrong|Service unavailable|failed/i, [/No metrics available/]],
  ['/vpn/tunnels', VPNPage, '/vpn/:tab', '^/vpn', /Something went wrong|Service unavailable|failed/i, [/No tunnel templates yet/, /No tunnels/]],
  ['/voip/discovery', VoipDiscoveryPage, '/voip/discovery', '^/voip', /Service unavailable/, [/No scans yet/]],
  ['/vpn', VPNPage, '/vpn/*', '^/vpn', /Something went wrong/, [/No VPN connections configured/, /^Offline$/, /^0 peers online$/]],
  ['/voip/extensions', ExtensionsPage, '/voip/extensions/*', '^/voip', /Service unavailable/, [/No extensions found/, /^0 extensions/]],
];

const oldAdapter = api.defaults.adapter;
const w = window as { __demoFail?: string };
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; delete w.__demoFail; });

it.each(CASES)('%s says the read failed and claims nothing', async (path, Page, routePath, fail, error, empties) => {
  w.__demoFail = fail;
  renderWithProviders(<Page />, { initialPath: path, routePath });
  expect((await screen.findAllByText(error)).length).toBeGreaterThan(0);
  for (const empty of empties) expect(screen.queryByText(empty)).toBeNull();
});

it('/backups does not ask for storage before the storage read answers', async () => {
  (window as { __demoDelay?: number }).__demoDelay = 4000;
  try {
    renderWithProviders(<BackupsPage />, { initialPath: '/backups', routePath: '/backups/*' });
    await new Promise((r) => setTimeout(r, 600));
    expect(screen.queryByText(/No storage locations configured/)).toBeNull();
  } finally {
    delete (window as { __demoDelay?: number }).__demoDelay;
  }
});
