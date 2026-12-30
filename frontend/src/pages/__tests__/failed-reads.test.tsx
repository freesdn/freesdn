// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A list that did not load is not an empty list. These places said "No sites exist yet", "No online agents", "No
 * credentials found" or "Disabled", offered "Install" for a plugin that runs, or left a required select empty without a
 * word, when only the request had failed. Each case makes one read fail and expects the server's reason, not the claim.
 */
import type { ReactElement } from 'react';
import { AxiosError, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AdHocScansPanel } from '@/components/agent/AdHocScansPanel';
import { AddDeviceDialog } from '@/components/cameras/AddDeviceDialog';
import { CameraAccessPanel } from '@/components/cameras/CameraAccessPanel';
import { AddControllerModal } from '@/components/controllers/AddControllerModal';
import { SiteRequiredGate } from '@/components/layout/SiteRequiredGate';
import { FailedRead } from '@/components/ui/empty-state';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import ImportWizardPage from '../gateway/ImportWizardPage';
import { AddHypervisorDialog } from '../hypervisor/components/dialogs/AddHypervisorDialog';
import IntegrationsPage from '../integrations/IntegrationsPage';
import MarketplacePage from '../marketplace/MarketplacePage';
import PluginsPage from '../settings/PluginsPage';
import { AddTrueNASDialog } from '../storage/AddTrueNASDialog';

const REASON = 'The database is restarting';
const oldAdapter = api.defaults.adapter;
let failing: RegExp | null = null;

const fail = (url: RegExp) => {
  failing = url;
};

beforeEach(() => {
  failing = null;
  useAuthStore.setState({ user: makeUser({ is_superuser: true }), isAuthenticated: true });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (failing && (config.method ?? 'get') === 'get' && failing.test(String(config.url))) {
      const response = { status: 503, statusText: 'x', headers: {}, config, data: { error: { code: 503, message: REASON } } };
      throw new AxiosError('503', 'ERR_BAD_RESPONSE', config, null, response as never);
    }
    return demoAxiosAdapter(config);
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const SITES = /^\/sites\/?($|\?)/;

describe('a required site select says why it is empty', () => {
  const dialogs: [string, ReactElement][] = [
    ['camera', <AddDeviceDialog open onOpenChange={() => {}} />],
    ['controller', <AddControllerModal open onOpenChange={() => {}} />],
    ['hypervisor', <AddHypervisorDialog open onOpenChange={() => {}} />],
    ['TrueNAS', <AddTrueNASDialog open onOpenChange={() => {}} />],
  ];
  it.each(dialogs)('%s dialog', async (name, dialog) => {
    fail(SITES);
    renderWithProviders(dialog);
    const user = userEvent.setup();
    if (name === 'camera') await user.click(await screen.findByRole('tab', { name: /manual/i }));
    if (name === 'controller') {
      await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
      await user.click(await screen.findByRole('option', { name: /OPNsense/ }));
    }
    expect((await screen.findAllByText(REASON)).length).toBeGreaterThan(0);
    expect(screen.queryByText(/No sites/)).toBeNull();
  });

  it('import wizard', async () => {
    fail(SITES);
    renderWithProviders(<ImportWizardPage />, { initialPath: '/gateway/import' });
    expect(await screen.findByText(REASON)).toBeInTheDocument();
  });
});

it('the page that asks for a site does not say that there are none', async () => {
  useSiteStore.setState({ sites: [] });
  fail(SITES);
  renderWithProviders(<SiteRequiredGate />);
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  expect(screen.queryByText(/There are no sites yet/)).toBeNull();
});

it('a camera grant says why no user can be chosen', async () => {
  const user = userEvent.setup();
  fail(/^\/cameras\/access\/people/);
  renderWithProviders(<CameraAccessPanel cameraId="cam-1" cameraName="Lobby" />);
  await user.click((await screen.findAllByRole('button', { name: /Grant access|Add/ }))[0]);
  expect(await screen.findByText(REASON)).toBeInTheDocument();
});

it('the scans of an agent that were not read are not "no scans yet"', async () => {
  fail(/\/tasks$/);
  renderWithProviders(<AdHocScansPanel agentId="agent-1" />);
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  expect(screen.queryByText(/No ad-hoc scans yet/)).toBeNull();
});

it('offers the plugins that are not installed', async () => {
  renderWithProviders(<MarketplacePage />, { initialPath: '/marketplace' });
  expect((await screen.findAllByRole('button', { name: /^Install: / })).length).toBeGreaterThan(0);
});

it('offers no install when the list of installed plugins did not load', async () => {
  fail(/^\/plugins\/?$/);
  renderWithProviders(<MarketplacePage />, { initialPath: '/marketplace' });
  expect(await screen.findByText(REASON)).toBeInTheDocument();
  // The cards are there, only without the button.
  expect((await screen.findAllByRole('link', { name: /./ })).length).toBeGreaterThan(0);
  await waitFor(() => expect(document.querySelectorAll('.animate-pulse').length).toBe(0));
  expect(screen.queryByRole('button', { name: /^Install\b/ })).toBeNull();
});

it('counts no updates as unknown when the catalogue did not load', async () => {
  fail(/^\/marketplace\/plugins/);
  renderWithProviders(<PluginsPage />, { initialPath: '/plugins' });
  const tile = (await screen.findByText('Newer version available')).closest('[data-testid="stat-card-body"]') as HTMLElement;
  await waitFor(() => expect(within(tile).getByText('-')).toBeInTheDocument());
});

it('the integration wizard says why there is no type to choose', async () => {
  const user = userEvent.setup();
  fail(/^\/integrations\/types/);
  renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
  await user.click((await screen.findAllByRole('button', { name: /Add integration/i }))[0]);
  expect(await within(await screen.findByRole('dialog')).findByText(REASON)).toBeInTheDocument();
});

describe('FailedRead', () => {
  const read = { isError: true, data: undefined, error: new Error('x'), refetch: () => undefined };

  it('shows nothing while a read is fine, or when an older answer is on the page', () => {
    const { rerender } = renderWithProviders(<FailedRead read={{ ...read, isError: false }} />);
    expect(screen.queryByRole('alert')).toBeNull();
    rerender(<FailedRead read={{ ...read, data: [] }} />);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('reads again on Retry', async () => {
    let tries = 0;
    renderWithProviders(<FailedRead read={{ ...read, refetch: () => { tries += 1; } }} />);
    await userEvent.click(screen.getByRole('button', { name: /retry/i }));
    expect(tries).toBe(1);
  });
});
