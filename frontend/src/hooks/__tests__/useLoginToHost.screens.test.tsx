// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server asks before a typed login goes to a public address: 409, nothing sent or stored. Every screen that tests
 * or saves one has to put the question to the operator. One without it showed the refusal as an error, with no way to
 * answer. Real screens and the real Axios client; only the network answers are made up.
 */
import { AxiosError, type AxiosResponse } from 'axios';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AddControllerModal } from '@/components/controllers/AddControllerModal';
import { api } from '@/lib/api/client';
import AddGatewayPage from '@/pages/firewall/AddGatewayPage';
import FirewallPage from '@/pages/firewall/FirewallPage';
import { AddHypervisorDialog } from '@/pages/hypervisor/components/dialogs/AddHypervisorDialog';
import { AddTrueNASDialog } from '@/pages/storage/AddTrueNASDialog';
import PBXDetailPage from '@/pages/voip/PBXDetailPage';
import PBXPage from '@/pages/voip/PBXPage';
import PhoneDetailPage from '@/pages/voip/PhoneDetailPage';
import PhonesListPage from '@/pages/voip/PhonesListPage';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { fillIn, renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 60_000 });

const HOST = '198.51.100.7';
const QUESTION = "This device's host resolves to a PUBLIC address; its credentials would be sent there. Nothing was sent or stored. Resubmit with confirm_public_host=true to allow a public-internet device.";
const GATEWAY = {
  id: 'gw1', org_id: 'o1', name: 'Edge', vendor: 'opnsense', host: 'edge.example.test', port: 443, verify_ssl: true,
  has_credentials: true, sync_enabled: true, sync_interval_seconds: 900, sync_status: 'success', is_online: true,
  settings: {}, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
};
const PHONE = { id: 'p1', name: 'Front desk', ip_address: HOST, mac_address: '02:00:00:00:00:01', vendor: 'grandstream', model: 'GXP2170', status: 'online', lifecycle_state: 'managed', site_id: 's1', settings: {} };
const PBX = { id: 'b1', name: 'Main PBX', pbx_type: 'freepbx', ip_address: HOST, api_port: 443, sip_port: 5060, is_active: true, settings: {} };
const READS: Record<string, unknown> = {
  '/firewall/gateways': [GATEWAY],
  '/voip/phones': { items: [PHONE], total: 1 },
  '/voip/phones/p1': PHONE,
  '/voip/pbx/b1': PBX,
  '/sites': { items: [{ id: 's1', name: 'Attic' }], total: 1 },
};
const ANSWER = { id: 'new1', success: true, status: 'success', message: 'It answered', authenticated: true, sip_registered: false, total: 1, succeeded: 1, failed: 0, skipped: 0, results: [], errors: [] };

/** The writes, as "METHOD path", and "+" behind one that says yes. */
let writes: string[] = [];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  writes = [];
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  useSiteStore.setState({ selectedSiteId: 's1' });
  api.defaults.adapter = async (config) => {
    const path = String(config.url ?? '').replace(/\/$/, '');
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if ((config.method ?? 'get') === 'get') return reply(200, READS[path] ?? { items: [], total: 0 });
    const agreed = config.params?.confirm_public_host === true;
    writes.push(`${config.method!.toUpperCase()} ${path}${agreed ? ' +' : ''}`);
    if (!agreed) throw new AxiosError('Conflict', 'ERR_BAD_REQUEST', config, null, reply(409, { error: { code: 409, message: QUESTION, type: 'confirmation_required' } }));
    return reply(200, ANSWER);
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
  act(() => useSiteStore.setState({ selectedSiteId: null }));
});

type Client = ReturnType<typeof userEvent.setup>;
const press = (user: Client, name: string | RegExp) => user.click(screen.getByRole('button', { name }));

interface Screen {
  /** Opens the screen and sends the request with the login. */
  start: (user: Client) => Promise<void>;
  request: string;
  /** Saves with the same address, where the screen can. */
  save?: { go: (user: Client) => Promise<void>; request: string };
}

const SCREENS: Record<string, Screen> = {
  'the controller dialog': {
    start: async (user) => {
      renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
      await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
      await user.click(await screen.findByRole('option', { name: /Omada/ }));
      await fillIn(user, screen.getByLabelText(/^Controller name/), 'Edge');
      await fillIn(user, screen.getByLabelText(/^Host/), HOST);
      await fillIn(user, screen.getByLabelText(/^Username/), 'reader');
      await fillIn(user, screen.getByLabelText(/^Password/), 'made-up');
      await press(user, 'Test connection');
    },
    request: 'POST /controllers/test-connection',
    save: { go: (user) => press(user, 'Next'), request: 'POST /controllers/probe-remote-sites' },
  },
  'the hypervisor dialog': {
    start: async (user) => {
      renderWithProviders(<AddHypervisorDialog open onOpenChange={() => {}} />);
      await fillIn(user, screen.getByLabelText(/^Name/), 'Rack');
      await fillIn(user, screen.getByPlaceholderText('e.g. 192.168.1.100 or pve.local'), HOST);
      await fillIn(user, screen.getByPlaceholderText('e.g. root@pam!freesdn'), 'root@pam!freesdn');
      await fillIn(user, screen.getByLabelText(/API token secret/), 'made-up');
      await press(user, 'Test connection');
    },
    request: 'POST /controllers/test-connection',
    save: { go: (user) => press(user, /^Add/), request: 'POST /controllers' },
  },
  'the TrueNAS dialog': {
    start: async (user) => {
      renderWithProviders(<AddTrueNASDialog open onOpenChange={() => {}} />);
      await fillIn(user, screen.getByLabelText(/^Name/), 'Files');
      await fillIn(user, screen.getByPlaceholderText('truenas.lan or 100.x.y.z'), HOST);
      await fillIn(user, screen.getByLabelText('API key'), 'made-up');
      await press(user, 'Test connection');
    },
    request: 'POST /controllers/test-connection',
    save: { go: (user) => press(user, /^Add/), request: 'POST /controllers' },
  },
  'the page that adds a gateway': {
    start: async (user) => {
      renderWithProviders(<AddGatewayPage />, { initialPath: '/firewall/gateways/add' });
      await user.click(await screen.findByText('pfSense'));
      await fillIn(user, screen.getByLabelText('Host / IP address'), HOST);
      await fillIn(user, screen.getByLabelText('API key'), 'made-up');
      await press(user, /Next/);
      await user.click(await screen.findByRole('button', { name: /Test connection/ }));
    },
    request: 'POST /firewall/gateways/test',
    save: {
      go: async (user) => {
        await press(user, /Next/);
        await user.click(await screen.findByRole('button', { name: /^Add gateway/ }));
      },
      request: 'POST /firewall/gateways',
    },
  },
  'the edit dialog of a gateway': {
    start: async (user) => {
      renderWithProviders(<FirewallPage />, { initialPath: '/firewall/gateways' });
      const row = (await screen.findAllByText('Edge')).map((el) => el.closest('tr')).find(Boolean) as HTMLElement;
      await user.click(within(row).getByRole('button', { name: /^(More actions|Actions for)/ }));
      await user.click(await screen.findByRole('menuitem', { name: 'Edit gateway' }));
      await fillIn(user, await screen.findByLabelText(/Host/), HOST);
      await fillIn(user, screen.getByLabelText('API key'), 'made-up');
      await fillIn(user, screen.getByLabelText('API secret'), 'made-up');
      await press(user, 'Test connection');
    },
    request: 'POST /firewall/gateways/test',
    save: { go: (user) => press(user, /^Save/), request: 'PATCH /firewall/gateways/gw1' },
  },
  'the PBX dialog': {
    start: async (user) => {
      renderWithProviders(<PBXPage />, { initialPath: '/voip/pbx' });
      await user.click((await screen.findAllByRole('button', { name: 'Add PBX' }))[0]);
      const dialog = within(await screen.findByRole('dialog'));
      await fillIn(user, dialog.getByRole('textbox', { name: 'Display name' }), 'Main PBX');
      await fillIn(user, dialog.getByRole('textbox', { name: 'IP address or name' }), HOST);
      await press(user, 'Test connection');
    },
    request: 'POST /voip/pbx/test-connection',
    save: { go: (user) => user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Add PBX' })), request: 'POST /voip/pbx' },
  },
  'the settings of a PBX': {
    start: async (user) => {
      renderWithProviders(<PBXDetailPage />, { initialPath: '/voip/pbx/b1/settings', routePath: '/voip/pbx/:id/:tab' });
      await user.click(await screen.findByRole('button', { name: 'Save settings' }));
    },
    request: 'PATCH /voip/pbx/b1',
  },
  'the test of a phone': {
    start: async (user) => {
      renderWithProviders(<PhoneDetailPage />, { initialPath: '/voip/phones/p1/network', routePath: '/voip/phones/:id/:tab' });
      await user.click(await screen.findByRole('button', { name: /Test connection/ }));
    },
    request: 'POST /voip/phones/p1/test-connection',
  },
  'connecting several phones': {
    start: async (user) => {
      renderWithProviders(<PhonesListPage />);
      await user.click(await screen.findByRole('checkbox', { name: 'Select Front desk' }));
      await user.click(screen.getByRole('button', { name: /^Connect/ }));
      await fillIn(user, await screen.findByLabelText('Password'), 'made-up');
      await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: /^Connect/ }));
    },
    request: 'POST /voip/fleet/bulk/connect',
  },
};

describe.each(Object.entries(SCREENS))('%s', (_name, { start, request, save }) => {
  it('asks, and sends the login after a yes', async () => {
    const user = userEvent.setup();
    await start(user);
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent('Nothing was sent or stored.');
    expect(dialog).not.toHaveTextContent('confirm_public_host');
    expect(writes).toEqual([request]);
    await user.click(within(dialog).getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(writes).toEqual([request, `${request} +`]));
    if (!save) return;
    // The yes was for this address: saving it is not asked about again.
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect((await screen.findAllByText(/It answered|Connection successful|Connection test passed/)).length).toBeGreaterThan(0);
    await save.go(user);
    await waitFor(() => expect(writes.slice(2)).toEqual([`${save.request} +`]));
  });

  it('sends nothing after a no, and calls it neither a success nor a failure', async () => {
    const user = userEvent.setup();
    await start(user);
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument());
    expect(writes).toEqual([request]);
    expect(screen.queryByText(/It answered|failed|PUBLIC address/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/saved|complete/i, { selector: '[role="status"] *, li *' })).not.toBeInTheDocument();
  });
});
