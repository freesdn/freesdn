// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every box where a configuration, a key or a list is pasted: a text that is not right is named with its line, and
 * nothing is sent. The JSON boxes said "Invalid JSON" or less, kept one of two equal names and rounded a long number
 * without a word; a private key went into the box for a certificate; a list from a spreadsheet was one address.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactElement } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AgentSettingsPanel } from '@/components/agent/AgentSettingsPanel';
import { RunScanDialog } from '@/components/agent/RunScanDialog';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import type { HypervisorVM } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import CredentialsPage from '../credentials/CredentialsPage';
import BulkOperationsPage from '../enterprise/bulk-ops/BulkOperationsPage';
import IncidentsPage from '../enterprise/incidents/IncidentsPage';
import SiteGroupsPage from '../enterprise/site-groups/SiteGroupsPage';
import ConfigTemplatesPage from '../enterprise/templates/ConfigTemplatesPage';
import FabricPage from '../fabric/FabricPage';
import { CertificateOperationDialog } from '../hypervisor/components/dialogs/CertificateOperationDialog';
import { GuestDetailDrawer } from '../hypervisor/components/GuestDetailDrawer';
import { AdvancedTab } from '../switches/tabs/AdvancedTab';
import TemplatesPage from '../voip/TemplatesPage';

vi.setConfig({ testTimeout: 60_000 });
vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

const oldAdapter = api.defaults.adapter, oldUser = useAuthStore.getState();
let writes: { url: string; data: unknown }[];
beforeEach(() => {
  writes = [];
  useAuthStore.setState({ user: { id: 'u', username: 'u', organization_id: 'o', role: 'super_admin', is_superuser: true, is_active: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User, isAuthenticated: true });
  api.defaults.adapter = async (config) => {
    if (config.method === 'get') return demoAxiosAdapter(config);
    writes.push({ url: String(config.url), data: typeof config.data === 'string' ? JSON.parse(config.data) : config.data });
    return { config, data: {}, status: 200, statusText: 'OK', headers: {} };
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState(oldUser); vi.restoreAllMocks(); });

type Person = ReturnType<typeof userEvent.setup>;
const put = (box: HTMLElement, value: string) => fireEvent.change(box, { target: { value } });
const dialogOf = async (user: Person, button: RegExp | string) => {
  await user.click((await screen.findAllByRole('button', { name: button }))[0]);
  return screen.findByRole('dialog');
};
const box = (within_: HTMLElement, name: RegExp) => within(within_).getByRole('textbox', { name });

const TWICE = '{\n  "vlan": 1,\n  "vlan": 2\n}', CUT = '{\n  "vlan": 1,\n  "name": "Entrée 前门';
const TWICE_SAYS = /Line 3, character 3: this name is here a second time/, CUT_SAYS = /Line 3, character \d+: the text ends in the middle/;
const toasts: { title?: string; description?: string }[] = [];

const FORMS: [string, ReactElement, string, (user: Person) => Promise<{ box: HTMLElement; press: () => Promise<void> }>][] = [
  ['configuration template', <ConfigTemplatesPage />, '/templates', async (user) => {
    const dialog = await dialogOf(user, 'New template');
    put(box(dialog, /^Name/), 'Edge');
    return { box: box(dialog, /config/i), press: () => user.click(within(dialog).getByRole('button', { name: /Create/ })) };
  }],
  ['device group', <SiteGroupsPage />, '/groups/device-groups', async (user) => {
    const dialog = await dialogOf(user, 'New device group');
    put(box(dialog, /^Name/), 'Edge');
    // It is switched off until the sites are read, and a click on it then opens nothing.
    await waitFor(() => expect(within(dialog).getByRole('combobox')).toBeEnabled());
    await user.click(within(dialog).getByRole('combobox'));
    // In the list that opened: the page behind has a list of its own.
    await user.click(within(await screen.findByRole('listbox')).getAllByRole('option')[0]);
    return { box: within(dialog).getByLabelText(/^Match rules/), press: () => user.click(within(dialog).getByRole('button', { name: /Create/ })) };
  }],
  ['step of a connection', <FabricPage />, '/fabric', async (user) => {
    const dialog = await dialogOf(user, /^Edit: /);
    return { box: within(dialog).getAllByRole('textbox', { name: /param/i })[0], press: () => user.click(within(dialog).getByRole('button', { name: /Save/ })) };
  }],
  ['condition of a connection', <FabricPage />, '/fabric', async (user) => {
    const dialog = await dialogOf(user, /^Edit: /);
    return { box: box(dialog, /condition/i), press: () => user.click(within(dialog).getByRole('button', { name: /Save/ })) };
  }],
  ['test of a connection', <FabricPage />, '/fabric', async (user) => {
    const dialog = await dialogOf(user, /^Test: /);
    return { box: box(dialog, /Trigger data/), press: () => user.click(within(dialog).getByRole('button', { name: /Run the steps/ })) };
  }],
  ['phone template', <TemplatesPage />, '/voip/templates', async (user) => {
    const dialog = await dialogOf(user, /New template/);
    put(within(dialog).getByRole('textbox', { name: /Template name/i }), 'Desk');
    return { box: box(dialog, /SIP settings/), press: async () => { expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled(); } };
  }],
  ['bulk configuration', <BulkOperationsPage />, '/bulk', async (user) => {
    const dialog = await dialogOf(user, 'New operation');
    await user.click(await within(dialog).findByRole('combobox', { name: /Operation type/ }));
    await user.click(await screen.findByRole('option', { name: /config/i }));
    return { box: box(dialog, /Configuration \(JSON\)/), press: async () => { expect(within(dialog).getByRole('button', { name: /^Create/ })).toBeDisabled(); } };
  }],
  ['port profile', <AdvancedTab selectedSwitchId="sw-1" toast={((x: object) => { toasts.push(x); }) as never} />, '/switches', async (user) => {
    put(await screen.findByRole('textbox', { name: 'Profile name' }), 'Hardening');
    put(screen.getByRole('textbox', { name: 'Ports' }), '1-4');
    return { box: screen.getByRole('textbox', { name: /Configuration \(JSON\)/ }), press: () => user.click(screen.getByRole('button', { name: 'Apply profile' })) };
  }],
];

describe.each(FORMS)('%s', (_name, page, path, open) => {
  it('names the line of a wrong text, and sends nothing', async () => {
    toasts.length = 0;
    const user = userEvent.setup();
    renderWithProviders(page, { initialPath: path, routePath: path.replace('/device-groups', '/:tab') });
    const form = await open(user);
    for (const [text, says] of [[TWICE, TWICE_SAYS], [CUT, CUT_SAYS], ['[1]', /has to begin with \{ and end with \}/]] as const) {
      put(form.box, text);
      await form.press();
      await waitFor(() => expect(`${document.body.textContent} ${JSON.stringify(toasts)}`).toMatch(says));
    }
    expect(writes).toEqual([]);
  });
});

it('a whole text pasted into a box that starts as {} takes the place of the brackets', async () => {
  const user = userEvent.setup();
  renderWithProviders(<ConfigTemplatesPage />, { initialPath: '/templates' });
  const text = box(await dialogOf(user, 'New template'), /config/i) as HTMLTextAreaElement;
  expect(text).toHaveValue('{}');
  await user.click(text);
  await user.paste('{"vlan": 1}');
  expect(text).toHaveValue('{"vlan": 1}');
  // A part of a text goes where the cursor is, and so does one into a box that holds something.
  await user.paste('{"b": 2}');
  expect(text).toHaveValue('{"vlan": 1}{"b": 2}');
  await user.clear(text);
  await user.paste('{}');
  text.setSelectionRange(1, 1);
  await user.paste('"vlan": 1');
  expect(text).toHaveValue('{"vlan": 1}');
});

it('incident rule: the patterns are a list', async () => {
  const user = userEvent.setup();
  renderWithProviders(<IncidentsPage />, { initialPath: '/incidents' });
  await user.click(await screen.findByRole('tab', { name: /rules/i }));
  const dialog = await dialogOf(user, 'New rule');
  put(within(dialog).getByRole('textbox', { name: 'Name' }), 'Storm');
  for (const [text, says] of [['{}', /has to begin with \[ and end with \]/], ['[{"event_type": "a"},]', /Line 1, character 21: this comma has nothing after it/]] as const) {
    put(within(dialog).getByRole('textbox', { name: /patterns/i }), text);
    await user.click(within(dialog).getByRole('button', { name: /Create/ }));
    expect(await within(dialog).findByText(says)).toBeInTheDocument();
  }
  expect(writes).toEqual([]);
});

// Put together here, so that no scan takes a fixture for a real key.
const pem = (name: string) => `-----BEGIN ${name}-----\n${'QUJD'.repeat(16)}\n-----END ${name}-----\n`;
const CERT = pem('CERTIFICATE'), KEY = pem('PRIVATE KEY');
const noKeyShown = () => expect(document.body.textContent?.split(KEY).join('')).not.toContain('QUJDQUJD');

describe('a key or a certificate', () => {
  it('of a Proxmox node: each in its own box, whole, and not cut without a word', async () => {
    renderWithProviders(<CertificateOperationDialog controllerId="c" node="pve1" action="upload" onClose={vi.fn()} onTracked={vi.fn()} />);
    const cert = screen.getByLabelText('Certificate (PEM)'), key = screen.getByLabelText('Private key (PEM)');
    const go = screen.getByRole('button', { name: 'Validate and review' });
    expect(cert).not.toHaveAttribute('maxlength');
    expect(key).not.toHaveAttribute('maxlength');
    for (const [c, k, says] of [
      [KEY, '', /holds a private key\. It does not belong here/], [CERT.slice(0, -10), '', /cut off/], [CERT, CERT, /This is a certificate\. The private key belongs here/],
      [`${CERT}${' '.repeat(70_000)}`, '', /The text has 70,?\d{3} characters\. At most 65,?536 are possible/],
    ] as const) {
      put(cert, c); put(key, k);
      expect(screen.getByText(says)).toBeInTheDocument();
      expect(go).toBeDisabled();
    }
    put(cert, CERT); put(key, KEY);
    expect(go).toBeEnabled();
  });

  it('of a virtual machine: a private key is no public key', async () => {
    const vm = { id: null, vmid: 104, name: 'db-01', node: 'pve1', vm_type: 'qemu', status: 'running', tags: [], template: false } as unknown as HypervisorVM;
    const user = userEvent.setup();
    renderWithProviders(<GuestDetailDrawer vm={vm} controllerId="c" isOpen onClose={() => {}} onAction={vi.fn()} />);
    await user.click(screen.getByRole('tab', { name: /cloud-init/i }));
    const keys = await screen.findByLabelText('SSH public keys');
    put(keys, KEY);
    expect(screen.getByText(/holds a private key/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    put(keys, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample0123456789 person@example.test');
    expect(screen.queryByText(/holds a private key/)).toBeNull();
  });

  it('of a saved login: the public key and a cut one are named', async () => {
    const user = userEvent.setup();
    renderWithProviders(<CredentialsPage />, { initialPath: '/credentials' });
    const dialog = await dialogOf(user, /^(Add|New) credential/i);
    put(box(dialog, /^Name/), 'Jump host');
    await user.click(within(dialog).getByRole('combobox', { name: /type/i }));
    await user.click(await screen.findByRole('option', { name: /SSH/i }));
    put(box(dialog, /^Username/), 'viewer');
    for (const [text, says] of [['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample0123456789', /This is the public key/], [KEY.slice(0, -12), /cut off/], ['', /Fill in this field/]] as const) {
      put(box(dialog, /private key/i), text);
      await user.click(within(dialog).getByRole('button', { name: /^(Add|Create|Save)/ }));
      expect(await within(dialog).findByText(says)).toBeInTheDocument();
    }
    noKeyShown();
    expect(writes).toEqual([]);
  });
});

it('the description of an agent is not cut without a word', async () => {
  renderWithProviders(<AgentSettingsPanel agent={{ id: 'a', name: 'branch', description: '', is_enabled: true, capabilities: [], config: {} } as never} />);
  const text = screen.getByLabelText(/^Description/);
  expect(text).not.toHaveAttribute('maxlength');
  put(text, 'x'.repeat(2001));
  expect(screen.getByText(/The text has 2,?001 characters/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /^Save/ })).toBeDisabled();
});

it('addresses out of a spreadsheet are as many as there are', async () => {
  const user = userEvent.setup();
  renderWithProviders(<RunScanDialog agentId="a" agentName="branch" agentStatus="online" supportedScanTypes={['full']} />);
  await user.click(screen.getByRole('button', { name: /Run scan now/i }));
  put(await screen.findByRole('textbox', { name: /target/i }), '"192.0.2.0/24";192.0.2.1 - 192.0.2.9\r\n198.51.100.7\t');
  await user.click(screen.getByRole('button', { name: /Start scan/i }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0].data).toMatchObject({ targets: ['192.0.2.0/24', '192.0.2.1-192.0.2.9', '198.51.100.7'] });
});
