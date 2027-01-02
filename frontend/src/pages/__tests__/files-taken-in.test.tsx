// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every place that takes a file: one that cannot be right is named before it leaves, with the reason. A picture went up
 * as firmware, 62 MB read "Could not reach the server", an answer that got lost sounded as if nothing had happened, and
 * a plugin's ZIP never arrived at all: the request said JSON, and the file went out as {}.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import BackupsPage from '../backups/BackupsPage';
import FirmwarePage from '../firmware/FirmwarePage';
import { StorageOperationDialog } from '../hypervisor/components/dialogs/StorageOperationDialog';
import PluginsPage from '../settings/PluginsPage';
import { WelcomeStep } from '../setup/steps/WelcomeStep';

vi.setConfig({ testTimeout: 60_000 });
// "50 MB" is 1,000 bytes for the packing of an export.
vi.mock('@/lib/intake', async (original) => ({ ...(await original<typeof import('@/lib/intake')>()), UPLOAD_MAX: 1000 }));
vi.mock('@/lib/setup-api', async (original) => {
  const real = await original<typeof import('@/lib/setup-api')>();
  return { ...real, getSetupCode: () => 'TEST1-TEST2-TEST3-TEST4', setupApi: { ...real.setupApi, getWelcome: vi.fn().mockResolvedValue({ app_name: 'FreeSDN', app_version: 'x', environment: 'x', requirements: [], all_requirements_met: true, can_proceed: true }) } };
});

type Sent = { url: string; file?: File; type: unknown; dry: unknown };
const oldAdapter = api.defaults.adapter, oldUser = useAuthStore.getState();
let sent: Sent[], answer: (config: InternalAxiosRequestConfig) => unknown;
const lost = () => { throw Object.assign(new Error('Network Error'), { isAxiosError: true, code: 'ERR_NETWORK', request: {} }); };
const file = (name: string, content: BlobPart = 'x', type = '') => new File([content], name, { type });
const big = (name: string) => Object.defineProperty(file(name), 'size', { value: 600 * 1024 ** 2 });

beforeEach(() => {
  sent = [];
  answer = () => ({ success: true });
  useAuthStore.setState({ user: { id: 'u', username: 'u', organization_id: 'o', role: 'super_admin', is_superuser: true, is_active: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User, isAuthenticated: true });
  api.defaults.adapter = async (config) => {
    if (config.method === 'get') return demoAxiosAdapter(config);
    const data = config.data as unknown;
    sent.push({ url: String(config.url), file: data instanceof FormData ? (data.get('file') as File) : undefined, type: config.headers.get('Content-Type'), dry: (config.params as Record<string, unknown>)?.dry_run });
    return { config, data: await answer(config), status: 200, statusText: 'OK', headers: {} };
  };
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState(oldUser);
  vi.restoreAllMocks();
});
const uploads = () => sent.filter((x) => /import|upload|install|restore/.test(x.url));

describe('a plugin', () => {
  async function open() {
    const user = userEvent.setup({ applyAccept: false });
    renderWithProviders(<PluginsPage />);
    await user.click((await screen.findAllByRole('button', { name: 'Install plugin' }))[0]);
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('checkbox'));
    const pick = (f: File) => user.upload(dialog.querySelector<HTMLInputElement>('input[type=file]')!, f);
    return { user, dialog, pick, install: within(dialog).getByRole('button', { name: 'Install' }) };
  }
  it('arrives as a file', async () => {
    const { user, pick, install } = await open();
    await pick(file('插件 é.zip'));
    await user.click(install);
    await waitFor(() => expect(uploads()).toHaveLength(1));
    expect(uploads()[0].file?.name).toBe('插件 é.zip');
    expect(String(uploads()[0].type ?? '')).not.toContain('json');
  });
  it('of the wrong kind, empty or too big is not sent', async () => {
    const { dialog, pick, install } = await open();
    for (const [f, says] of [[file('a.png'), '“a.png” is not what goes here. Choose a ZIP file (.zip).'], [file('a.zip', ''), '“a.zip” is empty. Choose another file.'], [big('b.zip'), '“b.zip” has 629.1 MB. The server takes up to 50 MB here.']] as const) {
      await pick(f);
      expect(within(dialog).getByText(says)).toBeInTheDocument();
      expect(install).toBeDisabled();
    }
  });
  it('whose answer is lost may have arrived', async () => {
    answer = lost;
    const { user, dialog, pick, install } = await open();
    await pick(file('a.zip'));
    await user.click(install);
    expect(await within(dialog).findByText(/^The connection ended before the server answered\. The file may have arrived/)).toBeInTheDocument();
  });
});

describe('firmware', () => {
  async function open() {
    const user = userEvent.setup();
    renderWithProviders(<FirmwarePage />, { initialPath: '/firmware', routePath: '/firmware/:tab?' });
    await user.click(await screen.findByRole('button', { name: /Upload firmware/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Upload firmware' });
    const box = (name: RegExp) => within(dialog).getByRole('textbox', { name });
    fireEvent.change(box(/vendor/i), { target: { value: 'grandstream' } });
    fireEvent.change(box(/model/i), { target: { value: 'GXP2170' } });
    return { user, dialog, box, pick: (f: File) => user.upload(within(dialog).getByLabelText('Firmware file'), f), send: within(dialog).getByRole('button', { name: /Upload firmware/ }) };
  }
  it('is no picture, and a file is not empty or too big', async () => {
    const { pick, send, dialog } = await open();
    for (const [f, says] of [[file('a.png'), '“a.png” is not what goes here. Choose a firmware image.'], [file('a.bin', ''), '“a.bin” is empty. Choose another file.'], [big('b.bin'), '“b.bin” has 600 MB. The server takes up to 500 MB here.']] as const) {
      await pick(f);
      expect(within(dialog).getByText(says)).toBeInTheDocument();
      expect(send).toBeDisabled();
    }
  });
  it('gets the version of the file that is chosen last, and keeps one that was typed', async () => {
    const { pick, box } = await open();
    await pick(file('one-1.0.bin'));
    expect(box(/version/i)).toHaveValue('one-1.0.bin');
    await pick(file('two-2.0.bin'));
    expect(box(/version/i)).toHaveValue('two-2.0.bin');
    fireEvent.change(box(/version/i), { target: { value: '7.0' } });
    await pick(file('three.bin'));
    expect(box(/version/i)).toHaveValue('7.0');
  });
  it('stops on Cancel, and says so instead of "uploaded" later', async () => {
    let signal: InternalAxiosRequestConfig['signal'];
    answer = (config) => new Promise((_, no) => { signal = config.signal; signal?.addEventListener?.('abort', () => no(Object.assign(new Error('canceled'), { isAxiosError: true, code: 'ERR_CANCELED' }))); });
    const { user, pick, send, dialog } = await open();
    await pick(file('a.bin'));
    await user.click(send);
    await waitFor(() => expect(uploads()).toHaveLength(1));
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(await screen.findByText('Upload stopped')).toBeInTheDocument();
    expect(signal?.aborted).toBe(true);
    expect(screen.queryByText('Firmware uploaded')).toBeNull();
  });
  it('whose answer is lost may be in the list', async () => {
    answer = lost;
    const { user, pick, send } = await open();
    await pick(file('a.bin'));
    await user.click(send);
    expect(await screen.findByText(/look in the list before you send it again/)).toBeInTheDocument();
  });
});

describe('a configuration', () => {
  async function pick(f: File) {
    let picker: HTMLInputElement | undefined;
    const click = HTMLInputElement.prototype.click;
    HTMLInputElement.prototype.click = function open() { picker = this as HTMLInputElement; };
    try {
      renderWithProviders(<BackupsPage />, { initialPath: '/backups' });
      fireEvent.click(await screen.findByRole('button', { name: 'Import config' }));
    } finally { HTMLInputElement.prototype.click = click; }
    await userEvent.setup({ applyAccept: false }).upload(picker!, f);
  }
  const text = '{\n  "data": {"sites": [{"name": "配置"}]}\n}';
  const utf16 = new Uint8Array([0xff, 0xfe, ...new Uint8Array(Uint16Array.from([...text].map((c) => c.charCodeAt(0))).buffer)]);
  beforeEach(() => { answer = () => ({ success: true, message: 'ok', metadata: {}, would_import: {}, imported: {} }); });

  it.each([
    ['of the wrong kind', file('a.csv', 'name;ip'), /^“a\.csv” is not what goes here\. Choose a configuration snapshot/],
    ['that is empty', file('a.json', ''), '“a.json” is empty. Choose another file.'],
    ['that is too big', big('a.fsdn'), /^“a\.fsdn” has [\d.]+ .B\. The server takes up to/],
    ['that is cut off', file('a.json', text.slice(0, 30)), 'Line 2, character 29: the text ends in the middle. The end is missing.'],
    ['in an old code page', file('a.json', new Uint8Array([0x7b, 0x22, 0xfc, 0x22, 0x7d])), /^“a\.json” is not saved as UTF-8 text/],
  ])('%s is not sent', async (_name, f, says) => {
    await pick(f);
    expect(await screen.findByText(says)).toBeInTheDocument();
    expect(uploads()).toEqual([]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });
  it('saved by Notepad goes out as the server reads it', async () => {
    await pick(file('a.json', utf16));
    await screen.findByRole('dialog', { name: 'Import configuration' });
    expect(new Uint8Array(await uploads()[0].file!.arrayBuffer())).toEqual(new TextEncoder().encode(text));
  });
  it('larger than the web server takes goes out packed', async () => {
    await pick(file('a.json', JSON.stringify({ data: { note: 'x'.repeat(5000) } })));
    await screen.findByRole('dialog', { name: 'Import configuration' });
    expect(uploads()[0].file!.name).toBe('a.json.gz');
    expect(uploads()[0].file!.size).toBeLessThan(1000);
  });
  it('that is being imported is not stopped by the Escape key, and a lost answer says what to do', async () => {
    await pick(file('a.json', text));
    const dialog = await screen.findByRole('dialog', { name: 'Import configuration' });
    let stop: (e: unknown) => void = () => {};
    answer = () => new Promise((_, no) => { stop = no; });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import now' }));
    await waitFor(() => expect(uploads()).toHaveLength(2));
    fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(screen.getByRole('dialog', { name: 'Import configuration' })).toBeInTheDocument();
    try { lost(); } catch (e) { stop(e); }
    expect(await screen.findByText(/the import may be done or not\. You can import the file again/)).toBeInTheDocument();
  });
});

describe('a full backup in the setup', () => {
  async function open() {
    const user = userEvent.setup({ applyAccept: false });
    renderWithProviders(<WelcomeStep onNext={vi.fn()} />, { initialPath: '/setup' });
    await user.click(await screen.findByRole('button', { name: 'Restore from a backup instead' }));
    fireEvent.change(screen.getByLabelText('Backup passphrase'), { target: { value: 'a dummy passphrase' } });
    return { user, pick: (f: File) => user.upload(screen.getByLabelText('Backup file (.fsdnvault)'), f), send: screen.getByRole('button', { name: 'Restore this instance' }) };
  }
  it('of the wrong kind, empty or too big is not sent', async () => {
    const { pick, send } = await open();
    for (const [f, says] of [[file('a.fsdn'), '“a.fsdn” is not what goes here. Choose a full backup (.fsdnvault).'], [file('a.fsdnvault', ''), '“a.fsdnvault” is empty. Choose another file.'], [big('b.fsdnvault'), '“b.fsdnvault” has 600 MB. The server takes up to 200 MB here.']] as const) {
      await pick(f);
      expect(screen.getByText(says)).toBeInTheDocument();
      expect(send).toBeDisabled();
    }
  });
  it('whose answer is lost may be restored', async () => {
    answer = lost;
    const { user, pick, send } = await open();
    await pick(file('a.fsdnvault'));
    await user.click(send);
    expect(await screen.findByText(/The restore may be done: load this page again\. If the sign-in page opens, it is\./)).toBeInTheDocument();
  });
});

it('an upload to a storage says why the button is grey', async () => {
  const user = userEvent.setup({ applyAccept: false });
  renderWithProviders(<StorageOperationDialog controllerId="c" node="pve1" storage="local" action="upload" volume="" onClose={vi.fn()} onTracked={vi.fn()} />);
  for (const [f, says] of [
    [file('a.zip'), '“a.zip” is not what goes here. Choose an ISO image (.iso).'], [file('a.iso', ''), '“a.iso” is empty. Choose another file.'],
    [file('映像 é.iso'), /^Rename “映像 é\.iso” first/], [file('A.ISO'), /^Rename “A\.ISO” first/],
  ] as const) {
    await user.upload(screen.getByLabelText('File'), f);
    expect(screen.getByText(says)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review storage state' })).toBeDisabled();
  }
  await user.upload(screen.getByLabelText('File'), file('debian-13.iso'));
  expect(screen.getByRole('button', { name: 'Review storage state' })).toBeEnabled();
});
