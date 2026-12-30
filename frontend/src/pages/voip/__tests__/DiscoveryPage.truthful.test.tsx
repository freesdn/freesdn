// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Phone discovery, until 2026-12-21: a scan ignored the selected site and was filled in with 192.168.1.0/24; a failed
 * scan never said why and listed a blank "Known" device; a result that could not be read said "No devices in this
 * scan"; and "Onboard" on a new device opened an empty Add phone dialog instead of the phone the scan had recorded.
 * Until 2026-12-26 the results of a scan that still ran read "5 devices found" above "No devices in this scan": the
 * server stores the list at the end; and the count stayed the one of the click.
 */
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import DiscoveryPage from '../DiscoveryPage';
import { failWith, fakeApi } from './fakeApi';

const SITE_ID = 'bbbbbbbb-1111-4222-8333-444455556670';
const PHONE_ID = '7a1b2c3d-1111-4222-8333-444455556670';
const scan = (over: Record<string, unknown>) => ({
  id: 'scan-1', site_id: SITE_ID, scan_type: 'full', subnet: '10.10.30.0/24', status: 'completed', started_at: '2026-12-21T10:00:00Z',
  completed_at: '2026-12-21T10:01:00Z', devices_found: 1, new_devices: 1, error_message: null, ...over,
});

let list: Record<string, unknown>[];
let detail: () => unknown;

const { writes } = fakeApi(({ method, path }) => {
  if (method === 'POST' && path === '/voip/discovery/scan') return { scan_id: 'scan-2', status: 'pending' };
  if (path === '/voip/discovery/scans') return { items: list, total: list.length };
  if (path === '/voip/discovery/scans/scan-1') return detail();
  return undefined;
});

beforeEach(() => {
  list = [scan({})];
  detail = () => scan({ results: [{ ip: '10.10.30.77', mac: '02:0b:82:00:00:77', vendor: 'grandstream', model: 'GRP2614', methods: ['http'], phone_id: PHONE_ID, is_new: true }] });
});

const openForm = async (user: ReturnType<typeof userEvent.setup>) => {
  await screen.findByText('10.10.30.0/24');
  await user.click(screen.getAllByRole('button', { name: /New scan/ })[0]);
  return screen.findByRole('textbox', { name: 'Subnet (CIDR)' });
};

describe('starting a scan', () => {
  it('scans for the selected site, and a blank subnet means the network of that site', async () => {
    const user = userEvent.setup();
    renderWithProviders(<DiscoveryPage />);
    act(() => useSiteStore.setState({ selectedSiteId: SITE_ID }));
    expect(await openForm(user)).toHaveValue('');
    expect(screen.getByText(/Leave blank to scan/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Start discovery' }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0].body).toMatchObject({ site_id: SITE_ID });
    expect(writes()[0].body).not.toHaveProperty('subnet');
  });

  it('needs a subnet when no site is selected, and sends it without the spaces around it', async () => {
    const user = userEvent.setup();
    renderWithProviders(<DiscoveryPage />);
    const subnet = await openForm(user);
    expect(subnet).toHaveValue('');
    expect(screen.getByRole('button', { name: 'Start discovery' })).toBeDisabled();
    await user.type(subnet, '10.0.0.0/24 ');
    await user.click(screen.getByRole('button', { name: 'Start discovery' }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0].body).toMatchObject({ subnet: '10.0.0.0/24' });
    expect(writes()[0].body).not.toHaveProperty('site_id');
  });

  it('does not start with auto-onboard on and no template: nothing would be onboarded', async () => {
    const user = userEvent.setup();
    renderWithProviders(<DiscoveryPage />);
    await user.type(await openForm(user), '10.0.0.0/24');
    expect(screen.getByRole('button', { name: 'Start discovery' })).toBeEnabled();
    await user.click(screen.getByRole('switch', { name: 'Auto-Onboard' }));
    expect(screen.getByRole('button', { name: 'Start discovery' })).toBeDisabled();
    expect(screen.getByText('Auto-onboard needs a template.')).toBeInTheDocument();
  });
});

describe('the results of a scan', () => {
  const openResults = async () => {
    const user = userEvent.setup();
    renderWithProviders(<DiscoveryPage />);
    await user.click(await screen.findByRole('button', { name: /^Results: \d.*, / }));
    return screen.findByRole('dialog');
  };

  it('says why a scan failed, in the list and in its results', async () => {
    list = [scan({ status: 'failed', devices_found: 0, error_message: 'network unreachable' })];
    detail = () => scan({ status: 'failed', devices_found: 0, error_message: 'network unreachable', results: [{ error: 'Scan failed (OSError)' }] });
    const dialog = await openResults();
    expect(await within(dialog).findByText('The scan failed: network unreachable')).toBeInTheDocument();
    expect(within(dialog).queryByText('Known')).not.toBeInTheDocument();
    expect(screen.getAllByText('network unreachable')).toHaveLength(1);
  });

  it('says the results could not be read, not that there are none', async () => {
    detail = () => { throw failWith(502, 'The database did not answer.'); };
    const dialog = await openResults();
    expect(await within(dialog).findByText(/The database did not answer\./, undefined, { timeout: 5000 })).toBeInTheDocument();
    expect(within(dialog).queryByText('No devices in this scan')).not.toBeInTheDocument();
  });

  it('opens the phone the scan recorded, new or known', async () => {
    const dialog = await openResults();
    expect(await within(dialog).findByRole('link', { name: /View/ })).toHaveAttribute('href', `/voip/phones/${PHONE_ID}`);
    expect(within(dialog).queryByText('Onboard')).not.toBeInTheDocument();
  });
});

it('shows what a scan found by its end, when its results were opened while it ran', async () => {
  const user = userEvent.setup();
  const found = (n: number) => ({ ip: `10.10.30.${n}`, mac: `02:0b:82:00:00:${n}`, vendor: 'grandstream', model: 'GRP2614', methods: ['http'], is_new: true });
  list = [scan({ status: 'running', completed_at: null })];
  detail = () => scan({ status: 'running', completed_at: null, results: [found(77)] });
  renderWithProviders(<DiscoveryPage />);
  await user.click(await screen.findByRole('button', { name: /^Results: \d.*, / }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('10.10.30.77')).toBeInTheDocument();
  detail = () => scan({ results: [found(77), found(78)] });
  expect(await within(dialog).findByText('10.10.30.78', undefined, { timeout: 9_000 })).toBeInTheDocument();
}, 30_000);

it('does not say a scan that still runs found no devices, and counts what the scan says now', async () => {
  const user = userEvent.setup();
  list = [scan({ status: 'running', completed_at: null, devices_found: 5 })];
  detail = () => scan({ status: 'running', completed_at: null, devices_found: 7, results: null });
  renderWithProviders(<DiscoveryPage />);
  await user.click(await screen.findByRole('button', { name: /^Results: \d.*, / }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByText('The scan is still running. Its devices are listed here when it ends.')).toBeInTheDocument();
  expect(within(dialog).queryByText('No devices in this scan')).not.toBeInTheDocument();
  expect(within(dialog).getByText(/7 devices found/)).toBeInTheDocument();
});

it('says that a finished scan is not complete, as a note and not as a failure', async () => {
  const user = userEvent.setup();
  const note = '2 device(s) could not be stored';
  list = [scan({ error_message: note })];
  detail = () => scan({ error_message: note, results: [{ ip: '10.10.30.77', mac: '02:0b:82:00:00:77', vendor: 'grandstream', methods: ['http'], phone_id: PHONE_ID, is_new: true }] });
  renderWithProviders(<DiscoveryPage />);
  expect(await screen.findByText(note)).not.toHaveClass('text-destructive');
  await user.click(screen.getByRole('button', { name: /^Results: \d.*, / }));
  const dialog = await screen.findByRole('dialog');
  expect(await within(dialog).findByRole('note')).toHaveTextContent(`Not everything was scanned or stored: ${note}`);
  expect(within(dialog).getByText('10.10.30.77')).toBeInTheDocument();
  expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
});
