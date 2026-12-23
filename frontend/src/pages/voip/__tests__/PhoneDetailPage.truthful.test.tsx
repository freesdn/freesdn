// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The phone page says and sends what is true. Until 2026-12-21: onboarding without a template sent an empty template
 * id, which the backend refuses (422); Provision rebooted the phone on one click; a preview that could not be read
 * said "No template assigned"; the template and the site were shown as ids and the line states as codes.
 */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import PhoneDetailPage from '../PhoneDetailPage';
import { failWith, fakeApi } from './fakeApi';

const PHONE_ID = '7a1b2c3d-1111-4222-8333-444455556668';
const TEMPLATE_ID = 'aaaaaaaa-1111-4222-8333-444455556668';
const SITE_ID = 'bbbbbbbb-1111-4222-8333-444455556668';

let phone: Record<string, unknown>;
let previewFails: boolean;

const { writes } = fakeApi(({ method, path }) => {
  if (path === `/voip/phones/${PHONE_ID}`) return phone;
  if (path === `/voip/phones/${PHONE_ID}/live-status`) {
    return { phone_state: 'in_call', active_lines: [{ line: 1, state: 'on_hold', remote_number: '102' }], total_lines: 4, lockout: 'ok' };
  }
  if (path === `/voip/phones/${PHONE_ID}/config-preview`) {
    if (previewFails) throw failWith(400, 'The template has no model settings.');
    return '<gs_provision/>';
  }
  if (path === '/voip/templates') return { items: [{ id: TEMPLATE_ID, name: 'HQ desk phone' }], total: 1 };
  if (path.startsWith('/sites')) return { items: [{ id: SITE_ID, name: 'Head office' }, { id: 's2', name: 'Branch' }], total: 2 };
  if (path === `/voip/phones/${PHONE_ID}/migrate`) return { target_site_name: 'Branch', firmware_records_updated: 0 };
  if (path === `/voip/phones/${PHONE_ID}/test-connection`) {
    return { success: false, status: 'unreachable', ip_address: '198.51.100.22', authenticated: false, sip_registered: false };
  }
  if (path === `/voip/phones/${PHONE_ID}/provision`) return { rebooted: true, sip_password_note: 'The file has no SIP password: FreePBX did not give it.' };
  if (method === 'POST') return {};
  return undefined;
});

beforeEach(() => {
  previewFails = false;
  phone = {
    id: PHONE_ID, name: 'Front desk', ip_address: '198.51.100.22', mac_address: '02:0b:82:00:00:03', vendor: 'grandstream',
    status: 'online', lifecycle_state: 'managed', site_id: SITE_ID, config_template_id: TEMPLATE_ID, settings: {},
  };
});

const open = (tab: string) =>
  renderWithProviders(<PhoneDetailPage />, { initialPath: `/voip/phones/${PHONE_ID}/${tab}`, routePath: '/voip/phones/:id/:tab' });

describe('onboarding', () => {
  it('leaves the template out when none is chosen', async () => {
    phone = { ...phone, lifecycle_state: 'discovered', config_template_id: null, location: '' };
    const user = userEvent.setup();
    open('overview');
    await user.click(await screen.findByRole('button', { name: 'Onboard' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Onboard/ }));
    await waitFor(() => expect(writes()).toEqual([{ method: 'POST', path: `/voip/phones/${PHONE_ID}/onboard`, body: { name: 'Front desk' } }]));
  });
});

describe('Provision reboots the phone, so it asks first', () => {
  it.each([
    ['the header', 'overview', 'Provision'],
    ['the Provisioning tab', 'provisioning', 'Provision now'],
    ['the Actions tab', 'actions', 'Re-provision config'],
  ])('from %s', async (_where, tab, name) => {
    const user = userEvent.setup();
    open(tab);
    await user.click(await screen.findByRole('button', { name }));
    let dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByRole('heading', { name: 'Provision Front desk?' })).toBeInTheDocument();
    expect(within(dialog).getByText(/reboot.*calls/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(writes()).toEqual([]);

    await user.click(screen.getByRole('button', { name }));
    dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Provision and reboot' }));
    await waitFor(() => expect(writes()).toEqual([{ method: 'POST', path: `/voip/phones/${PHONE_ID}/provision`, body: { force: true } }]));
  });
});

describe('the config preview', () => {
  it('says it could not be read, with the reason, instead of "No template assigned"', async () => {
    previewFails = true;
    open('config');
    expect(await screen.findByText(/The template has no model settings\./)).toBeInTheDocument();
    expect(screen.queryByText('No template assigned')).not.toBeInTheDocument();
    expect(screen.queryByText(/Assign a template/)).not.toBeInTheDocument();
  });
});

describe('names and words instead of ids and codes', () => {
  it('shows the template by name on the Provisioning tab', async () => {
    open('provisioning');
    expect(await screen.findByText('HQ desk phone')).toBeInTheDocument();
    expect(screen.queryByText(TEMPLATE_ID)).not.toBeInTheDocument();
  });

  it('falls back to the id of a template that is not in the list', async () => {
    phone = { ...phone, config_template_id: 'cccccccc-1111-4222-8333-444455556668' };
    open('provisioning');
    expect(await screen.findByText('cccccccc-1111-4222-8333-444455556668')).toBeInTheDocument();
  });

  it('names the site a phone moves from', async () => {
    const user = userEvent.setup();
    open('actions');
    await user.click(await screen.findByRole('button', { name: 'Move to site' }));
    const dialog = await screen.findByRole('dialog');
    await within(dialog).findByRole('option', { name: 'Branch' });
    await user.selectOptions(within(dialog).getByRole('combobox'), 's2');
    await user.click(within(dialog).getByRole('button', { name: 'Preview plan' }));
    expect(await within(dialog).findByText('Head office → Branch')).toBeInTheDocument();
  });

  it('writes out the state of a line', async () => {
    phone = { ...phone, settings: { web_password: 'set' } };
    open('overview');
    expect(await screen.findByText(/L1: On hold ↔ 102/)).toBeInTheDocument();
  });

  it('writes out the status of a login test', async () => {
    const user = userEvent.setup();
    open('network');
    await user.click(await screen.findByRole('button', { name: /Test connection/ }));
    expect(await screen.findByText(/Status: Unreachable · IP: 198\.51\.100\.22/)).toBeInTheDocument();
  });
});

it('says when the new configuration has no SIP password, and keeps saying it on the Provisioning tab', async () => {
  const user = userEvent.setup();
  open('provisioning');
  await user.click(await screen.findByRole('button', { name: /Provision now/ }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Provision and reboot' }));
  expect(await screen.findByText(/has no SIP password\. The file has no SIP password: FreePBX did not give it\./)).toBeInTheDocument();
});

it('has no "Last polled" row: nothing records it', async () => {
  open('overview');
  await screen.findByText('Last seen');
  expect(screen.queryByText('Last polled')).not.toBeInTheDocument();
});
