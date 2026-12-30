// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * OPNsense takes an API key and a secret; the login of its web page is refused. The form asked for "Username" (with
 * the example "admin") and "Password" for it, and said nowhere what to enter, so the first connection test of a new
 * installation failed (walk of a first visitor, 2026-12-30). pfSense, UniFi and MikroTik need something prepared.
 */
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AddControllerModal } from '../AddControllerModal';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

async function choose(name: RegExp) {
  const user = userEvent.setup();
  renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
  await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
  await user.click(await screen.findByRole('option', { name }));
  return user;
}

describe('the login fields of the Add controller form', () => {
  it('asks for the API key and its secret of an OPNsense, and says where to make them', async () => {
    const user = await choose(/OPNsense/);
    const key = await screen.findByLabelText(/^API key/);
    expect(key).not.toHaveAttribute('placeholder', 'admin');
    expect(key).toHaveAccessibleDescription(/System → Access → Users/);
    expect(screen.getByLabelText(/^API secret/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Username/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^Add controller$/ }));
    expect(await screen.findByText('API key is required')).toBeInTheDocument();
    expect(screen.getByText('API secret is required')).toBeInTheDocument();
  });

  it.each([
    [/pfSense/, /REST API package/],
    [/UniFi/, /local account/],
    [/MikroTik/, /www-ssl/],
    [/Omada/, /not your TP-Link ID/],
    [/OpenWrt/, /rpcd ACL/],
  ])('keeps username and password for %s and names what it needs first', async (name, hint) => {
    await choose(name);
    expect(await screen.findByLabelText(/^Username/)).toHaveAccessibleDescription(hint);
    expect(screen.getByLabelText(/^Password/)).toBeInTheDocument();
  });

  it.each([
    [/Omada/, 8043, /443 for a hardware controller/],
    [/UniFi/, 8443, /443 for a UniFi console/],
    [/MikroTik/, 443, null],
  ])('starts with the port of %s, as the server and the setup wizard do', async (name, port, hint) => {
    await choose(name);
    expect(await screen.findByRole('spinbutton', { name: /^Port/ })).toHaveValue(port);
    const host = screen.getByRole('textbox', { name: /^Host/ });
    if (hint) expect(host).toHaveAccessibleDescription(hint);
    else expect(host).not.toHaveAccessibleDescription(/443/);
  });

  it('takes the port back when the cloud was only tried', async () => {
    const user = await choose(/Omada/);
    await user.click(await screen.findByRole('button', { name: /Cloud/ }));
    await user.click(screen.getByRole('button', { name: /Local/ }));
    expect(await screen.findByRole('spinbutton', { name: /^Port/ })).toHaveValue(8043);
  });

  it('does not send the owner of a firewall to another page: this form adds it', async () => {
    renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
    expect(await screen.findByRole('dialog')).not.toHaveTextContent(/for firewalls/i);
  });
});
