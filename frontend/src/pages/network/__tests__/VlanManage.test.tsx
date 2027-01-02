// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The step "manage this VLAN" (project decision D4 (a)). An edit of a VLAN FreeSDN has no record of creating on
 * the controller is saved only in FreeSDN (controller_warning_code "not_created_by_freesdn"); the page now says so
 * in the step that lets the operator pick the controller VLAN the record stands for, and posts the controller and
 * revision it showed. A row action opens the same step.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import VlansPage from '../VlansPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      vlans: {
        list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn(),
        managePreview: vi.fn(), manage: vi.fn(),
      },
      getVlanAlignment: vi.fn(),
      distributeVlan: vi.fn(),
    },
  };
});

const VLAN = { id: 'v-20', vlan_id: 20, name: 'voice', dhcp_enabled: false };
const PREVIEW = {
  id: 'v-20', vlan_id: 20, managed: false,
  controller_id: 'c-1', controller_name: 'Lab Omada', controller_revision: 7,
  controller_vlans: [{ id: 'omada-net-1', name: 'Voice', vlan_id: 20 }, { id: 'omada-net-2', name: null, vlan_id: 20 }],
  reason: null, reason_code: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [VLAN], total: 1 } } as never);
  vi.mocked(networkApi.vlans.managePreview).mockResolvedValue({ data: PREVIEW } as never);
  vi.mocked(networkApi.vlans.manage).mockResolvedValue({ data: { ...VLAN, controller_synced: true } } as never);
});

async function openRowStep(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: 'Actions for VLAN 20 voice' }));
  await user.click(await screen.findByRole('menuitem', { name: /Manage on controller/ }));
  return screen.findByRole('dialog', { name: 'Manage VLAN 20 on the controller' });
}

describe('manage this VLAN', () => {
  it('opens after an edit saved only in FreeSDN, and takes over the VLAN picked', async () => {
    vi.mocked(networkApi.vlans.update).mockResolvedValue({
      data: {
        ...VLAN, controller_synced: false,
        controller_warning: 'FreeSDN has no record of creating this VLAN on the controller, so the change was not sent there',
        controller_warning_code: 'not_created_by_freesdn',
      },
    } as never);
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />);
    await user.click(await screen.findByRole('button', { name: 'Actions for VLAN 20 voice' }));
    await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
    const edit = await screen.findByRole('dialog', { name: 'Edit VLAN' });
    await user.click(within(edit).getByRole('button', { name: 'Save changes' }));

    const step = await screen.findByRole('dialog', { name: 'Manage VLAN 20 on the controller' });
    expect(within(step).getByRole('status')).toHaveTextContent('saved only in FreeSDN');
    expect(await within(step).findByText('VLANs on Lab Omada with tag 20')).toBeInTheDocument();
    const confirm = within(step).getByRole('button', { name: 'Manage this VLAN' });
    expect(confirm).toBeDisabled();
    await user.click(within(step).getByRole('radio', { name: 'Voice (ID omada-net-1)' }));
    expect(within(step).getByRole('radio', { name: 'Unnamed (ID omada-net-2)' })).toBeInTheDocument();
    await user.click(confirm);
    await waitFor(() =>
      expect(networkApi.vlans.manage).toHaveBeenCalledWith('v-20', {
        controller_id: 'c-1', controller_revision: 7, controller_vlan_id: 'omada-net-1',
      }),
    );
  });

  it('says why when there is nothing to take over, and offers no confirm', async () => {
    vi.mocked(networkApi.vlans.managePreview).mockResolvedValue({
      data: {
        ...PREVIEW, controller_vlans: [], reason_code: 'type_not_managed',
        reason: 'FreeSDN does not send VLAN edits to this controller type',
      },
    } as never);
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />);
    const step = await openRowStep(user);
    expect(await within(step).findByText('FreeSDN does not send VLAN edits to this controller type.')).toBeInTheDocument();
    expect(within(step).queryByRole('button', { name: 'Manage this VLAN' })).not.toBeInTheDocument();
  });

  it('says when edits already go to the controller', async () => {
    vi.mocked(networkApi.vlans.managePreview).mockResolvedValue({
      data: { ...PREVIEW, managed: true, controller_vlans: [] },
    } as never);
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />);
    const step = await openRowStep(user);
    expect(await within(step).findByText('Edits to this VLAN already go to Lab Omada.')).toBeInTheDocument();
  });

  it('shows a 409 as sent and reads the step again', async () => {
    vi.mocked(networkApi.vlans.manage).mockRejectedValue({
      isAxiosError: true,
      response: { status: 409, data: { detail: "The controller's settings changed since the step was opened; open it again" } },
    });
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />);
    const step = await openRowStep(user);
    await user.click(await within(step).findByRole('radio', { name: 'Voice (ID omada-net-1)' }));
    await user.click(within(step).getByRole('button', { name: 'Manage this VLAN' }));
    expect(await within(step).findByRole('alert')).toHaveTextContent("The controller's settings changed since the step was opened");
    await waitFor(() => expect(networkApi.vlans.managePreview).toHaveBeenCalledTimes(2));
  });
});
