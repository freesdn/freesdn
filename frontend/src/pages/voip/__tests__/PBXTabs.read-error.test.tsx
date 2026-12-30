// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A PBX tab whose read failed says so, with a retry, instead of "No DIDs" /
 * "No queues": the empty state is only for a read that answered with nothing.
 */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { PBXDidsTab } from '../pbx-tabs/PBXDidsTab';
import { PBXExtensionsTab } from '../pbx-tabs/PBXExtensionsTab';
import { PBXQueuesTab } from '../pbx-tabs/PBXQueuesTab';
import { PBXRingGroupsTab } from '../pbx-tabs/PBXRingGroupsTab';

describe('PBX tabs on a failed read', () => {
  it('shows the error with a retry, not the empty state', async () => {
    const user = userEvent.setup();
    const retry = vi.fn();
    renderWithProviders(
      <PBXDidsTab
        dids={[]}
        didColumns={[]}
        didLoading={false}
        onSync={() => {}}
        onCreate={() => {}}
        loadError={new Error('PBX unreachable')}
        onRetryLoad={retry}
      />,
    );
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText(/no dids/i)).not.toBeInTheDocument();
    await user.click(within(screen.getByRole('alert')).getByRole('button'));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  // Walk of 2026-12-29: "0 inbound routes configured" stood over the loading table and over the error.
  it.each([['while it loads', true, undefined], ['after a failed read', false, new Error('PBX unreachable')]] as const)('counts nothing %s', async (_when, loading, loadError) => {
    const none = () => {};
    renderWithProviders(
      <>
        <PBXDidsTab dids={[]} didColumns={[]} didLoading={loading} loadError={loadError} onSync={none} />
        <PBXRingGroupsTab ringGroups={[]} rgColumns={[]} rgLoading={loading} loadError={loadError} onSelectRingGroup={none} />
        <PBXExtensionsTab extensions={[]} extensionColumns={[]} extLoading={loading} loadError={loadError} onRefresh={none} onCreate={none} onSelectExtension={none} onSync={none} />
      </>,
    );
    expect(await screen.findByText('- inbound routes configured')).toBeInTheDocument();
    expect(screen.getByText('- ring groups configured')).toBeInTheDocument();
    expect(screen.getByText('- extensions on this PBX')).toBeInTheDocument();
  });

  it('keeps the empty state when the read answered with nothing', async () => {
    renderWithProviders(<PBXQueuesTab queues={[]} queueColumns={[]} queueLoading={false} onSelectQueue={() => {}} />);
    expect(await screen.findByText(/no call queues/i)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
