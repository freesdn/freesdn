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
import { PBXQueuesTab } from '../pbx-tabs/PBXQueuesTab';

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

  it('keeps the empty state when the read answered with nothing', async () => {
    renderWithProviders(<PBXQueuesTab queues={[]} queueColumns={[]} queueLoading={false} onSelectQueue={() => {}} />);
    expect(await screen.findByText(/no call queues/i)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
