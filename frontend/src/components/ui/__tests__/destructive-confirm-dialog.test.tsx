// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useUIStore } from '@/stores';
import { useAuthStore } from '@/stores/authStore';
import { DestructiveConfirmDialog } from '../destructive-confirm-dialog';

const authBefore = useAuthStore.getState();
const uiBefore = useUIStore.getState();
afterEach(() => {
  useAuthStore.setState(authBefore);
  useUIStore.setState(uiBefore);
});

describe('DestructiveConfirmDialog', () => {
  it.each([[true, 0], [false, 2]])('while the request runs (%s) neither Cancel nor Escape closes it', async (isPending, closed) => {
    const onOpenChange = vi.fn();
    const user = userEvent.setup();
    renderWithProviders(
      <DestructiveConfirmDialog
        open onOpenChange={onOpenChange} onConfirm={() => {}} isPending={isPending}
        title="Delete site" description="This cannot be undone." confirmationText="HQ" confirmLabel="Delete"
      />,
    );
    const cancel = screen.getByRole('button', { name: 'Cancel' });
    if (isPending) expect(cancel).toBeDisabled();
    else await user.click(cancel);
    await user.keyboard('{Escape}');
    expect(onOpenChange).toHaveBeenCalledTimes(closed);
  });

  // Only a super admin may switch the mode; an operator was sent to a page that role may not open.
  it.each([['operator', false, 0], ['site_admin', false, 0], ['super_admin', true, 1]])('in read-only mode a %s gets %s: %s links to the switch', (role, is_superuser, links) => {
    useUIStore.setState({ readOnlyMode: true });
    useAuthStore.setState({ user: makeUser({ role, is_superuser, permissions: ['device:reboot', 'settings:read'] }) });
    renderWithProviders(
      <DestructiveConfirmDialog
        open onOpenChange={() => {}} onConfirm={() => {}} isPending={false}
        title="Delete VM" description="This cannot be undone." confirmationText="web-1" confirmLabel="Delete"
      />,
    );
    expect(screen.getByText(/Read-only mode is on, so this change will be refused/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    expect(screen.queryAllByRole('link')).toHaveLength(links);
  });
});
