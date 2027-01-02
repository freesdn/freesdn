// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A TrueNAS that a backup storage location is on is not deleted (E1879): the window stays open and names the location. */
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { controllersApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import { DeleteControllerDialog } from '../DeleteControllerDialog';

const WHY = 'The backup storage location Nightly is on this TrueNAS. Without it the backups there can be neither restored nor deleted. Delete the location on the Backups page first.';

it('says which storage location has to go first, and stays open', async () => {
  const user = userEvent.setup();
  const close = vi.fn();
  vi.spyOn(controllersApi, 'delete').mockRejectedValue({ isAxiosError: true, response: { status: 409, data: { error: { code: 409, message: WHY, request_id: 'req-1' } } } });
  renderWithProviders(<DeleteControllerDialog open onOpenChange={close} controller={{ id: 'c-1', name: 'NAS', device_count: 0 }} />);
  const dialog = await screen.findByRole('dialog');
  await user.type(within(dialog).getByRole('textbox'), 'NAS');
  await user.click(within(dialog).getByRole('button', { name: /delete/i }));
  expect(await within(dialog).findByText(WHY)).toBeInTheDocument();
  expect(close).not.toHaveBeenCalled();
});
