// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The connection step told the modal the chosen controller type by setting the modal's state while it rendered.
 * React reports that as an error ("Cannot update a component while rendering a different component"; UI walk
 * 2026-12-18, /controllers). The type now reaches the modal from an effect.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AddControllerModal } from '../AddControllerModal';
import { renderWithProviders } from '@/test-utils';

afterEach(() => vi.restoreAllMocks());

describe('AddControllerModal', () => {
  it('picks a controller type without setting state during render', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    const user = userEvent.setup();
    renderWithProviders(<AddControllerModal open onOpenChange={() => {}} />);
    await user.click(await screen.findByRole('combobox', { name: /Controller type/ }));
    await user.click(await screen.findByRole('option', { name: /OPNsense/ }));
    expect(await screen.findByRole('combobox', { name: /Controller type/ })).toHaveTextContent('OPNsense');
    const renderUpdate = errors.mock.calls.filter((c) => String(c[0]).includes('while rendering a different component'));
    expect(renderUpdate).toEqual([]);
  });
});
