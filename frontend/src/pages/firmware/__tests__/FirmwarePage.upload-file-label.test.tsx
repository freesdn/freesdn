// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The upload dialog's file picker had a visible "Firmware file" label that was not tied to it, so a screen reader
 * announced an unnamed file button (keyboard and screen-reader pass of 2026-12-19).
 */
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import FirmwarePage from '../FirmwarePage';

// 9 to 12 s on a busy machine.
vi.setConfig({ testTimeout: 40_000 });

const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('names the file picker after its label', async () => {
  const user = userEvent.setup();
  renderWithProviders(<FirmwarePage />, { initialPath: '/firmware', routePath: '/firmware/:tab?' });
  await user.click(await screen.findByRole('button', { name: /Upload firmware/ }));
  await screen.findByRole('dialog', { name: 'Upload firmware' });
  expect(screen.getByLabelText('Firmware file')).toHaveAttribute('type', 'file');
});
