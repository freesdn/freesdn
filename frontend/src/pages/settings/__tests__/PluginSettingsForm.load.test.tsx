// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A plugin's settings that could not be read are not shown as the defaults and cannot be saved over. */
import { expect, it, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { PluginSettingsForm } from '../PluginSettingsForm';
import { api } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: { get: vi.fn(), put: vi.fn() },
}));

it('offers a retry and no Save after a failed read', async () => {
  const get = api.get as unknown as Mock;
  get.mockRejectedValueOnce({ response: { status: 503, data: {} } });
  renderWithProviders(
    <PluginSettingsForm pluginId="failed-read" manifest={{ settings_schema: { properties: { dry_run: { type: 'boolean', title: 'Dry run', default: true } } } }} />,
  );
  expect(await screen.findByRole('alert')).toBeInTheDocument();
  expect(screen.queryByRole('switch')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /save/i })).not.toBeInTheDocument();
  get.mockResolvedValue({ data: { settings: { dry_run: false } } });
  await userEvent.click(screen.getByRole('button', { name: /retry|try again/i }));
  expect(await screen.findByRole('switch', { name: 'Dry run' })).not.toBeChecked();
  expect(screen.getByRole('button', { name: /save/i })).toBeEnabled();
});
