// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A setup begun before an update kept its chosen modules in the browser session. A module that is no longer offered had
 * no box on the page, was sent anyway, and the server refuses an unknown one: the step could not be finished.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { setupApi } from '@/lib/setup-api';
import { ModulesStep } from '@/pages/setup/steps/ModulesStep';
import { useSetupStore } from '@/stores/setupStore';
import { renderWithProviders } from '@/test-utils';

const option = (id: string, name: string, recommended = false) =>
  ({ id, name, description: '', category: 'Core', recommended, requires: [], premium: false }) as never;

beforeEach(() => {
  vi.restoreAllMocks();
  useSetupStore.getState().reset();
  vi.spyOn(setupApi, 'getModules').mockResolvedValue([option('network', 'Network management', true), option('storage', 'Storage')]);
  vi.spyOn(setupApi, 'enableModules').mockResolvedValue({ success: true } as never);
});

const send = async () => {
  const onNext = vi.fn();
  renderWithProviders(<ModulesStep onNext={onNext} onPrevious={vi.fn()} />);
  await screen.findByText('Storage');
  await userEvent.setup().click(screen.getByRole('button', { name: /continue|next/i }));
  await waitFor(() => expect(onNext).toHaveBeenCalled());
  return vi.mocked(setupApi.enableModules).mock.calls[0][0].enabled_modules;
};

it('leaves out a remembered module that is no longer offered', async () => {
  useSetupStore.getState().setEnabledModules(['access_control', 'storage']);
  expect(await send()).toEqual(['storage']);
  expect(useSetupStore.getState().enabledModules).toEqual(['storage']);
});

it('starts with the recommended modules on a first visit', async () => {
  expect(await send()).toEqual(['network']);
});

it('after a failed read offers to try again, and enables nothing the page does not show', async () => {
  vi.mocked(setupApi.getModules).mockRejectedValueOnce(new Error('down'));
  renderWithProviders(<ModulesStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  expect(await screen.findByText('Failed to load modules')).toBeInTheDocument();
  expect(screen.queryByText(/3 modules/)).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: /continue/i })).toBeDisabled();
  await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }));
  expect(await screen.findByText('Storage')).toBeInTheDocument();
  expect(screen.queryByText('Failed to load modules')).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: /continue/i })).toBeEnabled();
});
