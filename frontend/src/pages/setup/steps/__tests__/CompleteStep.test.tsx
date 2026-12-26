// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** CompleteStep: once setup is finished there is no wizard progress left to resume. */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { CompleteStep } from '@/pages/setup/steps/CompleteStep';
import { useAuthStore } from '@/stores/authStore';
import { useSetupStore } from '@/stores/setupStore';
import { setupApi } from '@/lib/setup-api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/setup-api', () => ({ setupApi: { completeSetup: vi.fn() } }));
const completeSetup = setupApi.completeSetup as unknown as Mock;

beforeEach(() => {
  useSetupStore.getState().reset();
  useSetupStore.setState({ currentStep: 7, stepsCompleted: [0, 1, 2, 3, 4, 5, 6], adminId: 'admin-1' });
  completeSetup.mockReset();
  useAuthStore.setState({ isAuthenticated: false });
});

describe('CompleteStep', () => {
  it('forgets the stored progress once the server has finished setup', async () => {
    completeSetup.mockResolvedValue({ success: true, summary: {} });
    renderWithProviders(<CompleteStep />);
    expect(sessionStorage.getItem('freesdn-setup')).toContain('"currentStep":7');
    await userEvent.click(screen.getByRole('button', { name: /complete setup/i }));
    expect(await screen.findByRole('heading', { name: /setup complete/i })).toBeInTheDocument();
    expect(sessionStorage.getItem('freesdn-setup')).toBeNull();
  });

  it('keeps the progress when finishing fails', async () => {
    completeSetup.mockResolvedValue({ success: false, error: 'Not finished' });
    renderWithProviders(<CompleteStep />);
    await userEvent.click(screen.getByRole('button', { name: /complete setup/i }));
    expect(await screen.findByText('Not finished')).toBeInTheDocument();
    expect(sessionStorage.getItem('freesdn-setup')).toContain('"currentStep":7');
  });

  it.each([
    [true, 'Go to the dashboard'],
    [false, 'Go to login'],
  ])('names where the last button leads (signed in: %s), and empties the wizard only when it is gone', async (isAuthenticated, label) => {
    useAuthStore.setState({ isAuthenticated });
    completeSetup.mockResolvedValue({ success: true, summary: {} });
    const view = renderWithProviders(<CompleteStep />);
    await userEvent.click(screen.getByRole('button', { name: /complete setup/i }));
    await userEvent.click(await screen.findByRole('button', { name: label }));
    // Emptied while it was still on screen, the wizard went back to its first step, which asked the server again.
    expect(useSetupStore.getState().currentStep).toBe(7);
    view.unmount();
    expect(useSetupStore.getState().currentStep).toBe(0);
  });
});

describe('CompleteStep: sample data', () => {
  const finish = async (sample_data: unknown) => {
    completeSetup.mockResolvedValue({ success: true, summary: {}, sample_data });
    renderWithProviders(<CompleteStep />);
    await userEvent.click(screen.getByRole('checkbox', { name: /sample data/i }));
    await userEvent.click(screen.getByRole('button', { name: /complete setup/i }));
    await screen.findByRole('heading', { name: /setup complete/i });
  };

  it.each([['was refused by the server', { success: false }], ['was left out', null]])('says so when it %s', async (_how, answer) => {
    await finish(answer);
    expect(screen.getByRole('alert')).toHaveTextContent(/sample data was not installed/i);
  });

  it('says nothing when it is there', async () => {
    await finish({ success: true });
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
