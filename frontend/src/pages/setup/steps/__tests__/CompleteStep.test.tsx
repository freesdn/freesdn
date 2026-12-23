// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** CompleteStep: once setup is finished there is no wizard progress left to resume. */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { CompleteStep } from '@/pages/setup/steps/CompleteStep';
import { useSetupStore } from '@/stores/setupStore';
import { setupApi } from '@/lib/setup-api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/setup-api', () => ({ setupApi: { completeSetup: vi.fn() } }));
const completeSetup = setupApi.completeSetup as unknown as Mock;

beforeEach(() => {
  useSetupStore.getState().reset();
  useSetupStore.setState({ currentStep: 7, stepsCompleted: [0, 1, 2, 3, 4, 5, 6], adminId: 'admin-1' });
  completeSetup.mockReset();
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
});
