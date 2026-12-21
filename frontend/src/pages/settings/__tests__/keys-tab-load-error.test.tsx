// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * When the key list fails to load, the tab must say so and offer a retry. It
 * used to show the error banner and, under it, "No API keys yet, create your
 * first", which reads as a fact about the system when nothing is known.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';

import { APIKeysTab } from '../APIKeysTab';
import { api } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, api: { get: vi.fn(), post: vi.fn(), delete: vi.fn() } };
});

beforeEach(() => {
  vi.clearAllMocks();
});

describe('APIKeysTab load failure', () => {
  it('shows an error with a retry, not the empty state', async () => {
    vi.mocked(api.get).mockRejectedValue(new Error('Request failed with status code 500'));
    renderWithProviders(<APIKeysTab />);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveAttribute('data-empty-state', 'destructive');
    expect(screen.getByRole('button', { name: /try again/i })).toBeInTheDocument();
    expect(screen.queryByText(/no api keys yet/i)).not.toBeInTheDocument();
  });

  it('still shows the empty state when the list really is empty', async () => {
    vi.mocked(api.get).mockResolvedValue({ data: [] } as never);
    renderWithProviders(<APIKeysTab />);
    expect(await screen.findByText(/no api keys yet/i)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
