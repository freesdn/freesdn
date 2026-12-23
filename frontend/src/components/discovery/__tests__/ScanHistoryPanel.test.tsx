// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The rows of the scan history were buttons that did nothing, and a failed read said "No scans yet". */
import { screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { discoveryApi } from '@/lib/api';
import ScanHistoryPanel from '../ScanHistoryPanel';

const history = vi.spyOn(discoveryApi, 'getScanHistory');

beforeEach(() => {
  history.mockReset();
});

it('lists scans as plain rows', async () => {
  history.mockResolvedValue({
    data: [{ scan_id: 's1', status: 'completed', started_at: new Date().toISOString(), targets: ['10.0.0.0/24'], total_discovered: 4, progress: 100 }],
  } as never);
  renderWithProviders(<ScanHistoryPanel />);
  expect(await screen.findByText('10.0.0.0/24')).toBeInTheDocument();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});

it('says when the history could not be read', async () => {
  history.mockRejectedValue(new Error('boom'));
  renderWithProviders(<ScanHistoryPanel />);
  expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
  expect(screen.queryByText('No scans yet')).not.toBeInTheDocument();
});
