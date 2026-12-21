// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The reviewed volume's size reads as a size and keeps the exact byte count beside it. Until 2026-12-08 the review
 * wrote only "4,294,967,296 bytes", with "bytes" hard-coded in English on the Spanish and Chinese pages.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosHeaders } from 'axios';
import { StorageOperationDialog } from '../StorageOperationDialog';
import { hypervisorApi } from '@/lib/api';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', () => ({ hypervisorApi: { reviewStorageOperation: vi.fn(), uploadToStorage: vi.fn(), deleteStorageVolume: vi.fn() } }));

it('shows the reviewed size as a size and as an exact byte count', async () => {
  useUIStore.setState({ readOnlyMode: false });
  vi.mocked(hypervisorApi.reviewStorageOperation).mockResolvedValue({
    data: { expected_digest: 'a'.repeat(64), snapshot: { endpoint_node: 'pve1', node: 'pve1', storage: 'local', action: 'delete', volume: 'local:iso/old.iso', size: 4 * 1024 ** 3, content: 'iso', storage_type: 'dir', storage_digest: 'b'.repeat(64), volume_digest: 'c'.repeat(64), references_digest: 'd'.repeat(64), owner: null } },
    status: 202, statusText: 'Accepted', headers: {}, config: { headers: new AxiosHeaders() },
  });
  const user = userEvent.setup();
  renderWithProviders(<StorageOperationDialog controllerId="controller" node="pve1" storage="local" action="delete" volume="local:iso/old.iso" onClose={vi.fn()} onTracked={vi.fn()} />);
  await user.click(screen.getByRole('button', { name: 'Review storage state' }));
  expect(await screen.findByText('4 GB (4,294,967,296 bytes) · dir')).toBeInTheDocument();
});
