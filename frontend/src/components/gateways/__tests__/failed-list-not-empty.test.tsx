// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A list that could not be loaded is not an empty list. Until 2026-12-08 the Pending Changes button said "No pending
 * changes" when its list failed to load (a staged change, or one that blocks later writes, may be waiting), and the
 * multi playback evidence panel showed no holds for the grid's cameras when their list failed.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError } from 'axios';

import { PendingChangesBadge } from '../PendingChangesBadge';
import { EvidenceExportPanel } from '@/components/cameras/EvidenceExportPanel';
import { evidenceApi, listChangesForGateway } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    listChangesForGateway: vi.fn(),
    evidenceApi: { ...actual.evidenceApi, list: vi.fn() },
  };
});

it('the Pending button does not say "no pending changes" when the list failed', async () => {
  vi.mocked(listChangesForGateway).mockRejectedValue(new AxiosError('Network Error'));
  renderWithProviders(
    <PendingChangesBadge vendor={'proxmox' as never} gatewayId="g1" open={false} onOpenChange={() => {}} />,
  );
  const button = await screen.findByRole('button', { name: /could not be loaded/ });
  expect(button).toHaveAttribute('title', 'FreeSDN could not load the pending changes for this gateway. Open the panel to see why.');
  expect(screen.queryByTitle('No pending changes')).toBeNull();
});

it('the evidence panel says when it could not load the holds', async () => {
  vi.mocked(evidenceApi.list).mockRejectedValue(new AxiosError('Network Error'));
  const user = userEvent.setup();
  renderWithProviders(<EvidenceExportPanel cameraIds={['c1']} playheadMs={Date.UTC(2026, 11, 8, 9)} />);
  await user.click(screen.getByRole('button', { name: /Evidence export/ }));
  expect(await screen.findByRole('alert')).toHaveTextContent(/could not load the holds for these cameras/);
});
