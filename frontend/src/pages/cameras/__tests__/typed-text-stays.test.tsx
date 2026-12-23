// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What someone types stays while the page reads again in the background. The NVR is read every 30 seconds, and each
 * answer that differs (its "last seen" always does) put the saved name, port and description back in the open
 * settings. The start of an evidence hold filled itself in again as soon as it was emptied.
 */
import { act, fireEvent, screen, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { EvidenceExportPanel } from '@/components/cameras/EvidenceExportPanel';
import NVRDetailPage from '../NVRDetailPage';
import { settle, signIn, stubApi } from './camerasApiStub';

const NVR = '3c4d5e6f-1111-4222-8333-444455556666';
beforeEach(() => signIn());

it('the NVR settings keep what is typed when the NVR is read again, and start fresh the next time', async () => {
  const nvr = { id: NVR, name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 80, last_seen_at: '2026-12-22T08:00:00Z' };
  const stub = stubApi({ [`/cameras/nvrs/${NVR}`]: nvr, [`/cameras/nvrs/${NVR}/channels`]: { items: [] } });
  const { queryClient } = renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}`, routePath: '/cameras/nvrs/:id' });

  fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
  const name = within(await screen.findByRole('dialog')).getByRole('textbox', { name: 'Name' });
  fireEvent.change(name, { target: { value: 'Main NVR, hall B' } });

  stub.answers[`/cameras/nvrs/${NVR}`] = { ...nvr, name: 'Renamed elsewhere', last_seen_at: '2026-12-22T08:00:30Z' };
  await act(async () => { await queryClient.refetchQueries({ queryKey: ['nvr-detail', NVR] }); });
  await settle(50);
  expect(name).toHaveValue('Main NVR, hall B');

  // Cancel, and open again: now the form shows what the server has.
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Settings' }));
  expect(within(await screen.findByRole('dialog')).getByRole('textbox', { name: 'Name' })).toHaveValue('Renamed elsewhere');
});

it('the start of an evidence hold can be emptied', async () => {
  stubApi({ '/cameras/evidence': { items: [] }, '/cameras/evidence/': { items: [] } });
  const panel = (at: string) => <EvidenceExportPanel cameraIds={['c1']} playheadMs={Date.parse(at)} />;
  const { rerender } = renderWithProviders(panel('2026-12-22T08:00:00Z'));
  fireEvent.click(screen.getByRole('button', { name: /evidence/i }));
  const start = screen.getByLabelText('Start');
  expect(start).not.toHaveValue('');
  fireEvent.change(start, { target: { value: '' } });
  rerender(panel('2026-12-22T08:00:05Z'));
  expect(start).toHaveValue('');
});
