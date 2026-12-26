// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The stored stream encryption key, on the camera page and on the recorder page (walk of 2026-12-26). Taking the key
 * away was answered with "Encryption key saved", and after a save the key stayed in the field with Save still on.
 */
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';
import NVRDetailPage from '../NVRDetailPage';
import { signIn, stubApi } from './camerasApiStub';

const ID = '3c4d5e6f-1111-4222-8333-444455556666';
const device = { id: ID, name: 'Dock', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 80 };

describe.each([
  { page: 'camera', url: `/cameras/${ID}`, field: 'Encryption key', ui: <CameraDetailPage />, initialPath: `/cameras/${ID}/overview`, routePath: '/cameras/:id/:tab' },
  { page: 'recorder', url: `/cameras/nvrs/${ID}`, field: 'Stream encryption', ui: <NVRDetailPage />, initialPath: `/cameras/nvrs/${ID}/overview`, routePath: '/cameras/nvrs/:id/:tab' },
])('stream encryption key on the $page page', ({ url, field, ui, initialPath, routePath }) => {
  let stub: ReturnType<typeof stubApi>;
  beforeEach(() => {
    signIn();
    stub = stubApi({ [url]: device });
    stub.answers[`PATCH ${url}`] = (config: { data?: string }) => {
      stub.answers[url] = { ...device, stream_encryption_key: !!JSON.parse(config.data!).stream_encryption_key };
      return stub.answers[url];
    };
  });

  it('is saved, taken out of the field, and removed again with words that say so', async () => {
    const user = userEvent.setup();
    renderWithProviders(ui, { initialPath, routePath });
    const input = await screen.findByLabelText(field);
    await user.type(input, 'made-up-key');
    await user.click(screen.getByRole('button', { name: 'Save key' }));
    expect(await screen.findByText('Encryption key saved')).toBeInTheDocument();
    await waitFor(() => expect(input).toHaveValue(''));
    expect(screen.getByRole('button', { name: 'Save key' })).toBeDisabled();

    await user.click(await screen.findByRole('button', { name: /^Remove/ }));
    await user.click(await screen.findByRole('button', { name: 'Remove key' }));
    expect(await screen.findByText('Encryption key removed')).toBeInTheDocument();
    expect(screen.queryByText('Saved')).toBeNull();
    expect(stub.writes().map((w) => w.body)).toEqual([{ stream_encryption_key: 'made-up-key' }, { stream_encryption_key: '' }]);
  });
});
