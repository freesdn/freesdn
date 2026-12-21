// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A PTZ tours read that failed is shown as the server's error, not as "No PTZ tours configured on this camera."
 * with a "0 tours" badge (2026-12-07).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { AxiosError, AxiosHeaders } from 'axios';
import { camerasApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import PTZToursPanel from '../PTZToursPanel';

vi.mock('@/lib/api', () => ({ camerasApi: { getPTZTours: vi.fn() } }));

beforeEach(() => vi.resetAllMocks());

describe('PTZ tours panel', () => {
  it('shows a failed read as an error, not as no tours', async () => {
    const headers = new AxiosHeaders();
    vi.mocked(camerasApi.getPTZTours).mockRejectedValue(
      new AxiosError('fail', '502', { headers }, null, {
        status: 502, statusText: 'Bad Gateway', headers: {}, config: { headers },
        data: { detail: 'The camera did not answer.' },
      }),
    );
    renderWithProviders(<PTZToursPanel cameraId="cam-1" isOnline />);
    expect(await screen.findByText('The camera did not answer.')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText('No PTZ tours configured on this camera.')).not.toBeInTheDocument();
    expect(screen.queryByText(/0 tours/i)).not.toBeInTheDocument();
  });
});
