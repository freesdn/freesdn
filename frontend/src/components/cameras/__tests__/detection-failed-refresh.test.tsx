// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A camera that does not answer for a moment must not take away the detection editor: the failed refresh of its
 * capabilities replaced it with an error, and the area drawn but not saved yet was gone.
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { act, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';

import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import DetectionConfigPanel from '../DetectionConfigPanel';

const oldAdapter = api.defaults.adapter;
let down = false;
beforeEach(() => {
  down = false;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!down) return demoAxiosAdapter(config);
    const response = { data: { error: { code: 502, message: 'The camera did not answer.' } }, status: 502, statusText: '', headers: {}, config } as AxiosResponse;
    throw new AxiosError('x', 'ERR', config, {}, response);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('an area that is not saved yet survives a camera that does not answer for a moment', async () => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<DetectionConfigPanel cameraId="fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a" vendor="hikvision" />, { queryClient });
  const grid = await screen.findByRole('application', { name: /^Motion area/ });
  const before = grid.getAttribute('aria-label');
  act(() => grid.focus());
  await user.keyboard(' ');
  const drawn = grid.getAttribute('aria-label');
  expect(drawn).not.toBe(before);

  down = true;
  await act(async () => { await queryClient.refetchQueries(); });
  expect((await screen.findAllByText(/^Could not refresh\./)).length).toBeGreaterThan(0);
  expect(screen.getByRole('application', { name: /^Motion area/ })).toHaveAttribute('aria-label', drawn);
});
