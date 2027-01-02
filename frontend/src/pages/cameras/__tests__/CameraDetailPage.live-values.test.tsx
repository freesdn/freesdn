// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Two values on the camera page that were behind (UI walk 2026-12-22): the clock over the live picture was the time
 * the page was drawn, and after saving an image setting the slider went back to the old value until the camera had
 * been read again.
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders, turns } from '@/test-utils';
import CameraDetailPage from '../CameraDetailPage';
import { signIn, Status, stubApi } from './camerasApiStub';

const ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const URL = `/cameras/${ID}/image`;
const image = { brightness: 50, contrast: 50, saturation: 50, sharpness: 50 };
let stub: ReturnType<typeof stubApi>;

beforeEach(() => {
  signIn();
  stub = stubApi({
    [`/cameras/${ID}`]: { id: ID, name: 'Dock', status: 'online', vendor: 'hikvision', device_type: 'hikvision', ip_address: '198.51.100.20' },
    [`GET ${URL}`]: image,
  });
});

const show = (tab: string) => renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${ID}/${tab}`, routePath: '/cameras/:id/:tab' });

it('the clock over the live picture runs', async () => {
  show('stream');
  const clock = await screen.findByText(/^Dock · /);
  const first = clock.textContent;
  await waitFor(() => expect(clock.textContent).not.toBe(first), { timeout: 3000 });
});

// Walk of 2026-12-29: these addresses drew the header and the tabs with nothing under them and no tab chosen.
it.each(['ptz', 'holidays', 'nothing'])('an address of a tab that this camera does not have (%s) opens the overview', async (tab) => {
  show(tab);
  expect(await screen.findByRole('tab', { name: /Overview/ })).toHaveAttribute('aria-selected', 'true');
  expect(screen.getAllByRole('tabpanel')).toHaveLength(1);
});

describe('saving an image setting', () => {
  const save = async () => {
    show('image');
    const slider = await screen.findByRole('slider', { name: 'Brightness' });
    fireEvent.keyDown(slider, { key: 'ArrowRight' });
    expect(slider).toHaveAttribute('aria-valuenow', '51');
    fireEvent.click(screen.getByRole('button', { name: /Save/ }));
    const saves = () => stub.sent.filter((s) => s.method === 'PUT');
    await waitFor(() => expect(saves()).toHaveLength(1));
    expect(saves()[0].body).toEqual({ brightness: 51 });
    return slider;
  };

  it('keeps the new value while the camera is read again', async () => {
    let answer: (v: unknown) => void = () => {};
    let reads = 0;
    stub.answers[`GET ${URL}`] = () => (reads++ === 0 ? image : new Promise((r) => { answer = r; }));
    const slider = await save();
    await turns();
    expect(slider).toHaveAttribute('aria-valuenow', '51');
    // The camera may round what it was sent: what it answers wins.
    answer({ ...image, brightness: 52 });
    await waitFor(() => expect(slider).toHaveAttribute('aria-valuenow', '52'));
    expect((await screen.findByText(/Settings (saved|applied)/i)).closest('[role="status"]')).not.toBeNull();
  });

  it('keeps the new value when that read fails', async () => {
    let reads = 0;
    stub.answers[`GET ${URL}`] = () => (reads++ === 0 ? image : new Status(502));
    const slider = await save();
    await turns();
    expect(slider).toHaveAttribute('aria-valuenow', '51');
    await waitFor(() => expect(screen.queryByText('Unsaved')).toBeNull());
  });

  it('does not lose a change made while the save runs', async () => {
    let answer: (v: unknown) => void = () => {};
    stub.answers[`PUT ${URL}`] = () => new Promise((r) => { answer = r; });
    const slider = await save();
    fireEvent.keyDown(slider, { key: 'ArrowRight' });
    stub.answers[`GET ${URL}`] = { ...image, brightness: 51 };
    answer({});
    await turns();
    expect(slider).toHaveAttribute('aria-valuenow', '52');
    await waitFor(() => expect(screen.getByRole('button', { name: /Save/ })).toBeEnabled());
  });
});
