// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The preset and tour lists say what is known. A failed or running read, and a
 * camera that is off (which is not asked at all), all read "No presets
 * configured" and "0 tours", and a viewer, who may not read presets, got the
 * same text.
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import CameraDetailPage from '@/pages/cameras/CameraDetailPage';
import { Status, signIn, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import { CameraLiveViewModal } from '../CameraLiveViewModal';

const ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const camera = { id: ID, name: 'Dock', status: 'online', vendor: 'hikvision', model: 'DS-2DE', ip_address: '198.51.100.20', has_ptz: true, has_audio: false, has_two_way_audio: false, is_recording: false };
const NONE = 'No presets saved in FreeSDN.';

const ptzTab = () => renderWithProviders(<CameraDetailPage />, { initialPath: `/cameras/${ID}/ptz`, routePath: '/cameras/:id/:tab' });
const modal = (over = {}) => renderWithProviders(<CameraLiveViewModal open onOpenChange={() => {}} camera={{ ...camera, ...over } as never} />);

describe.each([['PTZ tab', ptzTab], ['live view', () => modal()]] as const)('Presets on the %s', (_n, show) => {
  it('a failed read is an error with a retry, not an empty list', async () => {
    signIn();
    const stub = stubApi({ [`/cameras/${ID}`]: camera, [`/cameras/${ID}/ptz/presets`]: new Status(502, { error: { code: 502, message: 'The camera did not answer' } }) });
    show();
    expect(await screen.findByText(/The camera did not answer/)).toBeInTheDocument();
    expect(screen.queryByText(NONE)).toBeNull();
    stub.answers[`/cameras/${ID}/ptz/presets`] = { items: [{ id: 3, name: 'Gate' }] };
    fireEvent.click(screen.getAllByRole('button', { name: /retry|try again/i })[0]);
    expect(await screen.findByRole('button', { name: /Gate/ })).toBeInTheDocument();
  });

  it('an empty answer says none are saved in FreeSDN', async () => {
    signIn();
    stubApi({ [`/cameras/${ID}`]: camera, [`/cameras/${ID}/ptz/presets`]: { items: [] } });
    show();
    expect(await screen.findByText(NONE)).toBeInTheDocument();
  });

  it('a running read says it is loading', async () => {
    signIn();
    stubApi({ [`/cameras/${ID}`]: camera, [`/cameras/${ID}/ptz/presets`]: () => new Promise(() => {}) });
    show();
    expect(await screen.findByText('Loading presets…')).toBeInTheDocument();
    expect(screen.queryByText(NONE)).toBeNull();
  });
});

it('an offline camera: no claim about presets or tours, on the tab and in the live view', async () => {
  signIn();
  stubApi({ [`/cameras/${ID}`]: { ...camera, status: 'offline' } });
  const page = ptzTab();
  expect(await screen.findByText('Presets cannot be used while the camera is offline.')).toBeInTheDocument();
  expect(screen.getByText('The camera is offline, so its tours cannot be read.')).toBeInTheDocument();
  expect(screen.queryByText('0 tours')).toBeNull();
  page.unmount();
  modal({ status: 'offline' });
  expect(await screen.findByText('Presets cannot be used while the camera is offline.')).toBeInTheDocument();
});

it('a viewer is not asked to read presets on the PTZ tab, and sees no empty list', async () => {
  signIn('viewer', ['cameras.view', 'cameras.playback']);
  const { sent } = stubApi({ [`/cameras/${ID}`]: camera, [`/cameras/${ID}/ptz/tours`]: { patrols: [] } });
  ptzTab();
  await screen.findAllByText(/cameras\.ptz|PTZ/);
  await waitFor(() => expect(sent.some((s) => s.url.includes('tours') || s.url.includes('patrol'))).toBe(true));
  expect(sent.filter((s) => s.url.endsWith('/ptz/presets'))).toEqual([]);
  expect(screen.queryByText(NONE)).toBeNull();
});

it('shows the vendor by its name in the live view header', async () => {
  signIn();
  stubApi({ [`/cameras/${ID}/ptz/presets`]: { items: [] } });
  modal();
  expect((await screen.findAllByText(/Hikvision DS-2DE/)).length).toBeGreaterThan(0);
});

it('says when a snapshot could not be saved', async () => {
  signIn();
  stubApi({ [`/cameras/${ID}/snapshot`]: new Status(502, { error: { code: 502, message: 'No picture' } }), [`/cameras/${ID}/ptz/presets`]: { items: [] } });
  modal();
  fireEvent.click((await screen.findAllByRole('button', { name: /snapshot/i }))[0]);
  expect(await screen.findByText('The snapshot could not be saved')).toBeInTheDocument();
});
