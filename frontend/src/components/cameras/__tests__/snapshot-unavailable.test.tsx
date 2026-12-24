// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The detection overlays and the region editor draw over a camera snapshot. Until 2026-12-08 a snapshot that could not
 * be had left the region editor on "Loading camera snapshot…" for good (the region could not be edited), and the
 * overlays showed an empty box or a broken-image icon with no word. Both say the snapshot could not be loaded now, and
 * the region editor opens on a blank frame.
 */
import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';

const { snapshot } = vi.hoisted(() => ({ snapshot: { fail: true } }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    camerasApi: {
      ...actual.camerasApi,
      getSnapshotUrlAsync: vi.fn(async () => {
        if (snapshot.fail) throw new Error('token refused');
        return 'https://nvr.example.test/snapshot.jpg?token=t';
      }),
    },
  };
});

import { RegionEditDialog } from '../RegionEditDialog';
import { CameraCanvasOverlay } from '../CameraCanvasOverlay';

beforeEach(() => {
  snapshot.fail = true;
});

it('the region editor opens on a blank frame when the snapshot cannot be had', async () => {
  renderWithProviders(
    <RegionEditDialog cameraId="cam-1" open onOpenChange={() => {}} title="Tripwire" mode="line" points={[]} onSave={() => {}} />,
  );
  expect(await screen.findByText(/camera snapshot could not be loaded/)).toBeInTheDocument();
  expect(screen.queryByText('Loading camera snapshot…')).toBeNull();
  expect(screen.getByRole('dialog').querySelector('svg[viewBox="0 0 10000 10000"]')).not.toBeNull();
});

it.each([[3, true], [4, false]])('a privacy mask needs four points: with %i, Save is disabled: %s', async (n, disabled) => {
  const points = [{ x: 0, y: 0 }, { x: 5000, y: 0 }, { x: 5000, y: 5000 }, { x: 0, y: 5000 }].slice(0, n);
  renderWithProviders(
    <RegionEditDialog cameraId="cam-1" open onOpenChange={() => {}} title="Mask" mode="polygon" minPoints={4} points={points} onSave={() => {}} />,
  );
  expect(await screen.findByText(/Points needed: 4 or more/)).toBeInTheDocument();
  expect((screen.getByRole('button', { name: 'Save area' }) as HTMLButtonElement).disabled).toBe(disabled);
});

it('the region editor says so when the snapshot image fails', async () => {
  snapshot.fail = false;
  renderWithProviders(
    <RegionEditDialog cameraId="cam-1" open onOpenChange={() => {}} title="Tripwire" mode="line" points={[]} onSave={() => {}} />,
  );
  fireEvent.error(await screen.findByAltText('Camera snapshot'));
  expect(await screen.findByText(/camera snapshot could not be loaded/)).toBeInTheDocument();
  expect(screen.queryByAltText('Camera snapshot')).toBeNull();
});

it('a detection overlay says the snapshot could not be loaded', async () => {
  renderWithProviders(<CameraCanvasOverlay cameraId="cam-1" />);
  expect(await screen.findByText('The camera snapshot could not be loaded.')).toBeInTheDocument();
});

it('a detection overlay replaces a broken image with the same note', async () => {
  snapshot.fail = false;
  renderWithProviders(<CameraCanvasOverlay cameraId="cam-1" />);
  fireEvent.error(await screen.findByAltText('Camera view'));
  expect(await screen.findByText('The camera snapshot could not be loaded.')).toBeInTheDocument();
  expect(screen.queryByAltText('Camera view')).toBeNull();
});
