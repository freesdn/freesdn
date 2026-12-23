// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A camera has a fixed set of lines, zones and privacy masks. Until 2026-12-22 "Add" made up a number for one more when
 * all were on: the server skipped it and answered "saved", so a new privacy mask looked set while the area stayed in
 * view. The server refuses such a number now (400, with the ones the camera has).
 */
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { signIn, Status, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import DetectionConfigPanel from '../DetectionConfigPanel';

const ID = '0f6c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const mask = (id: number, enabled: boolean) => ({ id, enabled, coordinates: [] });
const rule = (id: number, enabled: boolean) => ({ id, enabled, sensitivity: 50, direction: 'both', time_threshold: 5, coordinates: [] });
let stub: ReturnType<typeof stubApi>;

/** The panel opens on the first feature the camera has. */
const show = (feature: string, answers: Record<string, unknown>) => {
  stub = stubApi({ [`/cameras/${ID}/smart-capabilities`]: { [feature]: true }, ...answers });
  renderWithProviders(<DetectionConfigPanel cameraId={ID} vendor="hikvision" />);
};

beforeEach(() => signIn());

const features = [
  ['privacy_mask', 'privacy-masks', 'Add mask', (on: boolean) => ({ enabled: true, regions: [mask(1, true), mask(2, on)] }), 'regions'],
  ['line_crossing', 'line-crossing', 'Add line', (on: boolean) => ({ enabled: true, rules: [rule(1, true), rule(2, on)] }), 'rules'],
  ['intrusion_detection', 'intrusion-detection', 'Add zone', (on: boolean) => ({ enabled: true, rules: [rule(1, true), rule(2, on)] }), 'rules'],
] as const;

describe.each(features)('%s', (feature, path, add, config, list) => {
  it('adds nothing the camera does not have', async () => {
    show(feature, { [`/cameras/${ID}/${path}`]: config(true) });
    expect(await screen.findByRole('button', { name: add })).toBeDisabled();
    expect(screen.getByText(/fixed number of these, and all are on/)).toBeInTheDocument();
  });

  it('says so when the camera lists none', async () => {
    show(feature, { [`/cameras/${ID}/${path}`]: { enabled: true, [list]: [] } });
    expect(await screen.findByRole('button', { name: add })).toBeDisabled();
    expect(screen.getByText(/The camera lists none, and FreeSDN cannot add one/)).toBeInTheDocument();
  });

  it('takes the first one that is off', async () => {
    show(feature, { [`/cameras/${ID}/${path}`]: config(false) });
    const button = await screen.findByRole('button', { name: add });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  });
});

it('a refused save says why and is not "saved"', async () => {
  show('privacy_mask', {
    [`/cameras/${ID}/privacy-masks`]: { enabled: true, regions: [mask(1, true)] },
    [`PUT /cameras/${ID}/privacy-masks`]: new Status(400, { error: { code: 400, message: 'The camera has no privacy mask 9 (it has: 1). Nothing was changed.' } }),
  });
  fireEvent.click(await screen.findByRole('switch', { name: 'Region 1' }));
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(stub.writes()).toHaveLength(1));
  expect(await screen.findByRole('alert')).toHaveTextContent('The camera has no privacy mask 9 (it has: 1). Nothing was changed.');
});
