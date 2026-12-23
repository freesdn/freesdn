// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Light-theme keyboard and screen-reader pass, 2026-12-19, /cameras/:id/detection: the motion grid could only be
 * painted with a mouse, and the detection sliders (sensitivity per rule and zone, face speed, PTZ speed) had no
 * accessible name. The grid is one focusable control now (arrow keys move a visible cursor cell, Space or Enter
 * switches it, its name says where the cursor is), and every slider is named by its label.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import { GridOverlay } from '../CameraCanvasOverlay';
import DetectionConfigPanel from '../DetectionConfigPanel';

const EMPTY = '000000'.repeat(18);

it('the motion grid works from the keyboard', async () => {
  const onChange = vi.fn();
  const user = userEvent.setup();
  renderWithProviders(
    <svg>
      <GridOverlay gridMap={EMPTY} onChange={onChange} editable />
    </svg>,
  );
  const grid = screen.getByRole('application', { name: /Motion area, 22 by 18 cells\. Row 1, column 1: off/ });
  await user.tab();
  expect(grid).toHaveFocus();
  expect(document.querySelector('[data-grid-cursor]')).not.toBeNull();
  await user.keyboard('{ArrowRight}{ArrowRight}{ArrowDown}');
  expect(grid).toHaveAccessibleName(/Row 2, column 3: off/);
  await user.keyboard(' ');
  // Row 2 (index 1), column 3 (index 2): bit 23 - 2 = 21 of the row's 24 bits (the last two are padding), 0x200000.
  expect(onChange).toHaveBeenCalledWith('000000' + '200000' + '000000'.repeat(16));
  // The cursor stays inside the grid.
  await user.keyboard('{ArrowUp}{ArrowUp}{ArrowUp}{ArrowLeft}{ArrowLeft}{ArrowLeft}');
  expect(grid).toHaveAccessibleName(/Row 1, column 1/);
});

it('a read-only grid is not a control', () => {
  renderWithProviders(
    <svg>
      <GridOverlay gridMap={EMPTY} onChange={vi.fn()} editable={false} />
    </svg>,
  );
  expect(screen.queryByRole('application')).toBeNull();
});

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('every detection slider has a name, on every tab', async () => {
  const user = userEvent.setup();
  renderWithProviders(<DetectionConfigPanel cameraId="fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a" vendor="hikvision" />);
  const tabs = await screen.findAllByRole('tab');
  let seen = 0;
  for (const tab of tabs) {
    await user.click(tab);
    const panel = await screen.findByRole('tabpanel');
    await waitFor(() => expect(within(panel).queryByText(/Loading/)).toBeNull(), { timeout: 4000 });
    for (const slider of within(panel).queryAllByRole('slider')) {
      seen += 1;
      expect(slider, `${tab.textContent}`).toHaveAccessibleName(/\S/);
    }
  }
  expect(seen).toBeGreaterThan(0);
});
