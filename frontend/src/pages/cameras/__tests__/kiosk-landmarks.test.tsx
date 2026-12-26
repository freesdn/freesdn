// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The display wall and the wall pop-out render without MainLayout, so they had no main landmark (and the pop-out no
 * heading): a screen reader could not jump to the page (keyboard and screen-reader pass of 2026-12-19,
 * /cameras/display).
 */
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import CameraDisplayWall from '../CameraDisplayWall';
import CameraWallPopout from '../CameraWallPopout';

const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = demoAxiosAdapter;
});
afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('the display wall is a main landmark with a heading', async () => {
  renderWithProviders(<CameraDisplayWall />, { initialPath: '/cameras/display' });
  const heading = await screen.findByRole('heading', { level: 1 });
  expect(screen.getByRole('main')).toContainElement(heading);
});

it('the display wall is a <main> element while it loads, and says it is loading', async () => {
  // Light-theme keyboard pass, 2026-12-19: the loading screen had no landmark, and the loaded wall was a div with
  // role=main, which the sweep and some tools do not count as the page's main element.
  (window as { __demoDelay?: number }).__demoDelay = 4000;
  try {
    const { container } = renderWithProviders(<CameraDisplayWall />, { initialPath: '/cameras/display' });
    const main = await screen.findByRole('main');
    expect(main.tagName).toBe('MAIN');
    // A status, not aria-busy: busy content is kept quiet by most screen readers (review 2026-12-19).
    expect(main).not.toHaveAttribute('aria-busy');
    expect(screen.getByRole('status')).toHaveTextContent('Loading…');
    expect(container.querySelectorAll('main')).toHaveLength(1);
  } finally {
    delete (window as { __demoDelay?: number }).__demoDelay;
  }
});

it('the loaded display wall is a <main> element', async () => {
  renderWithProviders(<CameraDisplayWall />, { initialPath: '/cameras/display' });
  await screen.findByRole('heading', { level: 1 });
  expect(screen.getByRole('main').tagName).toBe('MAIN');
});

it('the wall pop-out is a main landmark with a heading', async () => {
  renderWithProviders(<CameraWallPopout />, { initialPath: '/cameras/wall/popout' });
  const main = await screen.findByRole('main');
  expect(main).toContainElement(screen.getByRole('heading', { level: 1, name: 'Camera Wall' }));
});

it('the wall pop-out shows its toolbar in the dark colours: it is black in the light theme too', async () => {
  // Walk of 2026-12-26: the light theme's near-black words and icons stood on black.
  renderWithProviders(<CameraWallPopout />, { initialPath: '/cameras/wall/popout' });
  expect(await screen.findByRole('main')).toHaveClass('bg-black', 'dark', 'text-foreground');
});
