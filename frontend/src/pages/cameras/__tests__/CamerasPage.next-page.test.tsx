// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server answers 100 cameras at a time, so with more than 200 the second page is not the last one. While it loaded
 * the list was empty, "Next" was switched off, and the keyboard focus went to "Previous": a second Enter went back to
 * the page before (E1834).
 */
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { renderWithProviders, turns } from '@/test-utils';
import CamerasPage from '../CamerasPage';
import { signIn, stubApi } from './camerasApiStub';

const PAGE = 100;
const row = (n: number) => ({ id: `cam-${n}`, name: `Camera ${n}`, status: 'online', vendor: 'hikvision', site_id: 's1' });
let release: (() => void) | undefined;

/** Any page but the first answers only when `release` is called. */
function show(total: number, initialPath: string) {
  signIn();
  release = undefined;
  const page = async (config: { params?: { offset?: number } }) => {
    const offset = config.params?.offset ?? 0;
    if (offset > 0) await new Promise<void>((resolve) => { release = resolve; });
    return { items: Array.from({ length: Math.min(PAGE, total - offset) }, (_, i) => row(offset + i + 1)), total };
  };
  const none = { items: [], total: 0 };
  stubApi({ '/cameras': page, '/cameras/recording-templates': [], '/cameras/groups': none, '/cameras/groups/': none, '/cameras/views': none, '/cameras/views/': none });
  renderWithProviders(<CamerasPage />, { initialPath });
  return userEvent.setup();
}
const button = (name: string) => screen.getByRole('button', { name });
async function arrives() {
  await waitFor(() => expect(release).toBeDefined());
  await turns();
  expect(document.activeElement).toBe(button('Next'));
  expect(button('Next')).toHaveAttribute('aria-busy', 'true');
  act(() => release?.());
  await waitFor(() => expect(button('Next')).not.toHaveAttribute('aria-busy'));
}

it('"Next" keeps the keyboard focus while the next page of the list loads', async () => {
  const user = show(300, '/cameras/list');
  await screen.findByText('Camera 1');
  // The last rows of the first hundred: the next hundred starts at its first ones
  await user.click(button('Last page'));
  expect(await screen.findByText('Camera 100')).toBeInTheDocument();
  button('Next').focus();
  await user.keyboard('{Enter}');
  await arrives();
  expect(document.activeElement).toBe(button('Next'));
  expect(await screen.findByText('Camera 101')).toBeInTheDocument();
  expect(screen.queryByText('Camera 200')).toBeNull();
});

it('and in the cards, where the second hundred is the last one but has more than one page', async () => {
  const user = show(150, '/cameras');
  await screen.findByText('Camera 1');
  button('Next').focus();
  await user.keyboard('{Enter}{Enter}{Enter}{Enter}');
  expect(await screen.findByText('Camera 100')).toBeInTheDocument();
  await user.keyboard('{Enter}');
  await arrives();
  expect(document.activeElement).toBe(button('Next'));
  expect(await screen.findByText('Camera 101')).toBeInTheDocument();
  // Back from the first cards of the second hundred: the last ones of the first
  await user.click(button('Previous'));
  expect(await screen.findByText('Camera 100')).toBeInTheDocument();
  expect(screen.queryByText('Camera 1')).toBeNull();
});
