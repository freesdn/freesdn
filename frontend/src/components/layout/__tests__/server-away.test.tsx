// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { act, fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { leavePage } from '@/lib/leavePage';
import { hasOtherPersonCome, sayOtherPerson } from '@/lib/otherPerson';
import { forgetPerson } from '@/lib/queryClient';
import { useServerReach } from '@/lib/serverReach';
import { signIn, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import { renderWithProviders } from '@/test-utils';
import { ServerBand } from '../ServerBand';
import { TopBar } from '../TopBar';

const ask = vi.fn(async (_url: string) => new Response('{}'));
beforeEach(() => {
  ask.mockClear();
  vi.stubGlobal('fetch', ask);
  useServerReach.setState({ awaySince: null, returns: 0, updated: false });
});
afterEach(() => vi.unstubAllGlobals());

it('"Disconnected" connects again. A reload ended on the error page of the browser while the server was away', async () => {
  signIn();
  stubApi({ '/notifications/in-app': { notifications: [] } });
  renderWithProviders(<TopBar connectionStatus="offline" />);
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Connection status: offline' })); });
  expect(ask.mock.calls.map(([url]) => url)).toEqual([expect.stringContaining('/api/v1/health/live')]);
  expect(useServerReach.getState().returns).toBe(1);
});

it('the line gives the day as well when the server has been away since yesterday', () => {
  useServerReach.setState({ awaySince: Date.now() - 20 * 3_600_000 });
  renderWithProviders(<ServerBand />);
  const day = new Date(Date.now() - 20 * 3_600_000).getDate();
  expect(screen.getByRole('status')).toHaveTextContent(new RegExp(`since \\w+ ${day}, \\d{4}, `));
});

it('a tab with the page files of the release before offers the new one, and never loads it by itself', () => {
  const reload = vi.spyOn(leavePage, 'reload').mockImplementation(() => {});
  useServerReach.setState({ updated: true });
  const { unmount } = renderWithProviders(<ServerBand />);
  expect(screen.getByRole('status')).toHaveTextContent('FreeSDN was updated.');
  expect(reload).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'Reload page' }));
  expect(reload).toHaveBeenCalledTimes(1);
  unmount();
  // Nobody stands at a camera wall to press it.
  renderWithProviders(<ServerBand floating />);
  expect(screen.getByRole('status')).toBeEmptyDOMElement();
  reload.mockRestore();
});

it('a page that was loaded again for another person says so until somebody has read it', () => {
  sayOtherPerson();
  // A camera wall has nothing that was typed. The next page with a top bar says it.
  const wall = renderWithProviders(<ServerBand floating />);
  expect(screen.getByRole('status')).toBeEmptyDOMElement();
  wall.unmount();
  renderWithProviders(<ServerBand />);
  expect(screen.getByRole('status')).toHaveTextContent('Another person has signed in to this browser, so this page was loaded again. Text that was not saved is gone.');
  fireEvent.click(screen.getByRole('button', { name: 'OK' }));
  expect(screen.getByRole('status')).toBeEmptyDOMElement();
  expect(hasOtherPersonCome()).toBe(false);
});

it('and not to the one who signs in after that', () => {
  sayOtherPerson();
  forgetPerson();
  expect(hasOtherPersonCome()).toBe(false);
});
