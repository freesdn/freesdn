// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The guest console window was opened after the ticket request, a popup browsers block, while the page still said
 * "Console opened"; an answer without a ticket did nothing. The window now opens in the click and is pointed at the
 * console once the ticket is in; a blocked window, a missing ticket and a failure each have their own answer.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { openGuestConsole } from '../openGuestConsole';

function fakeWindow() {
  return { opener: {} as unknown, close: vi.fn(), location: { replace: vi.fn() } };
}

afterEach(() => vi.restoreAllMocks());

it('opens the window before the request and points it at the console', async () => {
  const child = fakeWindow();
  const order: string[] = [];
  vi.spyOn(window, 'open').mockImplementation(() => { order.push('open'); return child as unknown as Window; });
  const result = await openGuestConsole('pve.example.test', async () => {
    order.push('request');
    return { data: { ticket: 'PVEVNC:a b', port: 5900 } };
  });
  expect(result).toEqual({ kind: 'opened' });
  expect(order).toEqual(['open', 'request']);
  expect(child.opener).toBeNull();
  expect(child.location.replace).toHaveBeenCalledWith('https://pve.example.test:5900/vnc_auto.html?token=PVEVNC%3Aa%20b');
});

it('says when the browser blocked the window, without asking for a ticket', async () => {
  vi.spyOn(window, 'open').mockReturnValue(null);
  const getProxy = vi.fn();
  expect(await openGuestConsole('pve.example.test', getProxy)).toEqual({ kind: 'blocked' });
  expect(getProxy).not.toHaveBeenCalled();
});

it('closes the window when there is no ticket or the request failed', async () => {
  const empty = fakeWindow();
  vi.spyOn(window, 'open').mockReturnValue(empty as unknown as Window);
  expect(await openGuestConsole('pve.example.test', async () => ({ data: { ticket: '' } }))).toEqual({ kind: 'no-ticket' });
  expect(empty.close).toHaveBeenCalled();

  const failed = fakeWindow();
  vi.spyOn(window, 'open').mockReturnValue(failed as unknown as Window);
  const error = new Error('refused');
  expect(await openGuestConsole('pve.example.test', async () => { throw error; })).toEqual({ kind: 'failed', error });
  expect(failed.close).toHaveBeenCalled();
});

it('the Hypervisor page opens the console through it', () => {
  const page = readFileSync(join(__dirname, '..', 'HypervisorPage.tsx'), 'utf-8');
  expect(page).toContain('openGuestConsole(host,');
  expect(page).not.toMatch(/window\.open\(url/);
});
