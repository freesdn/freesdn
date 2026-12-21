// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A hand-built card that opens a page (a gateway, a phone, an NVR, a module) is not a link: Ctrl/Cmd-click opened
 * it in place and a middle click did nothing. `opensPage` gives it a link's clicks.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { opensPage } from '../pressable';

function setup() {
  const navigate = vi.fn();
  const open = vi.fn();
  vi.stubGlobal('open', open);
  render(
    <div data-testid="card" {...opensPage('/firewall/gateways/gw-1', navigate)}>
      <span>Edge firewall</span>
      <button type="button">Sync</button>
    </div>,
  );
  return { navigate, open };
}

afterEach(() => vi.unstubAllGlobals());

describe('opensPage', () => {
  it('opens here on a click, Enter or Space', () => {
    const { navigate, open } = setup();
    fireEvent.click(screen.getByText('Edge firewall'));
    fireEvent.keyDown(screen.getByTestId('card'), { key: 'Enter' });
    expect(navigate).toHaveBeenCalledTimes(2);
    expect(navigate).toHaveBeenCalledWith('/firewall/gateways/gw-1');
    expect(open).not.toHaveBeenCalled();
  });

  it('opens a new tab on Ctrl/Cmd-click and on a middle click', () => {
    const { navigate, open } = setup();
    fireEvent.click(screen.getByText('Edge firewall'), { ctrlKey: true });
    fireEvent(screen.getByText('Edge firewall'), new MouseEvent('auxclick', { bubbles: true, cancelable: true, button: 1 }));
    expect(open).toHaveBeenCalledTimes(2);
    expect(open).toHaveBeenCalledWith('/firewall/gateways/gw-1', '_blank', 'noopener');
    expect(navigate).not.toHaveBeenCalled();
  });

  it('leaves a button inside the card alone', () => {
    const { navigate, open } = setup();
    fireEvent.click(screen.getByRole('button', { name: 'Sync' }));
    fireEvent.click(screen.getByRole('button', { name: 'Sync' }), { ctrlKey: true });
    expect(navigate).not.toHaveBeenCalled();
    expect(open).not.toHaveBeenCalled();
  });
});

describe('cards that open a page use opensPage', () => {
  const PAGES = join(__dirname, '..', '..', 'pages');
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = join(dir, e.name);
      if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
      return p.endsWith('.tsx') ? [p] : [];
    });

  it('no page makes a card open a page with pressable(() => navigate(...))', () => {
    const offenders = files(PAGES)
      .filter((p) => /pressable\(\s*\(\)\s*=>\s*navigate\(/.test(readFileSync(p, 'utf8')))
      .map((p) => relative(PAGES, p).replace(/\\/g, '/'));
    expect(offenders).toEqual([]);
  });
});
