// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it } from 'vitest';
import { focusOrigin, returnTarget } from '../useReturnFocus';

/**
 * A dialog opened from a row's "More actions" menu dropped focus on the page body when it closed (36 pages): the
 * menu item that opened it was gone. Focus now goes back to the menu's button, found by id or, when the row
 * re-rendered while the dialog was open, by its name.
 */
afterEach(() => {
  document.body.innerHTML = '';
});

const menuPage = () => {
  document.body.innerHTML = `<main>
      <button id="trigger" aria-label="Actions for VLAN 10" aria-haspopup="menu">...</button>
      <button id="toolbar">Refresh</button>
    </main>
    <div role="menu" aria-labelledby="trigger"><div role="menuitem" tabindex="-1" id="edit">Edit</div></div>`;
};

describe('returnTarget', () => {
  it('sends focus to the menu button when the menu item is gone', () => {
    menuPage();
    document.getElementById('edit')!.focus();
    const origin = focusOrigin();
    document.querySelector('[role="menu"]')!.remove();
    expect(returnTarget(origin)).toBe(document.getElementById('trigger'));
  });

  it('finds the menu button by its name when its row re-rendered', () => {
    menuPage();
    document.getElementById('edit')!.focus();
    const origin = focusOrigin();
    document.querySelector('[role="menu"]')!.remove();
    document.getElementById('trigger')!.id = 'radix-new-id';
    expect(returnTarget(origin)?.id).toBe('radix-new-id');
  });

  it('uses the menu focus just left when the dialog opens with focus on the body', () => {
    menuPage();
    document.getElementById('edit')!.focus();
    document.querySelector('[role="menu"]')!.remove();
    // Focus fell to the body as the menu closed, before the dialog opened.
    expect(document.activeElement).toBe(document.body);
    expect(returnTarget(focusOrigin())).toBe(document.getElementById('trigger'));
  });

  it('gives focus back to the element that had it when that is still there', () => {
    menuPage();
    document.getElementById('toolbar')!.focus();
    expect(returnTarget(focusOrigin())).toBe(document.getElementById('toolbar'));
  });

  it('gives focus back to a part of a drawing, such as a point of the detection area', () => {
    document.body.innerHTML = '<main><svg><g id="point" tabindex="0"></g></svg></main>';
    const point = document.getElementById('point') as unknown as SVGElement;
    point.focus();
    expect(document.activeElement).toBe(point);
    expect(returnTarget(focusOrigin())).toBe(point);
  });

  it('keeps Radix\'s own choice when nothing had focus', () => {
    menuPage();
    expect(returnTarget({ element: document.body, menuTriggerId: null, menuTriggerLabel: null })).toBeNull();
  });
});
