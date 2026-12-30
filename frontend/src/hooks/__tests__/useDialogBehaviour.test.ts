// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { firstVisibleField, useDialogBehaviour } from '../useDialogBehaviour';

/**
 * Opening Add Camera, Add PBX or Add Network put focus on "Discover Device", a maturity badge (its tooltip popped
 * up) or a mode tab, not the first field. Centred dialogs now open with focus in the first text field they show;
 * a hidden step's field, one below the fold and a dialog that places focus itself are left alone.
 */
// jsdom has no layout: an element counts as shown unless it (or a parent) is `hidden`; `data-top` sets its top.
beforeEach(() => {
  vi.spyOn(Element.prototype, 'getClientRects').mockImplementation(function (this: Element) {
    return (this.closest('[hidden]') ? [] : [{}]) as unknown as DOMRectList;
  });
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const top = Number(this.getAttribute('data-top') ?? 0);
    const height = Number(this.getAttribute('data-height') ?? 20);
    return { top, bottom: top + height, height, left: 0, right: 100, width: 100, x: 0, y: top, toJSON: () => ({}) } as DOMRect;
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  document.body.innerHTML = '';
});

const dialog = (html: string) => {
  document.body.innerHTML = `<div role="dialog" id="d" data-top="0" data-height="600">${html}</div>`;
  return document.getElementById('d')!;
};

describe('firstVisibleField', () => {
  it('skips buttons, checkboxes and hidden steps to find the first text field', () => {
    const d = dialog(`<button>Discover Device</button><input type="checkbox">
      <div hidden><input id="later" type="text"></div><input id="ip" type="text">`);
    expect(firstVisibleField(d)?.id).toBe('ip');
  });

  it('does not reach for a field below the fold', () => {
    const d = dialog(`<button>Next</button><textarea id="notes" data-top="700"></textarea>`);
    expect(firstVisibleField(d)).toBeNull();
  });
});

describe('useDialogBehaviour focusField', () => {
  const openEvent = (target: HTMLElement) => ({ target, preventDefault: vi.fn(), defaultPrevented: false });

  it('focuses the first field as the dialog opens', () => {
    const d = dialog(`<span tabindex="0">Reads: Verified</span><input id="name" type="text">`);
    const { result } = renderHook(() => useDialogBehaviour({}, { focusField: true }));
    const e = openEvent(d);
    result.current.onOpenAutoFocus(e);
    expect(e.preventDefault).toHaveBeenCalled();
    expect(document.activeElement?.id).toBe('name');
  });

  it('leaves the focus to Radix when the first field cannot take it', () => {
    const d = dialog(`<fieldset disabled><input id="name" type="text"></fieldset><button>Cancel</button>`);
    // jsdom focuses such a field; a browser does not.
    vi.spyOn(document.getElementById('name')!, 'focus').mockImplementation(() => {});
    const { result } = renderHook(() => useDialogBehaviour({}, { focusField: true }));
    const e = openEvent(d);
    result.current.onOpenAutoFocus(e);
    expect(e.preventDefault).not.toHaveBeenCalled();
  });

  it("keeps a dialog's own focus choice and leaves sheets to Radix", () => {
    const d = dialog(`<input id="name" type="text">`);
    const own = renderHook(() =>
      useDialogBehaviour<{ preventDefault: () => void }, ReturnType<typeof openEvent>>(
        { onOpenAutoFocus: (ev) => { ev.defaultPrevented = true; } },
        { focusField: true },
      ),
    );
    const e1 = openEvent(d);
    own.result.current.onOpenAutoFocus(e1);
    expect(e1.preventDefault).not.toHaveBeenCalled();

    const sheet = renderHook(() => useDialogBehaviour({}));
    const e2 = openEvent(d);
    sheet.result.current.onOpenAutoFocus(e2);
    expect(e2.preventDefault).not.toHaveBeenCalled();
  });
});
