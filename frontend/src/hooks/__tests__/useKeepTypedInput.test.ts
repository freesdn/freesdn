// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { useKeepTypedInput } from '../useKeepTypedInput';

/**
 * A click past the edge of a half-filled form dialog closed it and threw the typing away. Once something is typed,
 * an outside click is cancelled; before that, for a search box, and after the dialog reopens, it still closes.
 * Escape is not routed here. (Checked in the browser too: /webhooks, /sites, /voip/phones, /organizations.)
 */
type Handlers = ReturnType<typeof useKeepTypedInput>['handlers'];
const inputOn = (el: HTMLElement) => ({ target: el }) as unknown as Parameters<Handlers['onInputCapture']>[0];
const outside = () => ({ preventDefault: vi.fn() });

describe('useKeepTypedInput', () => {
  it('lets an outside click close while nothing is typed', () => {
    const { result } = renderHook(() => useKeepTypedInput({}));
    const e = outside();
    result.current.handlers.onInteractOutside(e);
    expect(e.preventDefault).not.toHaveBeenCalled();
  });

  it('cancels an outside click after typing', () => {
    const { result } = renderHook(() => useKeepTypedInput({}));
    result.current.handlers.onInputCapture(inputOn(document.createElement('input')));
    const e = outside();
    result.current.handlers.onInteractOutside(e);
    expect(e.preventDefault).toHaveBeenCalled();
  });

  it('starts clean when the dialog opens again', () => {
    // The shared content component stays mounted between openings; without the reset, one typed character kept
    // every later opening of that dialog from closing on an outside click.
    const { result } = renderHook(() => useKeepTypedInput({}));
    result.current.handlers.onInputCapture(inputOn(document.createElement('input')));
    result.current.reset();
    const e = outside();
    result.current.handlers.onInteractOutside(e);
    expect(e.preventDefault).not.toHaveBeenCalled();
  });

  it('does not count a search box as typed work', () => {
    const { result } = renderHook(() => useKeepTypedInput({}));
    const search = document.createElement('input');
    search.type = 'search';
    result.current.handlers.onInputCapture(inputOn(search));
    const e = outside();
    result.current.handlers.onInteractOutside(e);
    expect(e.preventDefault).not.toHaveBeenCalled();
  });

  it("runs the caller's own handlers first", () => {
    const ownInput = vi.fn();
    const ownOutside = vi.fn();
    const { result } = renderHook(() => useKeepTypedInput({ onInputCapture: ownInput, onInteractOutside: ownOutside }));
    result.current.handlers.onInputCapture(inputOn(document.createElement('textarea')));
    result.current.handlers.onInteractOutside(outside());
    expect(ownInput).toHaveBeenCalledOnce();
    expect(ownOutside).toHaveBeenCalledOnce();
  });
});
