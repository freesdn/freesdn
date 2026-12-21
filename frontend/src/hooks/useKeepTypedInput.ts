// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useCallback, useRef, type DOMAttributes } from 'react';

type OutsideEvent = { preventDefault: () => void };
type InputHandler = NonNullable<DOMAttributes<HTMLDivElement>['onInputCapture']>;

interface Handlers<E extends OutsideEvent> {
  onInputCapture?: InputHandler;
  onInteractOutside?: (event: E) => void;
}

interface KeepTypedInput<E extends OutsideEvent> {
  handlers: Required<Handlers<E>>;
  /** Call as the dialog opens: the shared content component outlives each opening, so nothing is typed yet. */
  reset: () => void;
}

/**
 * Once something has been typed into a dialog or sheet, a click outside it no longer closes it.
 *
 * A click past the edge of a half-filled form (a new VLAN, a webhook URL, a phone's extension) closed it and threw
 * the typing away, with nothing to get it back. Escape, Cancel and the close button still close it: those are
 * deliberate. A search box does not count as typed work. The caller's own handlers still run first.
 */
export function useKeepTypedInput<E extends OutsideEvent>(own: Handlers<E>): KeepTypedInput<E> {
  const typed = useRef(false);
  const { onInputCapture, onInteractOutside } = own;
  const handleInput = useCallback(
    (event: Parameters<InputHandler>[0]) => {
      onInputCapture?.(event);
      const target = event.target as HTMLElement;
      if (target instanceof HTMLInputElement && target.type === 'search') return;
      typed.current = true;
    },
    [onInputCapture],
  );
  const handleOutside = useCallback(
    (event: E) => {
      onInteractOutside?.(event);
      if (typed.current) event.preventDefault();
    },
    [onInteractOutside],
  );
  const reset = useCallback(() => {
    typed.current = false;
  }, []);
  return { handlers: { onInputCapture: handleInput, onInteractOutside: handleOutside }, reset };
}
